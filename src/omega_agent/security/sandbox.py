"""Real Linux kernel OS-level execution sandbox implementing A02.SandboxIsolationContract (1.0.0-candidate).

Inherited verbatim from R4 `experiments/P02-01/runner/sandbox.py` (all 6 D-A02-01..D-A02-06 closures and
14 kernel probe invariants preserved) plus candidate P05 cooperative `CancellationToken` termination
(`IC01-CF-08`):
1. Outer unprivileged namespaces via `/usr/bin/unshare -r -m -n -p -i -u --fork` with anonymous
   `pass_fds` bootstrap/config descriptors (zero host path in `/proc/1/cmdline`).
2. `pivot_root` into a bounded RO/NOEXEC private tmpfs rootfs (`size=2m,nr_inodes=256`) +
   `umount2("/.old_root", MNT_DETACH)`.
3. Recursive RO `/usr` (including all child submounts), `/bin`, `/lib`, `/lib64`, read-only `/workspace`
   when requested, and top-down ancestor-pinned nested `readonly_subpaths`.
4. `/tmp` bounded NOEXEC tmpfs (`size=<tmpfs_mb>m,nr_inodes=1024,mode=1777`).
5. Nested unprivileged userns mapped to `uid=65534 / gid=65534` locking all RO mounts (`MNT_LOCK_READONLY`).
6. Complete 5-capability drop via `/usr/bin/setpriv --inh-caps=-all --ambient-caps=-all
   --bounding-set=-all --no-new-privs` (`CapInh=CapPrm=CapEff=CapBnd=CapAmb=0`, `NoNewPrivs=1`).
7. Strict-ABI kernel seccomp-BPF (`Seccomp=2`) blocking IA32 compat, x32 (`nr >= 0x40000000`),
   `clone3 -> ENOSYS`, `clone(NS_FLAGS_MASK = 0x7E020000)`, and 39 dangerous syscalls.
8. Empty `CLONE_NEWNET` network namespace, 4 `setrlimit` caps, scrubbed env, PID-1 `SIGKILL` atomic
   process-tree reap, and cooperative `CancellationToken` pre-launch refusal & in-flight `SIGTERM -> SIGKILL`
   process-group/PID-namespace cleanup.
9. Strict fail-closed: NEVER falls back to bare `subprocess.run`; unconditionally raises
   `SandboxUnavailableError` on Windows (`win32`), missing binaries, or any failed probe invariant.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import threading
import time

from ._protocols import (
    INTERFACE_VERSIONS,
    CancellationTokenProtocol,
    check_cancel_token,
)
from .path_guard import PathEscapeError, open_confined_dir_fd, validate_relative_parts

INTERFACE_ID = "A02.SandboxIsolationContract"
INTERFACE_VERSION = INTERFACE_VERSIONS[INTERFACE_ID]


class SandboxUnavailableError(RuntimeError):
    """Fail-closed exception raised when real OS-level isolation is unavailable."""


@dataclass(frozen=True)
class SandboxLimits:
    timeout_sec: float = 30.0
    cpu_sec: int = 20
    memory_mb: int = 512
    max_file_size_mb: int = 16
    max_open_files: int = 128
    tmpfs_mb: int = 16

    def __post_init__(self) -> None:
        if (
            isinstance(self.timeout_sec, bool)
            or not isinstance(self.timeout_sec, (int, float))
            or not math.isfinite(self.timeout_sec)
            or self.timeout_sec <= 0.0
        ):
            raise ValueError(f"timeout_sec must be finite and > 0, got {self.timeout_sec!r}")
        for name in ("cpu_sec", "memory_mb", "max_file_size_mb", "max_open_files", "tmpfs_mb"):
            val = getattr(self, name)
            if type(val) is not int or val <= 0:
                raise ValueError(f"{name} must be a positive int, got {val!r}")


@dataclass(frozen=True)
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_sec: float
    backend: str = "linux_unshare_pivot_root_uid65534_cap0_seccomp_net_pid_rlimit"
    cancelled: bool = False
    cancel_reason: str | None = None


_SECCOMP_EXEC_WRAPPER = r'''
import ctypes, os, struct, sys

libc = ctypes.CDLL("libc.so.6", use_errno=True)

def _verify_dropped_privileges():
    if os.getuid() == 0 or os.geteuid() == 0 or os.getgid() == 0 or os.getegid() == 0:
        raise RuntimeError(f"Sandbox privilege drop failed: uid={os.getuid()} euid={os.geteuid()}")
    st = {}
    with open("/proc/self/status", "r", encoding="utf-8") as fh:
        for ln in fh:
            if ":" in ln:
                k, v = ln.split(":", 1)
                st[k.strip()] = v.strip()
    for cap_k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        val = st.get(cap_k)
        if val is None or int(val, 16) != 0:
            raise RuntimeError(f"Non-zero capability mask {cap_k}={val!r}")
    if st.get("NoNewPrivs") != "1":
        raise RuntimeError(f"NoNewPrivs must be 1, got {st.get('NoNewPrivs')!r}")

def _install_seccomp_bpf():
    arch = os.uname().machine
    if arch == "x86_64":
        audit_arch = 0xC000003E
        nr_clone = 56
        nr_clone3 = 435
        denied = [
            165, 166, 155, 272, 308, 161, 101, 321,
            175, 313, 176, 246, 320, 250, 248, 249,
            167, 168, 169, 323, 425, 426, 427,
            428, 429, 430, 431, 432, 433, 442, 467,
            304, 310, 311, 170, 171, 163, 179, 443,
        ]
    elif arch in ("aarch64", "arm64"):
        audit_arch = 0xC00000B7
        nr_clone = 220
        nr_clone3 = 435
        denied = [
            40, 39, 41, 97, 268, 51, 117, 280,
            105, 273, 106, 104, 294, 219, 217, 218,
            224, 225, 142, 282, 425, 426, 427,
            428, 429, 430, 431, 432, 433, 442, 467,
            265, 270, 271, 161, 162, 89, 60, 443,
        ]
    else:
        raise RuntimeError(f"Fail-closed: unsupported architecture for seccomp-BPF: {arch}")

    BPF_LD, BPF_W, BPF_ABS = 0x00, 0x00, 0x20
    BPF_JMP, BPF_JEQ, BPF_JGE, BPF_JSET, BPF_K = 0x05, 0x10, 0x30, 0x40, 0x00
    BPF_RET = 0x06
    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_ERRNO = 0x00050000
    EPERM = 1
    ENOSYS = 38
    X32_SYSCALL_BIT = 0x40000000
    # CLONE_NEWNS|CLONE_NEWCGROUP|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET
    NS_FLAGS_MASK = 0x7E020000

    insns = [
        # 1. Strict architecture check (seccomp_data.arch offset = 4); default-deny unsupported ABIs (e.g., i386 compat)
        struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),
        struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 1, 0, audit_arch),
        struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM),
        # 2. Load syscall number (seccomp_data.nr offset = 0)
        struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
        # 3. Default-deny x32 ABI (__X32_SYSCALL_BIT = 0x40000000) & any nr >= 0x40000000
        struct.pack("HBBI", BPF_JMP | BPF_JGE | BPF_K, 0, 1, X32_SYSCALL_BIT),
        struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM),
        # 4. clone3 -> ENOSYS (forces libc fallback to inspected clone)
        struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr_clone3),
        struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | ENOSYS),
        # 5. clone with ANY namespace flag -> EPERM (seccomp_data.args[0] lo word offset = 16)
        struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 0, 3, nr_clone),
        struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 16),
        struct.pack("HBBI", BPF_JMP | BPF_JSET | BPF_K, 0, 1, NS_FLAGS_MASK),
        struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM),
        struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
    ]
    n = len(denied)
    for idx, nr in enumerate(denied):
        insns.append(struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, n - idx, 0, nr))
    insns.append(struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW))
    insns.append(struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM))

    buf = ctypes.create_string_buffer(b"".join(insns))
    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    fprog = SockFprog(len(insns), ctypes.addressof(buf))
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(err)}")
    if libc.prctl(22, 2, ctypes.byref(fprog), 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl(PR_SET_SECCOMP) failed: {os.strerror(err)}")

_verify_dropped_privileges()
_install_seccomp_bpf()
os.execv(sys.argv[1], sys.argv[1:])
'''


_BOOTSTRAP_TEMPLATE = r'''
import ctypes, json, os, resource, signal, stat, subprocess, sys

libc = ctypes.CDLL("libc.so.6", use_errno=True)

MS_RDONLY = 1
MS_NOSUID = 2
MS_NODEV = 4
MS_NOEXEC = 8
MS_SYNCHRONOUS = 16
MS_REMOUNT = 32
MS_NOATIME = 1024
MS_NODIRATIME = 2048
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
MS_RELATIME = 1 << 21
MNT_DETACH = 2

_PRESERVE_MNT_FLAGS = (
    MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_SYNCHRONOUS | MS_NOATIME | MS_NODIRATIME | MS_RELATIME
)

def _sys_pivot_root(new_root: bytes, put_old: bytes) -> int:
    arch = os.uname().machine
    nr = 41 if arch in ("aarch64", "arm64") else 155
    return libc.syscall(nr, new_root, put_old)

def mount(src, tgt, fstype, flags, data=None):
    rc = libc.mount(
        src.encode() if src is not None else None,
        tgt.encode(),
        fstype.encode() if fstype is not None else None,
        ctypes.c_ulong(flags),
        data.encode() if data is not None else None,
    )
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"mount({src}, {tgt}, {fstype}, {flags}) failed: {os.strerror(err)}")

def umount2(tgt, flags):
    rc = libc.umount2(tgt.encode(), ctypes.c_int(flags))
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"umount2({tgt}) failed: {os.strerror(err)}")

def _unescape_mountinfo_path(raw: str) -> str:
    return (
        raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )

def _list_mountpoints_under(prefix: str) -> list:
    mps = []
    with open("/proc/self/mountinfo", "r", encoding="utf-8") as fh:
        for ln in fh:
            parts = ln.split()
            if len(parts) >= 6:
                mp = _unescape_mountinfo_path(parts[4])
                if mp == prefix or mp.startswith(prefix + "/"):
                    mps.append((mp, parts[5].split(",")))
    dedup = {}
    for mp, opts in mps:
        dedup[mp] = opts
    return list(dedup.items())

def _remount_bind_flags(mp: str, extra_flags: int) -> None:
    preserved = os.statvfs(mp).f_flag & _PRESERVE_MNT_FLAGS
    mount(None, mp, None, MS_BIND | MS_REMOUNT | preserved | extra_flags)

def _remount_tree_readonly(prefix: str) -> None:
    entries = _list_mountpoints_under(prefix)
    if not entries:
        _remount_bind_flags(prefix, MS_RDONLY | MS_NOSUID | MS_NODEV)
        return
    for mp, _opts in entries:
        _remount_bind_flags(mp, MS_RDONLY | MS_NOSUID | MS_NODEV)
    # Fail-closed verification: every mountpoint under prefix must now be 'ro' in mountinfo
    for mp, opts in _list_mountpoints_under(prefix):
        if "rw" in opts or "ro" not in opts:
            raise OSError(1, f"Mountpoint failed recursive read-only lock: {mp} ({opts})")

def _read_all_and_close(fd: int) -> bytes:
    chunks = []
    try:
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
    finally:
        os.close(fd)
    return b"".join(chunks)

def _verify_no_symlink_components(ws_tgt: str, parts: list) -> str:
    cur = ws_tgt
    for part in parts:
        cur = os.path.join(cur, part)
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode):
            raise OSError(1, f"Refused symlink component in readonly_subpaths: {'/'.join(parts)}")
    return cur

def main():
    cfg_fd = int(sys.argv[1])
    cfg = json.loads(_read_all_and_close(cfg_fd).decode("utf-8"))

    ws_host = cfg["ws_host"]
    ws_readonly = bool(cfg["ws_readonly"])
    ro_subpaths = list(cfg["ro_subpaths"])
    cpu_sec = int(cfg["cpu_sec"])
    mem_mb = int(cfg["mem_mb"])
    fsize_mb = int(cfg["fsize_mb"])
    nofile = int(cfg["nofile"])
    tmpfs_mb = int(cfg["tmpfs_mb"])
    seccomp_wrapper = cfg["seccomp_wrapper"]
    cmd = list(cfg["cmd"])

    newroot = "/tmp/.omega_sb_root_" + str(os.getpid())
    os.makedirs(newroot, exist_ok=True)
    mount(None, "/", None, MS_REC | MS_PRIVATE)
    # Bounded non-executable tmpfs rootfs (remounted MS_RDONLY after pivot_root)
    mount("tmpfs", newroot, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=2m,nr_inodes=256")

    for d in ("usr", "bin", "lib", "lib64", "dev", "proc", "tmp", "workspace", ".old_root", "etc"):
        os.makedirs(os.path.join(newroot, d), exist_ok=True)

    for d in ("usr", "bin", "lib", "lib64"):
        src = "/" + d
        if os.path.islink(src):
            os.rmdir(os.path.join(newroot, d))
            os.symlink(os.readlink(src), os.path.join(newroot, d))
        elif os.path.isdir(src):
            tgt = os.path.join(newroot, d)
            mount(src, tgt, None, MS_BIND | MS_REC)
            _remount_tree_readonly(tgt)

    for devname in ("null", "zero", "urandom"):
        tgt = os.path.join(newroot, "dev", devname)
        with open(tgt, "wb"):
            pass
        mount("/dev/" + devname, tgt, None, MS_BIND)

    mount(
        "tmpfs",
        os.path.join(newroot, "tmp"),
        "tmpfs",
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        f"size={tmpfs_mb}m,nr_inodes=1024,mode=1777",
    )
    ws_tgt = os.path.join(newroot, "workspace")
    mount(ws_host, ws_tgt, None, MS_BIND | MS_REC)
    if ws_readonly:
        _remount_tree_readonly(ws_tgt)
    else:
        ws_real = os.path.realpath(ws_tgt)
        ro_targets = []
        ro_target_set = set()
        for rel in ro_subpaths:
            parts = [p for p in rel.split("/") if p and p != "."]
            if not parts:
                continue
            cand = os.path.join(ws_tgt, *parts)
            if not os.path.lexists(cand):
                continue
            checked = _verify_no_symlink_components(ws_tgt, parts)
            full = os.path.realpath(checked)
            if not (full.startswith(ws_real + os.sep) or full == ws_real):
                raise OSError(1, f"Readonly subpath escapes workspace: {rel}")
            st = os.lstat(checked)
            if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                raise OSError(1, f"Refused non-regular/non-dir readonly_subpath: {rel}")
            key = tuple(parts)
            if key not in ro_target_set:
                ro_target_set.add(key)
                ro_targets.append((key, checked, stat.S_ISDIR(st.st_mode)))

        # D-A02-02: Pin every strict ancestor directory of nested readonly_subpaths as a bind
        # mountpoint (top-down) so rename(), renameat2(RENAME_EXCHANGE), and rmdir() on any
        # ancestor return EBUSY while sibling writable files inside the ancestor stay usable.
        ancestor_keys = set()
        for key, _path, _is_dir in ro_targets:
            for depth in range(1, len(key)):
                anc = key[:depth]
                if anc not in ro_target_set and not any(
                    len(t) < len(anc) and anc[:len(t)] == t for t in ro_target_set
                ):
                    ancestor_keys.add(anc)

        for anc in sorted(ancestor_keys, key=lambda k: (len(k), k)):
            anc_path = _verify_no_symlink_components(ws_tgt, list(anc))
            mount(anc_path, anc_path, None, MS_BIND)
            _remount_bind_flags(anc_path, MS_NOSUID | MS_NODEV)

        for key, target_path, is_dir in sorted(ro_targets, key=lambda item: (len(item[0]), item[0])):
            if is_dir:
                mount(target_path, target_path, None, MS_BIND | MS_REC)
                _remount_tree_readonly(target_path)
            else:
                mount(target_path, target_path, None, MS_BIND)
                _remount_bind_flags(target_path, MS_RDONLY | MS_NOSUID | MS_NODEV)

    mount("proc", os.path.join(newroot, "proc"), "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)

    os.chdir(newroot)
    if _sys_pivot_root(b".", b".old_root") != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"pivot_root failed: {os.strerror(err)}")
    os.chdir("/workspace")
    umount2("/.old_root", MNT_DETACH)
    os.rmdir("/.old_root")
    # D-A02-03: Lock private rootfs '/' read-only & non-executable (locked by MNT_LOCK_READONLY in nested userns)
    mount(None, "/", None, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)

    def _apply_limits():
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_sec, cpu_sec))
        mem_bytes = mem_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        fsize_bytes = fsize_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_bytes, fsize_bytes))
        resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))

    clean_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "LANG": "C.UTF-8",
    }

    # Pass seccomp wrapper over an anonymous pipe fd closed before execv (zero wrapper code in argv)
    r_sec, w_sec = os.pipe()
    raw_sec = seccomp_wrapper.encode("utf-8")
    try:
        mv = memoryview(raw_sec)
        pos = 0
        while pos < len(raw_sec):
            pos += os.write(w_sec, mv[pos:])
    finally:
        os.close(w_sec)

    sec_loader = (
        f"import os; _fd={r_sec}; "
        "_src=b''.join(iter(lambda: os.read(_fd, 65536), b'')); "
        "os.close(_fd); exec(_src)"
    )

    # Drop UID/GID -> 65534:65534 in nested userns (locks all RO mounts via MNT_LOCK_READONLY),
    # erase all 5 Linux capability sets via setpriv + NoNewPrivs, then enforce seccomp-BPF before execv.
    hardened_cmd = [
        "/usr/bin/unshare",
        "--user",
        "--map-user=65534",
        "--map-group=65534",
        "--keep-caps",
        "/usr/bin/setpriv",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--bounding-set=-all",
        "--no-new-privs",
        "/usr/bin/python3",
        "-c",
        sec_loader,
        *cmd,
    ]

    # Run as child of PID 1 inside PID namespace so SIGKILL to PID 1 reaps ALL descendants
    try:
        child = subprocess.Popen(
            hardened_cmd,
            cwd="/workspace",
            env=clean_env,
            preexec_fn=_apply_limits,
            pass_fds=(r_sec,),
            close_fds=True,
        )
    finally:
        os.close(r_sec)

    def _fwd_kill(signum, _frame):
        try:
            child.kill()
        except Exception:
            pass
        os._exit(128 + signum)

    signal.signal(signal.SIGTERM, _fwd_kill)
    rc = child.wait()
    sys.exit(rc)

if __name__ == "__main__":
    main()
'''


def _kill_process_group(pid: int, sig: int) -> None:
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        return
    try:
        killpg(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _wait_process_group_gone(pid: int, max_wait_sec: float = 1.0) -> None:
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        return
    deadline = time.perf_counter() + max_wait_sec
    while time.perf_counter() < deadline:
        try:
            killpg(pid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            return
        time.sleep(0.01)


class LinuxNamespaceSandbox:
    """Fail-closed Linux namespace + pivot_root + uid65534 + cap0 + seccomp + net + pid + rlimit backend."""

    INTERFACE_ID = INTERFACE_ID
    INTERFACE_VERSION = INTERFACE_VERSION
    BACKEND_ID = "linux_unshare_pivot_root_uid65534_cap0_seccomp_net_pid_rlimit"
    _probe_cache: tuple[bool, str] | None = None

    @classmethod
    def probe(cls, force: bool = False) -> tuple[bool, str]:
        if cls._probe_cache is not None and not force:
            return cls._probe_cache
        if sys.platform != "linux":
            cls._probe_cache = (False, f"Unsupported host platform {sys.platform!r}; Linux namespaces required")
            return cls._probe_cache
        for binary in ("/usr/bin/unshare", "/usr/bin/setpriv", "/usr/bin/python3"):
            if not os.path.isfile(binary):
                cls._probe_cache = (False, f"Required sandbox binary missing: {binary}")
                return cls._probe_cache
        try:
            probe_code = (
                "import ctypes, json, os, pathlib\n"
                "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
                "libc.syscall.restype = ctypes.c_long\n"
                "st = {}\n"
                "for ln in open('/proc/self/status'):\n"
                "    if ':' in ln:\n"
                "        k, v = ln.split(':', 1)\n"
                "        st[k.strip()] = v.strip()\n"
                "arch = os.uname().machine\n"
                "nr_clone = 220 if arch in ('aarch64', 'arm64') else 56\n"
                "nr_unshare = 97 if arch in ('aarch64', 'arm64') else 272\n"
                "rc_remount = libc.mount(None, b'/workspace', None, 4096 | 32, None)\n"
                "rc_unshare = libc.unshare(0x10000000)\n"
                "ctypes.set_errno(0)\n"
                "rc_x32 = libc.syscall(0x40000000 | nr_unshare, 0x10000000 | 0x00020000)\n"
                "err_x32 = ctypes.get_errno()\n"
                "ctypes.set_errno(0)\n"
                "rc_cnet = libc.syscall(nr_clone, ctypes.c_ulong(0x40000000 | 17), 0, 0, 0, 0)\n"
                "err_cnet = ctypes.get_errno()\n"
                "rootfs_ro = False\n"
                "try:\n"
                "    open('/.omega_probe_ro', 'w').write('x')\n"
                "except OSError as e:\n"
                "    rootfs_ro = (e.errno == 30)\n"
                "usr_rw = [\n"
                "    ln.split()[4] for ln in pathlib.Path('/proc/self/mountinfo').read_text().splitlines()\n"
                "    if len(ln.split()) >= 6 and ln.split()[4].startswith('/usr/') and 'rw' in ln.split()[5].split(',')\n"
                "]\n"
                "out = {\n"
                "    'uid': os.getuid(), 'euid': os.geteuid(), 'gid': os.getgid(), 'egid': os.getegid(),\n"
                "    'no_mnt': not os.path.exists('/mnt'),\n"
                "    'caps_zero': all(int(st.get(k, 'ff'), 16) == 0 for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')),\n"
                "    'nnp': st.get('NoNewPrivs') == '1',\n"
                "    'seccomp': st.get('Seccomp') == '2',\n"
                "    'remount_blocked': rc_remount == -1,\n"
                "    'unshare_blocked': rc_unshare == -1,\n"
                "    'x32_unshare_blocked': (rc_x32 == -1 and err_x32 == 1),\n"
                "    'clone_newnet_blocked': (rc_cnet == -1 and err_cnet == 1),\n"
                "    'rootfs_ro': rootfs_ro,\n"
                "    'usr_submounts_ro': len(usr_rw) == 0,\n"
                "}\n"
                "print(json.dumps(out))\n"
            )
            with tempfile.TemporaryDirectory(prefix="omega_sb_probe_") as td:
                res = cls._run_internal(
                    workspace_root=pathlib.Path(td),
                    command=["/usr/bin/python3", "-c", probe_code],
                    readonly_workspace=True,
                    readonly_subpaths=[],
                    limits=SandboxLimits(timeout_sec=10.0, cpu_sec=5),
                    skip_probe=True,
                )
            if res.exit_code == 0 and res.stdout.strip():
                info = json.loads(res.stdout.strip().splitlines()[-1])
                all_ok = (
                    info.get("uid") == 65534
                    and info.get("euid") == 65534
                    and info.get("gid") == 65534
                    and info.get("egid") == 65534
                    and info.get("no_mnt") is True
                    and info.get("caps_zero") is True
                    and info.get("nnp") is True
                    and info.get("seccomp") is True
                    and info.get("remount_blocked") is True
                    and info.get("unshare_blocked") is True
                    and info.get("x32_unshare_blocked") is True
                    and info.get("clone_newnet_blocked") is True
                    and info.get("rootfs_ro") is True
                    and info.get("usr_submounts_ro") is True
                )
                if all_ok:
                    cls._probe_cache = (
                        True,
                        "Linux unshare+pivot_root(RO/noexec)+recursive-RO+uid65534+cap0+seccomp-BPF(strict-ABI/no-x32/full-NS)+net+pid+rlimit verified",
                    )
                else:
                    cls._probe_cache = (False, f"Sandbox privilege/seccomp/mount invariants failed: {info}")
            else:
                cls._probe_cache = (False, f"Sandbox probe failed: rc={res.exit_code} stderr={res.stderr.strip()}")
        except Exception as exc:
            cls._probe_cache = (False, f"Sandbox probe exception: {exc}")
        return cls._probe_cache

    @classmethod
    def require_available(cls) -> None:
        ok, detail = cls.probe()
        if not ok:
            raise SandboxUnavailableError(
                f"FAIL-CLOSED: OS-level execution sandbox unavailable ({detail}). "
                "Bare subprocess fallback is strictly forbidden."
            )

    @classmethod
    def run_python(
        cls,
        workspace_root: pathlib.Path,
        python_args: list[str],
        *,
        readonly_workspace: bool = False,
        readonly_subpaths: list[str] | None = None,
        limits: SandboxLimits | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
        cancel_poll_interval_sec: float = 0.05,
        cancel_grace_sec: float = 0.25,
    ) -> SandboxResult:
        cls.require_available()
        return cls._run_internal(
            workspace_root=workspace_root,
            command=["/usr/bin/python3", *python_args],
            readonly_workspace=readonly_workspace,
            readonly_subpaths=readonly_subpaths or [],
            limits=limits or SandboxLimits(),
            skip_probe=True,
            cancel_token=cancel_token,
            cancel_poll_interval_sec=cancel_poll_interval_sec,
            cancel_grace_sec=cancel_grace_sec,
        )

    @classmethod
    def _validate_ro_subpaths(cls, ws: pathlib.Path, readonly_subpaths: list[str]) -> list[str]:
        validated: list[str] = []
        for rel in readonly_subpaths:
            try:
                parts = validate_relative_parts(rel)
            except PathEscapeError as exc:
                raise SandboxUnavailableError(f"Invalid readonly_subpath {rel!r}: {exc}") from exc
            if not parts:
                continue
            try:
                parent_fd = open_confined_dir_fd(ws, parts[:-1], create=False)
                os.close(parent_fd)
            except PathEscapeError:
                cand_parent = ws.joinpath(*parts[:-1])
                if cand_parent.exists() or cand_parent.is_symlink():
                    raise SandboxUnavailableError(f"Unsafe symlink component in readonly_subpath {rel!r}")
            cand = ws.joinpath(*parts)
            if cand.is_symlink():
                raise SandboxUnavailableError(f"Refused symlink in readonly_subpath {rel!r}")
            validated.append("/".join(parts))
        return validated

    @classmethod
    def _run_internal(
        cls,
        *,
        workspace_root: pathlib.Path,
        command: list[str],
        readonly_workspace: bool,
        readonly_subpaths: list[str],
        limits: SandboxLimits,
        skip_probe: bool = False,
        cancel_token: CancellationTokenProtocol | None = None,
        cancel_poll_interval_sec: float = 0.05,
        cancel_grace_sec: float = 0.25,
    ) -> SandboxResult:
        if not skip_probe:
            cls.require_available()
        ws = pathlib.Path(workspace_root).resolve()
        if not ws.is_dir():
            raise SandboxUnavailableError(f"Sandbox workspace does not exist: {ws}")
        safe_ro_subpaths = cls._validate_ro_subpaths(ws, readonly_subpaths)

        # Pre-launch cooperative cancellation check: spawn zero child processes if already cancelled
        pre_cancelled, pre_reason = check_cancel_token(cancel_token)
        if pre_cancelled:
            return SandboxResult(
                exit_code=-15,
                stdout="",
                stderr="",
                timed_out=False,
                duration_sec=0.0,
                backend=cls.BACKEND_ID,
                cancelled=True,
                cancel_reason=pre_reason,
            )

        cfg_payload = {
            "ws_host": str(ws),
            "ws_readonly": bool(readonly_workspace),
            "ro_subpaths": safe_ro_subpaths,
            "cpu_sec": int(limits.cpu_sec),
            "mem_mb": int(limits.memory_mb),
            "fsize_mb": int(limits.max_file_size_mb),
            "nofile": int(limits.max_open_files),
            "tmpfs_mb": int(limits.tmpfs_mb),
            "seccomp_wrapper": _SECCOMP_EXEC_WRAPPER,
            "cmd": list(command),
        }

        # D-A02-06: Pass bootstrap script & JSON config over unlinked anonymous TemporaryFile fds
        # (closed in PID 1 BEFORE pivot_root) so /proc/1/cmdline discloses zero host paths or config.
        boot_fh = tempfile.TemporaryFile(prefix=".omega_sb_boot_")
        cfg_fh = tempfile.TemporaryFile(prefix=".omega_sb_cfg_")
        try:
            boot_fh.write(_BOOTSTRAP_TEMPLATE.encode("utf-8"))
            boot_fh.flush()
            boot_fh.seek(0)
            cfg_fh.write(json.dumps(cfg_payload, ensure_ascii=False).encode("utf-8"))
            cfg_fh.flush()
            cfg_fh.seek(0)

            boot_fd = boot_fh.fileno()
            cfg_fd = cfg_fh.fileno()
            boot_loader = (
                f"import os; _fd={boot_fd}; "
                "_src=b''.join(iter(lambda: os.read(_fd, 65536), b'')); "
                "os.close(_fd); exec(_src)"
            )
            unshare_cmd = [
                "/usr/bin/unshare",
                "-r",
                "-m",
                "-n",
                "-p",
                "-i",
                "-u",
                "--fork",
                "/usr/bin/python3",
                "-c",
                boot_loader,
                str(cfg_fd),
            ]
            bootstrap_env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
            t0 = time.perf_counter()
            proc = subprocess.Popen(
                unshare_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=bootstrap_env,
                start_new_session=True,
                pass_fds=(boot_fd, cfg_fd),
                close_fds=True,
            )
        finally:
            boot_fh.close()
            cfg_fh.close()

        timed_out = False
        cancelled = False
        cancel_reason: str | None = None
        timeout_budget = max(0.2, float(limits.timeout_sec))

        if cancel_token is None:
            try:
                stdout, stderr = proc.communicate(timeout=timeout_budget)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_group(proc.pid, signal.SIGKILL)
                stdout, stderr = proc.communicate(timeout=5)
                rc = -9
            finally:
                _kill_process_group(proc.pid, signal.SIGKILL)
                _wait_process_group_gone(proc.pid, max_wait_sec=1.0)
        else:
            # Drain stdout/stderr asynchronously in daemon threads to prevent pipe buffer deadlocks
            # while polling cooperative cancel_token and enforcing hard timeout_sec.
            out_buf: list[str] = []
            err_buf: list[str] = []

            def _drain(stream, bucket: list[str]) -> None:
                try:
                    if stream is not None:
                        bucket.append(stream.read())
                except Exception:
                    pass

            t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf), daemon=True)
            t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf), daemon=True)
            t_out.start()
            t_err.start()

            deadline = t0 + timeout_budget
            poll_step = max(0.01, min(float(cancel_poll_interval_sec), 0.25))
            grace = max(0.05, min(float(cancel_grace_sec), 2.0))
            rc = -1

            try:
                while True:
                    is_canc, c_reason = check_cancel_token(cancel_token)
                    if is_canc:
                        cancelled = True
                        cancel_reason = c_reason
                        _kill_process_group(proc.pid, signal.SIGTERM)
                        try:
                            proc.wait(timeout=grace)
                        except subprocess.TimeoutExpired:
                            pass
                        _kill_process_group(proc.pid, signal.SIGKILL)
                        try:
                            proc.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            pass
                        rc = proc.returncode if (proc.returncode is not None and proc.returncode != 0) else -15
                        break

                    rem = deadline - time.perf_counter()
                    if rem <= 0.0:
                        timed_out = True
                        _kill_process_group(proc.pid, signal.SIGKILL)
                        try:
                            proc.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            pass
                        rc = -9
                        break

                    try:
                        rc = proc.wait(timeout=min(poll_step, rem))
                        break
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                # Unconditionally SIGKILL entire process group including PID 1 of the child PID namespace;
                # Linux kernel atomically SIGKILLs all descendants (including setsid/SIG_IGN grandchildren).
                _kill_process_group(proc.pid, signal.SIGKILL)
                _wait_process_group_gone(proc.pid, max_wait_sec=1.0)
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
                t_out.join(timeout=2.0)
                t_err.join(timeout=2.0)
                for strm in (proc.stdout, proc.stderr):
                    if strm is not None:
                        try:
                            strm.close()
                        except Exception:
                            pass

            stdout = "".join(out_buf)
            stderr = "".join(err_buf)

        return SandboxResult(
            exit_code=rc,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            duration_sec=round(time.perf_counter() - t0, 4),
            backend=cls.BACKEND_ID,
            cancelled=cancelled,
            cancel_reason=cancel_reason,
        )


__all__ = [
    "INTERFACE_ID",
    "INTERFACE_VERSION",
    "LinuxNamespaceSandbox",
    "SandboxLimits",
    "SandboxResult",
    "SandboxUnavailableError",
]
