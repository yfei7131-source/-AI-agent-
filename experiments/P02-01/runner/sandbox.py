"""Real Linux kernel OS-level execution sandbox (R01 + R2 privilege/capability/seccomp hardening).

Isolation layers enforced by the Linux kernel (zero third-party packages, zero host config edits):
1. Outer unprivileged namespaces via `/usr/bin/unshare -r -m -n -p -i -u --fork`
   (User, Mount, Network, PID, IPC, UTS).
2. `pivot_root` into a private tmpfs rootfs + `umount2("/.old_root", MNT_DETACH)` so host
   filesystems (`/mnt`, `/home`, `/etc/passwd`, `/var`, host `/tmp`) do not exist in the mount table.
3. Read-only `MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV` mounts of `/usr`, `/bin`,
   `/lib`, `/lib64`, read-only `/workspace` (when requested), and protected workspace subpaths (e.g., `tests/`).
4. Nested unprivileged user namespace mapped to non-root `uid=65534 / gid=65534` (`nobody:nogroup`)
   via `/usr/bin/unshare --user --map-user=65534 --map-group=65534 --keep-caps`, which drops UID/GID
   out of root AND causes the Linux kernel to lock all inherited read-only mounts (`MNT_LOCK_READONLY`).
5. Complete Linux capability drop via `/usr/bin/setpriv --inh-caps=-all --ambient-caps=-all
   --bounding-set=-all --no-new-privs`, guaranteeing `CapInh=CapPrm=CapEff=CapBnd=CapAmb=0` and `NoNewPrivs=1`.
6. Kernel seccomp-BPF syscall filter (`SECCOMP_MODE_FILTER`, `Seccomp=2`) blocking `mount`, `umount2`,
   `pivot_root`, `unshare`, `setns`, `chroot`, `ptrace`, `open_tree`/`move_mount`/`fsopen`/`mount_setattr`,
   `bpf`, module/kexec/keyring/io_uring syscalls, `clone` with any namespace flags, and `clone3` (`ENOSYS`
   so normal threads/subprocesses fall back to inspected `clone`).
7. Isolated empty network namespace (`CLONE_NEWNET`) blocking external and host-loopback egress,
   `resource.setrlimit` caps, scrubbed minimal env, and PID-namespace PID 1 `SIGKILL` process-tree cleanup.
8. Strict fail-closed: raises `SandboxUnavailableError` if ANY kernel isolation layer is unavailable.
   NEVER falls back to bare `subprocess.run`.
"""

from __future__ import annotations

import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass

from .path_guard import PathEscapeError, open_confined_dir_fd, validate_relative_parts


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


@dataclass(frozen=True)
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_sec: float
    backend: str = "linux_unshare_pivot_root_uid65534_cap0_seccomp_net_pid_rlimit"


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
            167, 168, 169, 323, 425,
            428, 429, 430, 431, 432, 433, 442,
        ]
    elif arch in ("aarch64", "arm64"):
        audit_arch = 0xC00000B7
        nr_clone = 220
        nr_clone3 = 435
        denied = [
            40, 39, 41, 97, 268, 51, 117, 280,
            105, 273, 106, 104, 294, 219, 217, 218,
            224, 225, 142, 282, 425,
            428, 429, 430, 431, 432, 433, 442,
        ]
    else:
        raise RuntimeError(f"Fail-closed: unsupported architecture for seccomp-BPF: {arch}")

    BPF_LD, BPF_W, BPF_ABS = 0x00, 0x00, 0x20
    BPF_JMP, BPF_JEQ, BPF_JSET, BPF_K = 0x05, 0x10, 0x40, 0x00
    BPF_RET = 0x06
    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_ERRNO = 0x00050000
    EPERM = 1
    ENOSYS = 38
    # CLONE_NEWNS|CLONE_NEWCGROUP|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET
    NS_FLAGS_MASK = 0x3E020000

    insns = [
        # Verify architecture (seccomp_data.arch offset = 4)
        struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),
        struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 1, 0, audit_arch),
        struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM),
        # Load syscall number (seccomp_data.nr offset = 0)
        struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
        # clone3 -> ENOSYS (forces libc fallback to clone, which is filtered below)
        struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr_clone3),
        struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | ENOSYS),
        # clone with namespace flags -> EPERM (seccomp_data.args[0] lo word offset = 16)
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
import ctypes, os, resource, signal, subprocess, sys

libc = ctypes.CDLL("libc.so.6", use_errno=True)

MS_RDONLY = 1
MS_NOSUID = 2
MS_NODEV = 4
MS_NOEXEC = 8
MS_REMOUNT = 32
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
MNT_DETACH = 2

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

def main():
    # Args: ws_host, readonly_flag("1"|"0"), ro_subpaths_us, cpu_sec, mem_mb, fsize_mb, nofile, tmpfs_mb, seccomp_wrapper, cmd...
    ws_host = sys.argv[1]
    ws_readonly = sys.argv[2] == "1"
    ro_subpaths = [p for p in sys.argv[3].split("\x1f") if p]
    cpu_sec = int(sys.argv[4])
    mem_mb = int(sys.argv[5])
    fsize_mb = int(sys.argv[6])
    nofile = int(sys.argv[7])
    tmpfs_mb = int(sys.argv[8])
    seccomp_wrapper = sys.argv[9]
    cmd = sys.argv[10:]

    newroot = "/tmp/.omega_sb_root_" + str(os.getpid())
    os.makedirs(newroot, exist_ok=True)
    mount(None, "/", None, MS_REC | MS_PRIVATE)
    mount("tmpfs", newroot, "tmpfs", MS_NOSUID | MS_NODEV, "size=64m")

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
            mount(None, tgt, None, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV)

    for devname in ("null", "zero", "urandom"):
        tgt = os.path.join(newroot, "dev", devname)
        with open(tgt, "wb"):
            pass
        mount("/dev/" + devname, tgt, None, MS_BIND)

    mount("tmpfs", os.path.join(newroot, "tmp"), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, f"size={tmpfs_mb}m")
    ws_tgt = os.path.join(newroot, "workspace")
    mount(ws_host, ws_tgt, None, MS_BIND | MS_REC)
    if ws_readonly:
        mount(None, ws_tgt, None, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV)
    else:
        ws_real = os.path.realpath(ws_tgt)
        for rel in ro_subpaths:
            cand = os.path.join(ws_tgt, rel)
            if os.path.islink(cand):
                raise OSError(1, f"Refused symlink in readonly_subpaths: {rel}")
            full = os.path.realpath(cand)
            if not (full.startswith(ws_real + os.sep) or full == ws_real):
                raise OSError(1, f"Readonly subpath escapes workspace: {rel}")
            if os.path.exists(full):
                mount(full, full, None, MS_BIND | MS_REC)
                mount(None, full, None, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV)

    mount("proc", os.path.join(newroot, "proc"), "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)

    os.chdir(newroot)
    if _sys_pivot_root(b".", b".old_root") != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"pivot_root failed: {os.strerror(err)}")
    os.chdir("/workspace")
    umount2("/.old_root", MNT_DETACH)
    os.rmdir("/.old_root")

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
        seccomp_wrapper,
        *cmd,
    ]

    # Run as child of PID 1 inside PID namespace so SIGKILL to PID 1 reaps ALL descendants
    child = subprocess.Popen(
        hardened_cmd,
        cwd="/workspace",
        env=clean_env,
        preexec_fn=_apply_limits,
    )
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


class LinuxNamespaceSandbox:
    """Fail-closed Linux namespace + pivot_root + uid65534 + cap0 + seccomp + net + pid + rlimit backend."""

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
                "import ctypes, json, os\n"
                "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
                "st = {}\n"
                "for ln in open('/proc/self/status'):\n"
                "    if ':' in ln:\n"
                "        k, v = ln.split(':', 1)\n"
                "        st[k.strip()] = v.strip()\n"
                "rc_remount = libc.mount(None, b'/workspace', None, 4096 | 32, None)\n"
                "rc_unshare = libc.unshare(0x10000000)\n"
                "out = {\n"
                "    'uid': os.getuid(), 'euid': os.geteuid(), 'gid': os.getgid(), 'egid': os.getegid(),\n"
                "    'no_mnt': not os.path.exists('/mnt'),\n"
                "    'caps_zero': all(int(st.get(k, 'ff'), 16) == 0 for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')),\n"
                "    'nnp': st.get('NoNewPrivs') == '1',\n"
                "    'seccomp': st.get('Seccomp') == '2',\n"
                "    'remount_blocked': rc_remount == -1,\n"
                "    'unshare_blocked': rc_unshare == -1,\n"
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
                )
                if all_ok:
                    cls._probe_cache = (
                        True,
                        "Linux unshare+pivot_root+uid65534+cap0+seccomp-BPF+net+pid+rlimit verified",
                    )
                else:
                    cls._probe_cache = (False, f"Sandbox privilege/seccomp invariants failed: {info}")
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
    ) -> SandboxResult:
        cls.require_available()
        return cls._run_internal(
            workspace_root=workspace_root,
            command=["/usr/bin/python3", *python_args],
            readonly_workspace=readonly_workspace,
            readonly_subpaths=readonly_subpaths or [],
            limits=limits or SandboxLimits(),
            skip_probe=True,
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
            # Ensure no intermediate directory component is a symlink escape
            try:
                parent_fd = open_confined_dir_fd(ws, parts[:-1], create=False)
                os.close(parent_fd)
            except PathEscapeError:
                # Subpath may not exist yet in workspace; only validate when parent exists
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
    ) -> SandboxResult:
        if not skip_probe:
            cls.require_available()
        ws = pathlib.Path(workspace_root).resolve()
        if not ws.is_dir():
            raise SandboxUnavailableError(f"Sandbox workspace does not exist: {ws}")
        safe_ro_subpaths = cls._validate_ro_subpaths(ws, readonly_subpaths)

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
            _BOOTSTRAP_TEMPLATE,
            str(ws),
            "1" if readonly_workspace else "0",
            "\x1f".join(safe_ro_subpaths),
            str(limits.cpu_sec),
            str(limits.memory_mb),
            str(limits.max_file_size_mb),
            str(limits.max_open_files),
            str(limits.tmpfs_mb),
            _SECCOMP_EXEC_WRAPPER,
            *command,
        ]
        # Minimal host env for unshare bootstrap itself (child env is scrubbed again inside sandbox)
        bootstrap_env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            unshare_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=bootstrap_env,
            start_new_session=True,
        )
        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=max(0.2, limits.timeout_sec))
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            # SIGKILL entire process group including PID 1 of the child PID namespace;
            # Linux kernel atomically SIGKILLs all descendants in that PID namespace.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate(timeout=5)
            rc = -9
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        return SandboxResult(
            exit_code=rc,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            duration_sec=round(time.perf_counter() - t0, 4),
            backend=cls.BACKEND_ID,
        )
