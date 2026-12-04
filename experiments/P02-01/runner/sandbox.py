"""Real Linux kernel OS-level execution sandbox (R01) with strict fail-closed semantics.

Isolation layers enforced by the Linux kernel (zero third-party packages, zero host config edits):
1. Unprivileged namespaces via `unshare -r -m -n -p -i -u --fork` (User, Mount, Network, PID, IPC, UTS).
2. `pivot_root` into a private tmpfs rootfs + `umount2("/.old_root", MNT_DETACH)` so host
   filesystems (`/mnt`, `/home`, `/etc/passwd`, `/var`, host `/tmp`) do not exist in the mount table.
3. Read-only `MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV` mounts of `/usr`, `/bin`,
   `/lib`, `/lib64`, plus kernel `MS_RDONLY` bind mounts on protected workspace subpaths (e.g., `tests/`).
4. Isolated empty network namespace (`CLONE_NEWNET`) blocking external and host-loopback egress.
5. `PR_SET_NO_NEW_PRIVS` + `resource.setrlimit` (CPU, address space, file size, open FDs).
6. Completely scrubbed minimal environment variables.
7. Process-group + PID-namespace PID 1 `SIGKILL` on timeout, guaranteeing kernel-level cleanup
   of the entire process tree including `setsid()` detached grandchildren.
8. Strict fail-closed: raises `SandboxUnavailableError` if OS isolation is unavailable.
   NEVER falls back to bare `subprocess.run`.
"""

from __future__ import annotations

import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass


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
    backend: str = "linux_unshare_pivot_root_net_pid_rlimit"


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
PR_SET_NO_NEW_PRIVS = 38
SYS_PIVOT_ROOT = 155  # x86_64; fallback checked below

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
    # Args: ws_host, readonly_flag("1"|"0"), ro_subpaths_csv, cpu_sec, mem_mb, fsize_mb, nofile, tmpfs_mb, cmd...
    ws_host = sys.argv[1]
    ws_readonly = sys.argv[2] == "1"
    ro_subpaths = [p for p in sys.argv[3].split("\x1f") if p]
    cpu_sec = int(sys.argv[4])
    mem_mb = int(sys.argv[5])
    fsize_mb = int(sys.argv[6])
    nofile = int(sys.argv[7])
    tmpfs_mb = int(sys.argv[8])
    cmd = sys.argv[9:]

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
        for rel in ro_subpaths:
            full = os.path.realpath(os.path.join(ws_tgt, rel))
            if full.startswith(ws_tgt + os.sep) and os.path.exists(full):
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

    # Lock down privileges and kernel resource limits before execing untrusted code
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(err)}")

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

    # Run as child of PID 1 inside PID namespace so SIGKILL to PID 1 reaps ALL descendants
    child = subprocess.Popen(
        cmd,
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
    """Fail-closed Linux namespace + pivot_root + net + pid + rlimit execution backend."""

    BACKEND_ID = "linux_unshare_pivot_root_net_pid_rlimit"
    _probe_cache: tuple[bool, str] | None = None

    @classmethod
    def probe(cls, force: bool = False) -> tuple[bool, str]:
        if cls._probe_cache is not None and not force:
            return cls._probe_cache
        if sys.platform != "linux":
            cls._probe_cache = (False, f"Unsupported host platform {sys.platform!r}; Linux namespaces required")
            return cls._probe_cache
        try:
            with tempfile.TemporaryDirectory(prefix="omega_sb_probe_") as td:
                res = cls._run_internal(
                    workspace_root=pathlib.Path(td),
                    command=["/usr/bin/python3", "-c", "import os; assert not os.path.exists('/mnt'); print('OK')"],
                    readonly_workspace=True,
                    readonly_subpaths=[],
                    limits=SandboxLimits(timeout_sec=10.0, cpu_sec=5),
                    skip_probe=True,
                )
            if res.exit_code == 0 and "OK" in res.stdout:
                cls._probe_cache = (True, "Linux unshare(user,mount,net,pid,ipc,uts)+pivot_root+rlimit verified")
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
            "\x1f".join(readonly_subpaths),
            str(limits.cpu_sec),
            str(limits.memory_mb),
            str(limits.max_file_size_mb),
            str(limits.max_open_files),
            str(limits.tmpfs_mb),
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
