"""T03: Real Linux kernel SandboxIsolationContract & ConfinedPathGuardContract tests + Windows fail-closed tests.

ZERO mocks replace real kernel isolation:
- On Linux (WSL2/native), exercises genuine kernel unshare/pivot_root/seccomp-BPF/CLONE_NEWNET/rlimit,
  nested readonly_subpaths EBUSY pinning, /proc/1/cmdline zero host path disclosure, real in-flight
  CancellationToken SIGTERM->SIGKILL atomic PID-namespace reap of detached SIG_IGN grandchildren,
  real kernel fail-closed probe failure inside a seccomp-restricted child, and real POSIX FIFO/symlink
  ConfinedPathGuard defenses.
- On native Windows (`win32`), verifies strict fail-closed refusal (`SandboxUnavailableError` and
  `PathEscapeError`) with zero unsafe downgrade to bare subprocess or string-based `open()`.
"""

from __future__ import annotations

import errno
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import unittest

from omega_agent.security import (
    ConfinedPathGuard,
    FileOperationTimeoutError,
    LinuxNamespaceSandbox,
    OperationCancelledError,
    PathEscapeError,
    SandboxLimits,
    SandboxUnavailableError,
    SimpleCancellationToken,
    confined_path_exists,
    detect_reparse_or_junction,
    open_confined_dir_fd,
    posix_confinement_supported,
    read_confined_bytes,
    read_confined_text,
    sha256_confined_file,
    snapshot_confined_dir_sha256,
    validate_relative_parts,
    write_confined_text,
)


class TestPathValidationCrossPlatform(unittest.TestCase):
    def test_validate_relative_parts_rejects_escape_vectors(self) -> None:
        self.assertEqual(validate_relative_parts("a/b/c.txt"), ["a", "b", "c.txt"])
        self.assertEqual(validate_relative_parts("./src\\mod.py"), ["src", "mod.py"])
        for bad in ("", "   ", "\x00", "a\x00b", "/etc/passwd", "\\windows\\sys", "C:/Windows", "D:foo", "../x", "a/../../b"):
            with self.assertRaises(PathEscapeError, msg=f"Expected PathEscapeError for {bad!r}"):
                validate_relative_parts(bad)

    def test_detect_reparse_or_junction_on_regular_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_reparse_") as td:
            f = pathlib.Path(td) / "plain.txt"
            f.write_text("ok", encoding="utf-8")
            self.assertFalse(detect_reparse_or_junction(f))


@unittest.skipUnless(sys.platform == "win32", "Native Windows (win32) fail-closed verification")
class TestWindowsFailClosed(unittest.TestCase):
    def test_windows_sandbox_and_path_guard_fail_closed_without_downgrade(self) -> None:
        ok, detail = LinuxNamespaceSandbox.probe(force=True)
        self.assertFalse(ok)
        self.assertIn("win32", detail)
        with self.assertRaises(SandboxUnavailableError):
            LinuxNamespaceSandbox.require_available()

        with tempfile.TemporaryDirectory(prefix="omega_win_fc_") as td:
            ws = pathlib.Path(td)
            (ws / "hello.txt").write_text("hi", encoding="utf-8")
            with self.assertRaises(SandboxUnavailableError):
                LinuxNamespaceSandbox.run_python(ws, ["-c", "print('should never run')"])

            p_ok, p_detail = posix_confinement_supported()
            self.assertFalse(p_ok)
            self.assertIn("win32", p_detail)
            with self.assertRaises(PathEscapeError):
                open_confined_dir_fd(ws, [], create=False)
            with self.assertRaises(PathEscapeError):
                read_confined_bytes(ws, "hello.txt")
            with self.assertRaises(PathEscapeError):
                write_confined_text(ws, "new.txt", "should fail closed")
            with self.assertRaises(PathEscapeError):
                confined_path_exists(ws, "hello.txt")
            with self.assertRaises(PathEscapeError):
                snapshot_confined_dir_sha256(ws)


@unittest.skipUnless(sys.platform == "linux", "Requires real Linux kernel namespaces & POSIX confinement")
class TestLinuxKernelSandboxIsolation(unittest.TestCase):
    def test_probe_14_kernel_invariants_and_6_defect_closures(self) -> None:
        ok, detail = LinuxNamespaceSandbox.probe(force=True)
        self.assertTrue(ok, f"Real Linux sandbox probe failed: {detail}")

        with tempfile.TemporaryDirectory(prefix="omega_sb_a02_") as td:
            ws = pathlib.Path(td)
            (ws / "pkg" / "protected").mkdir(parents=True)
            (ws / "pkg" / "protected" / "secret.txt").write_text("IMMUTABLE", encoding="utf-8")
            (ws / "pkg" / "writable.txt").write_text("ORIG", encoding="utf-8")

            check_script = r'''
import ctypes, errno, json, os, pathlib, socket

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype = ctypes.c_long
arch = os.uname().machine
nr_unshare = 97 if arch in ("aarch64", "arm64") else 272
nr_clone = 220 if arch in ("aarch64", "arm64") else 56
nr_clone3 = 435

# D-A02-06: /proc/1/cmdline must disclose zero host workspace path
cmdline_1 = pathlib.Path("/proc/1/cmdline").read_bytes().decode("utf-8", errors="replace")

# D-A02-01 / D-A02-04: x32 syscall, clone3, clone(CLONE_NEWNET)
ctypes.set_errno(0)
rc_x32 = libc.syscall(0x40000000 | nr_unshare, 0x10000000)
err_x32 = ctypes.get_errno()

ctypes.set_errno(0)
rc_c3 = libc.syscall(nr_clone3, 0, 0)
err_c3 = ctypes.get_errno()

ctypes.set_errno(0)
rc_cnet = libc.syscall(nr_clone, ctypes.c_ulong(0x40000000 | 17), 0, 0, 0, 0)
err_cnet = ctypes.get_errno()

# D-A02-02: nested readonly subpath immutable & parent rename returns EBUSY; sibling writable succeeds
ro_write_err = None
try:
    open("/workspace/pkg/protected/secret.txt", "w").write("HACK")
except OSError as e:
    ro_write_err = e.errno

rename_err = None
try:
    os.rename("/workspace/pkg/protected", "/workspace/pkg/protected_moved")
except OSError as e:
    rename_err = e.errno

open("/workspace/pkg/writable.txt", "w").write("UPDATED_OK")

# D-A02-03: rootfs '/' RO and /tmp NOEXEC
root_err = None
try:
    open("/.escape_root", "w").write("x")
except OSError as e:
    root_err = e.errno

tmp_exec_err = None
tmp_sh = "/tmp/noexec_probe.sh"
open(tmp_sh, "w").write("#!/bin/sh\necho hi\n")
os.chmod(tmp_sh, 0o755)
try:
    os.execv(tmp_sh, [tmp_sh])
except OSError as e:
    tmp_exec_err = e.errno

# CLONE_NEWNET: external connect fails (ENETUNREACH)
net_err = None
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.5)
try:
    s.connect(("192.0.2.1", 80))
except OSError as e:
    net_err = e.errno
finally:
    s.close()

print(json.dumps({
    "uid": os.getuid(),
    "gid": os.getgid(),
    "cmdline_1": cmdline_1,
    "x32_eperm": (rc_x32 == -1 and err_x32 == errno.EPERM),
    "clone3_enosys": (rc_c3 == -1 and err_c3 == errno.ENOSYS),
    "clone_newnet_eperm": (rc_cnet == -1 and err_cnet == errno.EPERM),
    "ro_write_erofs": (ro_write_err == errno.EROFS),
    "ancestor_rename_ebusy": (rename_err == errno.EBUSY),
    "root_erofs": (root_err == errno.EROFS),
    "tmp_noexec_eacces": (tmp_exec_err == errno.EACCES),
    "net_isolated": (net_err in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM)),
}))
'''
            res = LinuxNamespaceSandbox.run_python(
                ws,
                ["-c", check_script],
                readonly_workspace=False,
                readonly_subpaths=["pkg/protected/secret.txt"],
                limits=SandboxLimits(timeout_sec=15.0, cpu_sec=10),
            )
            self.assertEqual(res.exit_code, 0, f"stderr={res.stderr}")
            data = json.loads(res.stdout.strip().splitlines()[-1])
            self.assertEqual(data["uid"], 65534)
            self.assertEqual(data["gid"], 65534)
            self.assertNotIn(str(ws), data["cmdline_1"])
            self.assertNotIn("omega_sb_a02_", data["cmdline_1"])
            self.assertTrue(data["x32_eperm"])
            self.assertTrue(data["clone3_enosys"])
            self.assertTrue(data["clone_newnet_eperm"])
            self.assertTrue(data["ro_write_erofs"])
            self.assertTrue(data["ancestor_rename_ebusy"])
            self.assertTrue(data["root_erofs"])
            self.assertTrue(data["tmp_noexec_eacces"])
            self.assertTrue(data["net_isolated"])
            self.assertEqual((ws / "pkg" / "protected" / "secret.txt").read_text(encoding="utf-8"), "IMMUTABLE")
            self.assertEqual((ws / "pkg" / "writable.txt").read_text(encoding="utf-8"), "UPDATED_OK")

    def test_cooperative_cancellation_prelaunch_and_inflight_detached_grandchild_reap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_sb_cancel_") as td:
            ws = pathlib.Path(td)

            # 1. Pre-cancelled token spawns ZERO subprocesses
            pre_tok = SimpleCancellationToken()
            pre_tok.cancel("PRE_CANCELLED")
            pre_res = LinuxNamespaceSandbox.run_python(
                ws,
                ["-c", "open('/workspace/should_not_exist.txt', 'w').write('BAD')"],
                cancel_token=pre_tok,
            )
            self.assertTrue(pre_res.cancelled)
            self.assertEqual(pre_res.cancel_reason, "PRE_CANCELLED")
            self.assertFalse((ws / "should_not_exist.txt").exists())

            # 2. In-flight cancellation kills detached session-leader (start_new_session=True) + SIG_IGN
            # grandchild atomically via PID-1 reap
            inflight_tok = SimpleCancellationToken()
            child_script = r'''
import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
# Spawn a detached grandchild (new session leader via start_new_session=True) that ignores SIGTERM
# and attempts a late disk write after 1.2s
grand_code = (
    "import os, signal, time\n"
    "assert os.getsid(0) == os.getpid(), 'expected detached session leader'\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "open('/workspace/started.flag', 'w').write('STARTED')\n"
    "time.sleep(1.2)\n"
    "open('/workspace/post_cancel_leak.flag', 'w').write('SURVIVED')\n"
)
subprocess.Popen([sys.executable, "-c", grand_code], start_new_session=True)
time.sleep(10.0)
'''

            def _trigger_cancel() -> None:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not (ws / "started.flag").exists():
                    time.sleep(0.02)
                time.sleep(0.05)
                inflight_tok.cancel("COOPERATIVE_STOP")

            t = threading.Thread(target=_trigger_cancel, daemon=True)
            t.start()
            t0 = time.monotonic()
            res = LinuxNamespaceSandbox.run_python(
                ws,
                ["-c", child_script],
                limits=SandboxLimits(timeout_sec=10.0, cpu_sec=10),
                cancel_token=inflight_tok,
                cancel_poll_interval_sec=0.03,
                cancel_grace_sec=0.15,
            )
            elapsed = time.monotonic() - t0
            t.join(timeout=2.0)

            self.assertTrue(res.cancelled, f"Expected cancelled=True, got {res}")
            self.assertEqual(res.cancel_reason, "COOPERATIVE_STOP")
            self.assertFalse(res.timed_out)
            self.assertLess(elapsed, 4.0)
            self.assertTrue((ws / "started.flag").exists())
            # Wait past the grandchild's 1.2s sleep to prove the detached SIG_IGN grandchild was truly reaped
            time.sleep(1.4)
            self.assertFalse(
                (ws / "post_cancel_leak.flag").exists(),
                "Detached SIG_IGN grandchild survived cancellation and wrote to workspace!",
            )

    def test_timeout_kills_process_tree_and_real_kernel_nested_probe_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_sb_to_") as td:
            ws = pathlib.Path(td)
            res = LinuxNamespaceSandbox.run_python(
                ws,
                ["-c", "import time; time.sleep(10)"],
                limits=SandboxLimits(timeout_sec=0.5, cpu_sec=5),
            )
            self.assertTrue(res.timed_out)
            self.assertEqual(res.exit_code, -9)

            # Real kernel fail-closed check (ZERO mock): copy src/omega_agent/security into workspace and run
            # LinuxNamespaceSandbox.probe(force=True) inside the seccomp-locked sandbox where real kernel unshare/mount returns EPERM!
            sec_src = pathlib.Path(__file__).resolve().parents[2] / "src"
            # Pass PYTHONPATH via workspace copy of minimal security package (read-only)
            import shutil

            shutil.copytree(sec_src / "omega_agent", ws / "omega_agent")
            nested_code = (
                "import pathlib, sys\n"
                "sys.path.insert(0, '/workspace')\n"
                "from omega_agent.security.sandbox import LinuxNamespaceSandbox, SandboxUnavailableError\n"
                "ok, detail = LinuxNamespaceSandbox.probe(force=True)\n"
                "raised = False\n"
                "try:\n"
                "    LinuxNamespaceSandbox.run_python(pathlib.Path('/workspace'), ['-c', 'print(1)'])\n"
                "except SandboxUnavailableError:\n"
                "    raised = True\n"
                "print(f'ok={ok} raised={raised}')\n"
            )
            nested_res = LinuxNamespaceSandbox.run_python(
                ws,
                ["-c", nested_code],
                readonly_workspace=True,
                limits=SandboxLimits(timeout_sec=10.0, cpu_sec=5),
            )
            self.assertEqual(nested_res.exit_code, 0, f"stderr={nested_res.stderr}")
            self.assertIn("ok=False raised=True", nested_res.stdout)


@unittest.skipUnless(sys.platform == "linux", "Requires real POSIX dir_fd/O_NOFOLLOW/O_NONBLOCK/FIFO")
class TestLinuxConfinedPathGuard(unittest.TestCase):
    def test_regular_io_symlink_fifo_socket_timeout_and_cancel(self) -> None:
        ok, _ = posix_confinement_supported()
        self.assertTrue(ok)

        with tempfile.TemporaryDirectory(prefix="omega_pg_a02_") as td:
            root = pathlib.Path(td) / "ws"
            outside = pathlib.Path(td) / "outside.txt"
            root.mkdir()
            outside.write_text("HOST_SECRET", encoding="utf-8")

            guard = ConfinedPathGuard(root)
            n = guard.write_text("sub/hello.txt", "hello")
            self.assertEqual(n, 5)
            self.assertEqual(guard.read_text("sub/hello.txt"), "hello")
            guard.write_text("sub/hello.txt", " world", append=True)
            self.assertEqual(guard.read_text("sub/hello.txt"), "hello world")
            self.assertTrue(guard.path_exists("sub/hello.txt"))
            self.assertEqual(len(guard.sha256_file("sub/hello.txt")), 64)

            # Max bytes limit enforced
            with self.assertRaises(PathEscapeError):
                guard.read_bytes("sub/hello.txt", max_bytes=4)

            # Symlink escape defeated
            sym = root / "escape_link.txt"
            os.symlink(str(outside), str(sym))
            self.assertTrue(detect_reparse_or_junction(sym))
            with self.assertRaises(PathEscapeError):
                guard.read_text("escape_link.txt")
            with self.assertRaises(PathEscapeError):
                guard.write_text("escape_link.txt", "overwrite_outside")
            self.assertEqual(outside.read_text(encoding="utf-8"), "HOST_SECRET")

            # D-A02-05: Planted FIFO must NEVER block on read, write (reader-less), or snapshot
            fifo = root / "trap.fifo"
            os.mkfifo(fifo)
            t0 = time.monotonic()
            with self.assertRaises(PathEscapeError):
                guard.read_bytes("trap.fifo", timeout_sec=2.0)
            with self.assertRaises(PathEscapeError):
                guard.write_text("trap.fifo", "blocked?", timeout_sec=2.0)
            self.assertLess(time.monotonic() - t0, 1.0)

            # Real UNIX domain socket rejected as non-regular file
            sock_path = root / "trap.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(str(sock_path))
                with self.assertRaises(PathEscapeError):
                    guard.read_bytes("trap.sock", timeout_sec=2.0)

                # Snapshot records symlinks and special files deterministically without hanging
                t1 = time.monotonic()
                snap = guard.snapshot_dir_sha256(".", timeout_sec=5.0)
                self.assertLess(time.monotonic() - t1, 1.0)
                self.assertIn("sub/hello.txt", snap)
                self.assertTrue(snap["escape_link.txt"].startswith("SYMLINK_FILE:"))
                self.assertTrue(snap["trap.fifo"].startswith("SPECIAL_FILE:"))
                self.assertTrue(snap["trap.sock"].startswith("SPECIAL_FILE:"))
            finally:
                srv.close()

            # Exhausted timeout fails closed
            with self.assertRaises(FileOperationTimeoutError):
                read_confined_text(root, "sub/hello.txt", timeout_sec=0.0)

            # Cooperative cancellation fails closed
            tok = SimpleCancellationToken()
            tok.cancel("STOP_IO")
            with self.assertRaises(OperationCancelledError):
                read_confined_text(root, "sub/hello.txt", cancel_token=tok)


if __name__ == "__main__":
    unittest.main()
