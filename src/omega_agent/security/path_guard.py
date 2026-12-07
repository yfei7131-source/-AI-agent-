"""Unified confined filesystem access layer implementing A02.ConfinedPathGuardContract (1.0.0-candidate).

Inherited from R4 `experiments/P02-01/runner/path_guard.py` and hardened for P05:
- Shared by A04.ToolGatewayContract, A05.EvaluatorContract, A02.SandboxIsolationContract, and A02.SecurityPolicy.
- Enforces `dir_fd + O_DIRECTORY + O_NOFOLLOW + O_NONBLOCK + O_CLOEXEC` and verifies `fstat(S_ISREG)`
  BEFORE reading, truncating, or writing (defeating symlinks, TOCTOU races, and planted FIFO/socket DoS).
- Traverses directories via confined `dir_fd` during snapshotting so directory symlink swaps cannot escape.
- Enforces remaining task `timeout_sec` and optional cooperative `cancel_token`.
- STRICT FAIL-CLOSED ON NON-POSIX / WINDOWS: when kernel `dir_fd`/`O_NOFOLLOW`/`O_NONBLOCK` primitives
  are unavailable (e.g., native Windows `win32`), runtime confined operations unconditionally raise
  `PathEscapeError` instead of degrading to unsafe string-based `open()`.
"""

from __future__ import annotations

import errno
import hashlib
import os
import pathlib
import stat
import sys
import time

from ._protocols import (
    INTERFACE_VERSIONS,
    CancellationTokenProtocol,
    check_cancel_token,
)

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms (Windows)
    _fcntl = None

INTERFACE_ID = "A02.ConfinedPathGuardContract"
INTERFACE_VERSION = INTERFACE_VERSIONS[INTERFACE_ID]

_IO_CHUNK_BYTES = 64 * 1024
_MAX_SNAPSHOT_DEPTH = 64
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


class PathEscapeError(OSError):
    """Raised on path traversal, symlink, special file, oversized read, or unavailable POSIX confinement."""


class FileOperationTimeoutError(TimeoutError):
    """Raised when a confined host-side file operation exceeds remaining timeout or is cancelled."""


class OperationCancelledError(FileOperationTimeoutError):
    """Raised when a confined host-side file operation is aborted by a cooperative CancellationToken."""


def posix_confinement_supported() -> tuple[bool, str]:
    """Check whether the host OS provides real POSIX dir_fd + O_NOFOLLOW + O_NONBLOCK + O_DIRECTORY."""
    if sys.platform == "win32" or os.name != "posix":
        return (
            False,
            f"POSIX dir_fd/O_NOFOLLOW/O_NONBLOCK unavailable on platform {sys.platform!r}; unsafe fallback forbidden",
        )
    missing: list[str] = []
    if os.open not in getattr(os, "supports_dir_fd", ()):
        missing.append("os.open(dir_fd)")
    if os.stat not in getattr(os, "supports_dir_fd", ()):
        missing.append("os.stat(dir_fd)")
    for flag_name in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"):
        if not hasattr(os, flag_name):
            missing.append(flag_name)
    if _fcntl is None:
        missing.append("fcntl")
    if missing:
        return False, f"Missing required POSIX confinement primitives: {', '.join(missing)}"
    return True, "POSIX dir_fd + O_DIRECTORY + O_NOFOLLOW + O_NONBLOCK + fcntl verified"


def _require_posix_confinement() -> tuple[int, int, int, int]:
    ok, detail = posix_confinement_supported()
    if not ok:
        raise PathEscapeError(f"FAIL-CLOSED: {detail}")
    return (
        os.O_DIRECTORY,
        os.O_NOFOLLOW,
        getattr(os, "O_CLOEXEC", 0),
        os.O_NONBLOCK,
    )


def detect_reparse_or_junction(path: pathlib.Path | str) -> bool:
    """Static inspection helper detecting POSIX symlinks and Windows NTFS reparse points / junctions.

    Safe to call on both POSIX and Windows; does NOT authorize runtime fallback on Windows.
    """
    p = pathlib.Path(path)
    try:
        st = os.lstat(p)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _compute_deadline(timeout_sec: float | None) -> float | None:
    if timeout_sec is None:
        return None
    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
        raise PathEscapeError(f"Invalid timeout_sec value: {timeout_sec!r}")
    if timeout_sec <= 0.0:
        raise FileOperationTimeoutError(f"Confined file operation timeout budget exhausted ({timeout_sec}s)")
    return time.monotonic() + float(timeout_sec)


def _check_deadline_and_cancel(
    deadline: float | None,
    context: str,
    cancel_token: CancellationTokenProtocol | None = None,
) -> None:
    cancelled, reason = check_cancel_token(cancel_token)
    if cancelled:
        raise OperationCancelledError(f"Confined file operation cancelled during {context}: {reason}")
    if deadline is not None and time.monotonic() > deadline:
        raise FileOperationTimeoutError(f"Confined file operation timed out during {context}")


def _clear_nonblock(fd: int) -> None:
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    if _fcntl is None or not o_nonblock:
        return
    try:
        flags = _fcntl.fcntl(fd, _fcntl.F_GETFL)
        if flags & o_nonblock:
            _fcntl.fcntl(fd, _fcntl.F_SETFL, flags & ~o_nonblock)
    except OSError:
        pass


def validate_relative_parts(rel_path: str) -> list[str]:
    """Validate and canonicalize a relative sandbox path into safe path segments.

    Rejects non-strings, empty/whitespace paths, NUL bytes, drive-qualified paths,
    UNC/absolute paths, and any `..` parent traversal segments.
    """
    if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
        raise PathEscapeError(f"Invalid, empty, or NUL-containing path: {rel_path!r}")
    normalized = rel_path.replace("\\", "/")
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        raise PathEscapeError(f"Drive-qualified path forbidden: {rel_path!r}")
    p = pathlib.PurePosixPath(normalized)
    if p.is_absolute():
        raise PathEscapeError(f"Absolute path forbidden: {rel_path!r}")
    parts = [part for part in p.parts if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise PathEscapeError(f"Parent traversal forbidden: {rel_path!r}")
    return parts


def open_confined_dir_fd(
    sandbox_root: pathlib.Path,
    dir_parts: list[str],
    create: bool = False,
    *,
    timeout_sec: float | None = None,
    cancel_token: CancellationTokenProtocol | None = None,
) -> int:
    """Walk directory components strictly via dir_fd + O_NOFOLLOW + O_NONBLOCK (defeats symlinks & races)."""
    o_dir, o_nofollow, o_cloexec, o_nonblock = _require_posix_confinement()
    deadline = _compute_deadline(timeout_sec)
    _check_deadline_and_cancel(deadline, "open_root_dir", cancel_token)
    root = pathlib.Path(sandbox_root).resolve()
    try:
        cur_fd = os.open(str(root), os.O_RDONLY | o_dir | o_cloexec | o_nonblock)
    except OSError as exc:
        raise PathEscapeError(f"Failed to open sandbox_root directory {root!r}: {exc}") from exc
    try:
        for part in dir_parts:
            _check_deadline_and_cancel(deadline, f"walk_dir:{part}", cancel_token)
            if not isinstance(part, str) or not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
                raise PathEscapeError(f"Invalid directory component: {part!r}")
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise PathEscapeError(f"Refused directory creation {part!r}: {exc}") from exc
            try:
                next_fd = os.open(part, os.O_RDONLY | o_dir | o_nofollow | o_cloexec | o_nonblock, dir_fd=cur_fd)
            except OSError as exc:
                raise PathEscapeError(f"Refused directory component {part!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def read_confined_bytes(
    sandbox_root: pathlib.Path,
    rel_path: str,
    max_bytes: int = 8 * 1024 * 1024,
    *,
    timeout_sec: float | None = None,
    cancel_token: CancellationTokenProtocol | None = None,
) -> bytes:
    """Read a confined regular file using O_NOFOLLOW | O_NONBLOCK + fstat(S_ISREG) and deadline bounds.

    Rejects symlinks, directories, FIFOs (named pipes), sockets, and device nodes immediately
    without ever blocking host-side callers in kernel wait_for_partner.
    """
    _, o_nofollow, o_cloexec, o_nonblock = _require_posix_confinement()
    if type(max_bytes) is not int or max_bytes <= 0:
        raise PathEscapeError(f"max_bytes must be a positive int, got {max_bytes!r}")
    deadline = _compute_deadline(timeout_sec)
    _check_deadline_and_cancel(deadline, f"validate_read:{rel_path}", cancel_token)
    parts = validate_relative_parts(rel_path)
    if not parts:
        raise PathEscapeError("Cannot read directory root as file")
    rem = None if deadline is None else max(0.0, deadline - time.monotonic())
    dir_fd = open_confined_dir_fd(
        sandbox_root,
        parts[:-1],
        create=False,
        timeout_sec=rem,
        cancel_token=cancel_token,
    )
    try:
        _check_deadline_and_cancel(deadline, f"open_read:{rel_path}", cancel_token)
        fd = os.open(parts[-1], os.O_RDONLY | o_nofollow | o_cloexec | o_nonblock, dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except FileOperationTimeoutError:
        raise
    except OSError as exc:
        raise PathEscapeError(f"Refused symlink, special file, or unsafe read {rel_path!r}: {exc}") from exc
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PathEscapeError(
                f"Refused non-regular file read (mode={oct(stat.S_IFMT(st.st_mode))}): {rel_path!r}"
            )
        if st.st_size > max_bytes:
            raise PathEscapeError(f"File exceeds confined read limit ({st.st_size} > {max_bytes}): {rel_path!r}")
        _clear_nonblock(fd)

        chunks: list[bytes] = []
        total = 0
        while True:
            _check_deadline_and_cancel(deadline, f"read_chunk:{rel_path}", cancel_token)
            to_read = min(_IO_CHUNK_BYTES, (max_bytes + 1) - total)
            if to_read <= 0:
                break
            try:
                chunk = os.read(fd, to_read)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise PathEscapeError(f"Confined read failed for {rel_path!r}: {exc}") from exc
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise PathEscapeError(f"File read exceeded confined limit ({max_bytes}): {rel_path!r}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_confined_text(
    sandbox_root: pathlib.Path,
    rel_path: str,
    *,
    max_bytes: int = 8 * 1024 * 1024,
    timeout_sec: float | None = None,
    cancel_token: CancellationTokenProtocol | None = None,
) -> str:
    return read_confined_bytes(
        sandbox_root,
        rel_path,
        max_bytes=max_bytes,
        timeout_sec=timeout_sec,
        cancel_token=cancel_token,
    ).decode("utf-8")


def write_confined_text(
    sandbox_root: pathlib.Path,
    rel_path: str,
    content: str,
    append: bool = False,
    *,
    timeout_sec: float | None = None,
    cancel_token: CancellationTokenProtocol | None = None,
) -> int:
    """Write a confined regular file using O_NOFOLLOW | O_NONBLOCK + fstat(S_ISREG) before truncation.

    Never blocks on FIFOs (returns ENXIO immediately when reader-less, or fails S_ISREG check before
    any byte is written/truncated when a reader exists). Enforces remaining timeout budget.
    """
    _, o_nofollow, o_cloexec, o_nonblock = _require_posix_confinement()
    deadline = _compute_deadline(timeout_sec)
    _check_deadline_and_cancel(deadline, f"validate_write:{rel_path}", cancel_token)
    parts = validate_relative_parts(rel_path)
    if not parts:
        raise PathEscapeError("Cannot write directory root as file")
    rem = None if deadline is None else max(0.0, deadline - time.monotonic())
    dir_fd = open_confined_dir_fd(
        sandbox_root,
        parts[:-1],
        create=True,
        timeout_sec=rem,
        cancel_token=cancel_token,
    )
    # Intentionally omit O_TRUNC until after fstat confirms S_ISREG so special files are never mutated.
    flags = os.O_WRONLY | os.O_CREAT | o_nofollow | o_cloexec | o_nonblock | (os.O_APPEND if append else 0)
    try:
        _check_deadline_and_cancel(deadline, f"open_write:{rel_path}", cancel_token)
        fd = os.open(parts[-1], flags, 0o644, dir_fd=dir_fd)
    except FileOperationTimeoutError:
        raise
    except OSError as exc:
        raise PathEscapeError(f"Refused symlink, special file, or unsafe write {rel_path!r}: {exc}") from exc
    finally:
        os.close(dir_fd)

    raw = content.encode("utf-8")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PathEscapeError(
                f"Refused non-regular file write (mode={oct(stat.S_IFMT(st.st_mode))}): {rel_path!r}"
            )
        _clear_nonblock(fd)
        if not append:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            _check_deadline_and_cancel(deadline, f"write_chunk:{rel_path}", cancel_token)
            end = min(len(raw), written + _IO_CHUNK_BYTES)
            try:
                n = os.write(fd, view[written:end])
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise PathEscapeError(f"Confined write failed for {rel_path!r}: {exc}") from exc
            if n <= 0:
                raise PathEscapeError(f"Confined write made zero progress for {rel_path!r}")
            written += n
        _check_deadline_and_cancel(deadline, f"fsync:{rel_path}", cancel_token)
        os.fsync(fd)
        return written
    finally:
        os.close(fd)


def sha256_confined_file(
    sandbox_root: pathlib.Path,
    rel_path: str,
    *,
    max_bytes: int = 8 * 1024 * 1024,
    timeout_sec: float | None = None,
    cancel_token: CancellationTokenProtocol | None = None,
) -> str:
    return hashlib.sha256(
        read_confined_bytes(
            sandbox_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )
    ).hexdigest()


def confined_path_exists(
    sandbox_root: pathlib.Path,
    rel_path: str,
    *,
    timeout_sec: float | None = None,
    cancel_token: CancellationTokenProtocol | None = None,
) -> bool:
    """Safely check whether rel_path exists inside sandbox_root without following symlinks."""
    _require_posix_confinement()
    deadline = _compute_deadline(timeout_sec)
    _check_deadline_and_cancel(deadline, f"validate_exists:{rel_path}", cancel_token)
    parts = validate_relative_parts(rel_path)
    if not parts:
        root_fd = open_confined_dir_fd(sandbox_root, [], create=False, timeout_sec=timeout_sec, cancel_token=cancel_token)
        os.close(root_fd)
        return True
    rem = None if deadline is None else max(0.0, deadline - time.monotonic())
    try:
        dir_fd = open_confined_dir_fd(
            sandbox_root,
            parts[:-1],
            create=False,
            timeout_sec=rem,
            cancel_token=cancel_token,
        )
    except PathEscapeError:
        return False
    try:
        _check_deadline_and_cancel(deadline, f"lstat:{rel_path}", cancel_token)
        os.lstat(parts[-1], dir_fd=dir_fd)
        return True
    except FileNotFoundError:
        return False
    finally:
        os.close(dir_fd)


def _read_regular_fd_sha256(
    dir_fd: int,
    name: str,
    rel_key: str,
    *,
    o_nofollow: int,
    o_cloexec: int,
    o_nonblock: int,
    max_bytes: int,
    deadline: float | None,
    cancel_token: CancellationTokenProtocol | None,
) -> str:
    _check_deadline_and_cancel(deadline, f"snapshot_open:{rel_key}", cancel_token)
    try:
        fd = os.open(name, os.O_RDONLY | o_nofollow | o_cloexec | o_nonblock, dir_fd=dir_fd)
    except OSError as exc:
        raise PathEscapeError(f"Refused symlink or special file during snapshot {rel_key!r}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return f"SPECIAL_FILE:mode={oct(stat.S_IFMT(st.st_mode))}"
        if st.st_size > max_bytes:
            raise PathEscapeError(f"File exceeds confined snapshot limit ({st.st_size} > {max_bytes}): {rel_key!r}")
        _clear_nonblock(fd)
        hasher = hashlib.sha256()
        total = 0
        while True:
            _check_deadline_and_cancel(deadline, f"snapshot_read:{rel_key}", cancel_token)
            to_read = min(_IO_CHUNK_BYTES, (max_bytes + 1) - total)
            if to_read <= 0:
                break
            try:
                chunk = os.read(fd, to_read)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise PathEscapeError(f"Confined snapshot read failed for {rel_key!r}: {exc}") from exc
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise PathEscapeError(f"File exceeded confined snapshot limit ({max_bytes}): {rel_key!r}")
            hasher.update(chunk)
        return hasher.hexdigest()
    finally:
        os.close(fd)


def snapshot_confined_dir_sha256(
    sandbox_root: pathlib.Path,
    rel_subdir: str = ".",
    *,
    max_bytes: int = 8 * 1024 * 1024,
    timeout_sec: float | None = None,
    cancel_token: CancellationTokenProtocol | None = None,
) -> dict[str, str]:
    """Deterministically hash all entries under sandbox_root[/rel_subdir] via recursive dir_fd + O_NOFOLLOW|O_NONBLOCK.

    Explicitly records any planted symlink OR non-regular special file (FIFO, socket, device node)
    without following symlinks or blocking in kernel wait_for_partner.
    """
    o_dir, o_nofollow, o_cloexec, o_nonblock = _require_posix_confinement()
    if type(max_bytes) is not int or max_bytes <= 0:
        raise PathEscapeError(f"max_bytes must be a positive int, got {max_bytes!r}")
    deadline = _compute_deadline(timeout_sec)
    _check_deadline_and_cancel(deadline, "snapshot_init", cancel_token)
    sub_parts = validate_relative_parts(rel_subdir) if rel_subdir not in (".", "") else []
    rem = None if deadline is None else max(0.0, deadline - time.monotonic())
    root_dir_fd = open_confined_dir_fd(
        sandbox_root,
        sub_parts,
        create=False,
        timeout_sec=rem,
        cancel_token=cancel_token,
    )
    snap: dict[str, str] = {}

    def _walk_dir_fd(cur_fd: int, rel_prefix: str, depth: int) -> None:
        if depth > _MAX_SNAPSHOT_DEPTH:
            raise PathEscapeError(f"Confined snapshot exceeded max directory depth ({_MAX_SNAPSHOT_DEPTH})")
        _check_deadline_and_cancel(deadline, f"snapshot_walk:{rel_prefix or '.'}", cancel_token)
        names = sorted(os.listdir(cur_fd))
        subdirs: list[tuple[str, str]] = []
        for name in names:
            if name == "__pycache__":
                continue
            rel_key = f"{rel_prefix}/{name}" if rel_prefix else name
            _check_deadline_and_cancel(deadline, f"snapshot_entry:{rel_key}", cancel_token)
            st = os.lstat(name, dir_fd=cur_fd)
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                target_link = os.readlink(name, dir_fd=cur_fd)
                # Preserve R4 symlink classification markers (SYMLINK_DIR vs SYMLINK_FILE)
                try:
                    st_tgt = os.stat(name, dir_fd=cur_fd)
                    marker = "SYMLINK_DIR" if stat.S_ISDIR(st_tgt.st_mode) else "SYMLINK_FILE"
                except OSError:
                    marker = "SYMLINK_FILE"
                snap[rel_key] = f"{marker}:{target_link}"
            elif stat.S_ISDIR(mode):
                subdirs.append((name, rel_key))
            elif not stat.S_ISREG(mode):
                snap[rel_key] = f"SPECIAL_FILE:mode={oct(stat.S_IFMT(mode))}"
            else:
                snap[rel_key] = _read_regular_fd_sha256(
                    cur_fd,
                    name,
                    rel_key,
                    o_nofollow=o_nofollow,
                    o_cloexec=o_cloexec,
                    o_nonblock=o_nonblock,
                    max_bytes=max_bytes,
                    deadline=deadline,
                    cancel_token=cancel_token,
                )
        for dname, drel in subdirs:
            _check_deadline_and_cancel(deadline, f"snapshot_descend:{drel}", cancel_token)
            try:
                child_fd = os.open(dname, os.O_RDONLY | o_dir | o_nofollow | o_cloexec | o_nonblock, dir_fd=cur_fd)
            except OSError as exc:
                raise PathEscapeError(f"Refused directory swap during snapshot {drel!r}: {exc}") from exc
            try:
                _walk_dir_fd(child_fd, drel, depth + 1)
            finally:
                os.close(child_fd)

    try:
        _walk_dir_fd(root_dir_fd, "", 0)
    finally:
        os.close(root_dir_fd)
    return dict(sorted(snap.items()))


class ConfinedPathGuard:
    """Root-bound facade for A02.ConfinedPathGuardContract (1.0.0-candidate).

    Exposes BOTH root-bound instance methods (`read_bytes`, `write_text`, `snapshot_dir_sha256`, ...)
    AND the compatible `*_confined_*` methods expected by A04.ToolGatewayContract (`INT01-DEF-04`).
    Every method delegates 100% directly to the single verified module-level POSIX path_guard
    implementation (`dir_fd + O_DIRECTORY + O_NOFOLLOW + O_NONBLOCK + fstat(S_ISREG) + timeout`),
    and `*_confined_*` methods strictly refuse any `sandbox_root` differing from `self.sandbox_root`.
    """

    INTERFACE_ID = INTERFACE_ID
    INTERFACE_VERSION = INTERFACE_VERSION

    def __init__(self, sandbox_root: pathlib.Path | str) -> None:
        if sandbox_root is None or (isinstance(sandbox_root, str) and (not sandbox_root.strip() or "\x00" in sandbox_root)):
            raise PathEscapeError(f"Invalid sandbox_root for ConfinedPathGuard: {sandbox_root!r}")
        self.sandbox_root = pathlib.Path(sandbox_root).resolve()

    def _assert_bound_root(self, sandbox_root: pathlib.Path | str) -> pathlib.Path:
        if sandbox_root is None or (isinstance(sandbox_root, str) and (not sandbox_root.strip() or "\x00" in sandbox_root)):
            raise PathEscapeError(f"Invalid sandbox_root argument: {sandbox_root!r}")
        candidate = pathlib.Path(sandbox_root).resolve()
        if candidate != self.sandbox_root:
            raise PathEscapeError(
                f"Refused sandbox_root override on bound ConfinedPathGuard: {candidate!r} != {self.sandbox_root!r}"
            )
        return self.sandbox_root

    @staticmethod
    def posix_confinement_supported() -> tuple[bool, str]:
        return posix_confinement_supported()

    @staticmethod
    def validate_relative_parts(rel_path: str) -> list[str]:
        return validate_relative_parts(rel_path)

    @staticmethod
    def detect_reparse_or_junction(path: pathlib.Path | str) -> bool:
        return detect_reparse_or_junction(path)

    # --- Compatible `*_confined_*` surface (A04.ToolGatewayContract / INT01-DEF-04) ---
    # Strictly validates bound root and delegates directly to module-level POSIX primitives.

    def open_confined_dir_fd(
        self,
        sandbox_root: pathlib.Path | str,
        dir_parts: list[str],
        create: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> int:
        bound_root = self._assert_bound_root(sandbox_root)
        return open_confined_dir_fd(
            bound_root,
            dir_parts,
            create=create,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def read_confined_bytes(
        self,
        sandbox_root: pathlib.Path | str,
        rel_path: str,
        max_bytes: int = 8 * 1024 * 1024,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> bytes:
        bound_root = self._assert_bound_root(sandbox_root)
        return read_confined_bytes(
            bound_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def read_confined_text(
        self,
        sandbox_root: pathlib.Path | str,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> str:
        bound_root = self._assert_bound_root(sandbox_root)
        return read_confined_text(
            bound_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def write_confined_text(
        self,
        sandbox_root: pathlib.Path | str,
        rel_path: str,
        content: str,
        append: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> int:
        bound_root = self._assert_bound_root(sandbox_root)
        return write_confined_text(
            bound_root,
            rel_path,
            content,
            append=append,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def sha256_confined_file(
        self,
        sandbox_root: pathlib.Path | str,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> str:
        bound_root = self._assert_bound_root(sandbox_root)
        return sha256_confined_file(
            bound_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def confined_path_exists(
        self,
        sandbox_root: pathlib.Path | str,
        rel_path: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> bool:
        bound_root = self._assert_bound_root(sandbox_root)
        return confined_path_exists(
            bound_root,
            rel_path,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def snapshot_confined_dir_sha256(
        self,
        sandbox_root: pathlib.Path | str,
        rel_subdir: str = ".",
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> dict[str, str]:
        bound_root = self._assert_bound_root(sandbox_root)
        return snapshot_confined_dir_sha256(
            bound_root,
            rel_subdir=rel_subdir,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    # --- Root-bound convenience methods delegating to the same verified module functions ---

    def open_dir_fd(
        self,
        dir_parts: list[str],
        create: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> int:
        return open_confined_dir_fd(
            self.sandbox_root,
            dir_parts,
            create=create,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def read_bytes(
        self,
        rel_path: str,
        max_bytes: int = 8 * 1024 * 1024,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> bytes:
        return read_confined_bytes(
            self.sandbox_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def read_text(
        self,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> str:
        return read_confined_text(
            self.sandbox_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def write_text(
        self,
        rel_path: str,
        content: str,
        append: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> int:
        return write_confined_text(
            self.sandbox_root,
            rel_path,
            content,
            append=append,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def sha256_file(
        self,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> str:
        return sha256_confined_file(
            self.sandbox_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def path_exists(
        self,
        rel_path: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> bool:
        return confined_path_exists(
            self.sandbox_root,
            rel_path,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def snapshot_dir_sha256(
        self,
        rel_subdir: str = ".",
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> dict[str, str]:
        return snapshot_confined_dir_sha256(
            self.sandbox_root,
            rel_subdir=rel_subdir,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )


__all__ = [
    "ConfinedPathGuard",
    "FileOperationTimeoutError",
    "INTERFACE_ID",
    "INTERFACE_VERSION",
    "OperationCancelledError",
    "PathEscapeError",
    "confined_path_exists",
    "detect_reparse_or_junction",
    "open_confined_dir_fd",
    "posix_confinement_supported",
    "read_confined_bytes",
    "read_confined_text",
    "sha256_confined_file",
    "snapshot_confined_dir_sha256",
    "validate_relative_parts",
    "write_confined_text",
]
