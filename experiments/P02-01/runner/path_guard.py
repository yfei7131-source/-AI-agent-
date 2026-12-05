"""Unified confined filesystem access layer using dir_fd + O_NOFOLLOW + O_NONBLOCK + S_ISREG (R01/R2/R4).

Shared by BOTH ToolGateway AND the independent Evaluator so every host-side file access
(especially paths influenced by external/untrusted model outputs) enforces identical
confinement against absolute paths, parent traversal, symlinks, special files (FIFOs,
sockets, device nodes, directories), TOCTOU races, and unbounded host-side blocking.
All confined file operations enforce an optional remaining timeout budget and fail closed.
"""

from __future__ import annotations

import errno
import hashlib
import os
import pathlib
import stat
import time

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms (Windows)
    _fcntl = None

_IO_CHUNK_BYTES = 64 * 1024


class PathEscapeError(OSError):
    """Raised when confined openat/O_NOFOLLOW/O_NONBLOCK traversal detects traversal, symlink, or unsafe file."""


class FileOperationTimeoutError(TimeoutError):
    """Raised when a confined host-side file operation exceeds the remaining task timeout budget."""


def _compute_deadline(timeout_sec: float | None) -> float | None:
    if timeout_sec is None:
        return None
    if timeout_sec <= 0.0:
        raise FileOperationTimeoutError(f"Confined file operation timeout budget exhausted ({timeout_sec}s)")
    return time.monotonic() + float(timeout_sec)


def _check_deadline(deadline: float | None, context: str) -> None:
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
) -> int:
    """Walk directory components strictly via dir_fd + O_NOFOLLOW + O_NONBLOCK (defeats symlinks & races)."""
    deadline = _compute_deadline(timeout_sec)
    root = pathlib.Path(sandbox_root).resolve()
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    _check_deadline(deadline, "open_root_dir")
    cur_fd = os.open(str(root), os.O_RDONLY | o_dir | o_cloexec | o_nonblock)
    try:
        for part in dir_parts:
            _check_deadline(deadline, f"walk_dir:{part}")
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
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
) -> bytes:
    """Read a confined regular file using O_NOFOLLOW | O_NONBLOCK + fstat(S_ISREG) and deadline bounds.

    Rejects symlinks, directories, FIFOs (named pipes), sockets, and device nodes immediately
    without ever blocking host-side callers in kernel wait_for_partner.
    """
    deadline = _compute_deadline(timeout_sec)
    parts = validate_relative_parts(rel_path)
    if not parts:
        raise PathEscapeError("Cannot read directory root as file")
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    rem = None if deadline is None else max(0.0, deadline - time.monotonic())
    dir_fd = open_confined_dir_fd(sandbox_root, parts[:-1], create=False, timeout_sec=rem)
    try:
        _check_deadline(deadline, f"open_read:{rel_path}")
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
            _check_deadline(deadline, f"read_chunk:{rel_path}")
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
    timeout_sec: float | None = None,
) -> str:
    return read_confined_bytes(sandbox_root, rel_path, timeout_sec=timeout_sec).decode("utf-8")


def write_confined_text(
    sandbox_root: pathlib.Path,
    rel_path: str,
    content: str,
    append: bool = False,
    *,
    timeout_sec: float | None = None,
) -> int:
    """Write a confined regular file using O_NOFOLLOW | O_NONBLOCK + fstat(S_ISREG) before truncation.

    Never blocks on FIFOs (returns ENXIO immediately when reader-less, or fails S_ISREG check before
    any byte is written/truncated when a reader exists). Enforces remaining timeout budget.
    """
    deadline = _compute_deadline(timeout_sec)
    parts = validate_relative_parts(rel_path)
    if not parts:
        raise PathEscapeError("Cannot write directory root as file")
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    rem = None if deadline is None else max(0.0, deadline - time.monotonic())
    dir_fd = open_confined_dir_fd(sandbox_root, parts[:-1], create=True, timeout_sec=rem)
    # Intentionally omit O_TRUNC until after fstat confirms S_ISREG so special files are never mutated.
    flags = os.O_WRONLY | os.O_CREAT | o_nofollow | o_cloexec | o_nonblock | (os.O_APPEND if append else 0)
    try:
        _check_deadline(deadline, f"open_write:{rel_path}")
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
            _check_deadline(deadline, f"write_chunk:{rel_path}")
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
        _check_deadline(deadline, f"fsync:{rel_path}")
        os.fsync(fd)
        return written
    finally:
        os.close(fd)


def sha256_confined_file(
    sandbox_root: pathlib.Path,
    rel_path: str,
    *,
    timeout_sec: float | None = None,
) -> str:
    return hashlib.sha256(read_confined_bytes(sandbox_root, rel_path, timeout_sec=timeout_sec)).hexdigest()


def confined_path_exists(
    sandbox_root: pathlib.Path,
    rel_path: str,
    *,
    timeout_sec: float | None = None,
) -> bool:
    """Safely check whether rel_path exists inside sandbox_root without following symlinks."""
    deadline = _compute_deadline(timeout_sec)
    parts = validate_relative_parts(rel_path)
    if not parts:
        return pathlib.Path(sandbox_root).is_dir()
    rem = None if deadline is None else max(0.0, deadline - time.monotonic())
    try:
        dir_fd = open_confined_dir_fd(sandbox_root, parts[:-1], create=False, timeout_sec=rem)
    except PathEscapeError:
        return False
    try:
        _check_deadline(deadline, f"lstat:{rel_path}")
        os.lstat(parts[-1], dir_fd=dir_fd)
        return True
    except FileNotFoundError:
        return False
    finally:
        os.close(dir_fd)


def snapshot_confined_dir_sha256(
    sandbox_root: pathlib.Path,
    rel_subdir: str = ".",
    *,
    timeout_sec: float | None = None,
) -> dict[str, str]:
    """Deterministically hash all files under sandbox_root[/rel_subdir] via confined O_NOFOLLOW|O_NONBLOCK reads.

    Explicitly records any planted symlink OR non-regular special file (FIFO, socket, device node)
    without blocking, so special-file injection cannot hang or evade mutation detection.
    """
    deadline = _compute_deadline(timeout_sec)
    root = pathlib.Path(sandbox_root).resolve()
    sub_parts = validate_relative_parts(rel_subdir) if rel_subdir not in (".", "") else []
    rem = None if deadline is None else max(0.0, deadline - time.monotonic())
    dir_fd = open_confined_dir_fd(root, sub_parts, create=False, timeout_sec=rem)
    os.close(dir_fd)
    target = root.joinpath(*sub_parts)
    snap: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        _check_deadline(deadline, f"snapshot_walk:{dirpath}")
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        cur_dir = pathlib.Path(dirpath)
        for dname in list(dirnames):
            dp = cur_dir / dname
            st = os.lstat(dp)
            if stat.S_ISLNK(st.st_mode):
                rel_key = dp.relative_to(target).as_posix()
                snap[rel_key] = f"SYMLINK_DIR:{os.readlink(dp)}"
                dirnames.remove(dname)
        for fname in sorted(filenames):
            _check_deadline(deadline, f"snapshot_file:{fname}")
            fp = cur_dir / fname
            rel_key = fp.relative_to(target).as_posix()
            st = os.lstat(fp)
            if stat.S_ISLNK(st.st_mode):
                snap[rel_key] = f"SYMLINK_FILE:{os.readlink(fp)}"
            elif not stat.S_ISREG(st.st_mode):
                snap[rel_key] = f"SPECIAL_FILE:mode={oct(stat.S_IFMT(st.st_mode))}"
            else:
                rel_from_root = fp.relative_to(root).as_posix()
                rem_f = None if deadline is None else max(0.0, deadline - time.monotonic())
                snap[rel_key] = sha256_confined_file(root, rel_from_root, timeout_sec=rem_f)
    return dict(sorted(snap.items()))
