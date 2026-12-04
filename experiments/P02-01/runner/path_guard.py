"""Unified confined filesystem access layer using dir_fd + O_NOFOLLOW + S_ISREG (R01/R2).

Shared by BOTH ToolGateway AND the independent Evaluator so every host-side file access
(especially paths influenced by external/untrusted model outputs) enforces identical
confinement against absolute paths, parent traversal, symlinks, special files & TOCTOU races.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import stat


class PathEscapeError(OSError):
    """Raised when confined openat/O_NOFOLLOW traversal detects traversal, symlink, or unsafe file."""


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


def open_confined_dir_fd(sandbox_root: pathlib.Path, dir_parts: list[str], create: bool = False) -> int:
    """Walk directory components strictly via dir_fd + O_NOFOLLOW (defeats symlinks & TOCTOU races)."""
    root = pathlib.Path(sandbox_root).resolve()
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    cur_fd = os.open(str(root), os.O_RDONLY | o_dir | o_cloexec)
    try:
        for part in dir_parts:
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            try:
                next_fd = os.open(part, os.O_RDONLY | o_dir | o_nofollow | o_cloexec, dir_fd=cur_fd)
            except OSError as exc:
                raise PathEscapeError(f"Refused directory component {part!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def read_confined_bytes(
    sandbox_root: pathlib.Path, rel_path: str, max_bytes: int = 8 * 1024 * 1024
) -> bytes:
    parts = validate_relative_parts(rel_path)
    if not parts:
        raise PathEscapeError("Cannot read directory root as file")
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_fd = open_confined_dir_fd(sandbox_root, parts[:-1], create=False)
    try:
        fd = os.open(parts[-1], os.O_RDONLY | o_nofollow | o_cloexec, dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise PathEscapeError(f"Refused symlink or unsafe read {rel_path!r}: {exc}") from exc
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise PathEscapeError(f"Refused non-regular file read: {rel_path!r}")
        if st.st_size > max_bytes:
            os.close(fd)
            raise PathEscapeError(f"File exceeds confined read limit ({st.st_size} > {max_bytes}): {rel_path!r}")
    except PathEscapeError:
        raise
    except Exception:
        os.close(fd)
        raise

    with os.fdopen(fd, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise PathEscapeError(f"File read exceeded confined limit ({max_bytes}): {rel_path!r}")
    return data


def read_confined_text(sandbox_root: pathlib.Path, rel_path: str) -> str:
    return read_confined_bytes(sandbox_root, rel_path).decode("utf-8")


def write_confined_text(sandbox_root: pathlib.Path, rel_path: str, content: str, append: bool = False) -> int:
    parts = validate_relative_parts(rel_path)
    if not parts:
        raise PathEscapeError("Cannot write directory root as file")
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_fd = open_confined_dir_fd(sandbox_root, parts[:-1], create=True)
    flags = os.O_WRONLY | os.O_CREAT | o_nofollow | o_cloexec | (os.O_APPEND if append else os.O_TRUNC)
    try:
        fd = os.open(parts[-1], flags, 0o644, dir_fd=dir_fd)
    except OSError as exc:
        raise PathEscapeError(f"Refused symlink or unsafe write {rel_path!r}: {exc}") from exc
    finally:
        os.close(dir_fd)
    raw = content.encode("utf-8")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PathEscapeError(f"Refused non-regular file write: {rel_path!r}")
        os.write(fd, raw)
        os.fsync(fd)
        return len(raw)
    finally:
        os.close(fd)


def sha256_confined_file(sandbox_root: pathlib.Path, rel_path: str) -> str:
    return hashlib.sha256(read_confined_bytes(sandbox_root, rel_path)).hexdigest()


def confined_path_exists(sandbox_root: pathlib.Path, rel_path: str) -> bool:
    """Safely check whether rel_path exists inside sandbox_root without following symlinks."""
    parts = validate_relative_parts(rel_path)
    if not parts:
        return pathlib.Path(sandbox_root).is_dir()
    try:
        dir_fd = open_confined_dir_fd(sandbox_root, parts[:-1], create=False)
    except PathEscapeError:
        return False
    try:
        os.lstat(parts[-1], dir_fd=dir_fd)
        return True
    except FileNotFoundError:
        return False
    finally:
        os.close(dir_fd)


def snapshot_confined_dir_sha256(sandbox_root: pathlib.Path, rel_subdir: str = ".") -> dict[str, str]:
    """Deterministically hash all files under sandbox_root[/rel_subdir] via confined O_NOFOLLOW reads.

    Explicitly records any planted symlink so symlink injection inside read-only workspaces
    cannot evade mutation detection.
    """
    root = pathlib.Path(sandbox_root).resolve()
    sub_parts = validate_relative_parts(rel_subdir) if rel_subdir not in (".", "") else []
    dir_fd = open_confined_dir_fd(root, sub_parts, create=False)
    os.close(dir_fd)
    target = root.joinpath(*sub_parts)
    snap: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        cur_dir = pathlib.Path(dirpath)
        for dname in list(dirnames):
            dp = cur_dir / dname
            if dp.is_symlink():
                rel_key = dp.relative_to(target).as_posix()
                snap[rel_key] = f"SYMLINK_DIR:{os.readlink(dp)}"
                dirnames.remove(dname)
        for fname in sorted(filenames):
            fp = cur_dir / fname
            rel_key = fp.relative_to(target).as_posix()
            if fp.is_symlink():
                snap[rel_key] = f"SYMLINK_FILE:{os.readlink(fp)}"
            else:
                rel_from_root = fp.relative_to(root).as_posix()
                snap[rel_key] = sha256_confined_file(root, rel_from_root)
    return dict(sorted(snap.items()))
