"""Read-only loader for pinned A01 P05-A01-TYPES-READY public contract types.

Verifies the exact pinned A01 commit (dc997c7220a913447d84348622b87eb6fa318ffc),
its fixed parent baseline (9022974ca64fc44665825b83da9873fe45aa3fc3), its exact
two-file write scope (src/omega_agent/__init__.py, src/omega_agent/contracts.py),
and SHA-256 digests before loading into an OS temp directory outside the repository.
In a unified merged repo where src/omega_agent/contracts.py already exists, loads
directly from src/ without staging.
"""

from __future__ import annotations

import atexit
import hashlib
import importlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"

PINNED_MAIN_COMMIT = "9022974ca64fc44665825b83da9873fe45aa3fc3"
PINNED_A01_TYPES_COMMIT = "dc997c7220a913447d84348622b87eb6fa318ffc"
PINNED_A01_TYPES_TREE = "df8cd735aad4a4f92d70643d07a01cc915b1b034"
PINNED_A01_TYPES_SUBJECT = "P05-A01-TYPES-READY"
PINNED_A01_CHECKPOINT_FILES: dict[str, dict[str, str]] = {
    "src/omega_agent/__init__.py": {
        "blob_sha1": "07d5b52740e955238c216bfead6591b14a07d8ff",
        "sha256": "5f582368cffe70df01cb685355ba0a5c98e7ab50870f9ebffe2d889c67cc8b81",
    },
    "src/omega_agent/contracts.py": {
        "blob_sha1": "58ef0d27d83fb53384014cca8a13a634154e418a",
        "sha256": "4cc86524be2f13c14d5f779c79e41aad3671a8ffa5444ceb653f5f5985203bfe",
    },
}

_STAGED_DIR: Path | None = None
_VERIFICATION_RECEIPT: dict[str, Any] | None = None


def _resolve_git_dir_for_platform() -> str | None:
    """Resolve Windows worktree `.git` pointer cleanly when running under WSL2 Linux."""
    dot_git = REPO_ROOT / ".git"
    if not dot_git.is_file():
        return None
    text = dot_git.read_text(encoding="utf-8", errors="replace").strip()
    if not text.lower().startswith("gitdir:"):
        return None
    raw_dir = text.split(":", 1)[1].strip()
    # Translate Windows drive path (e.g. D:/PROJECT_OMEGA_AGENT/.git/worktrees/...) under POSIX WSL2
    if sys.platform != "win32" and len(raw_dir) >= 3 and raw_dir[1] == ":" and raw_dir[2] in ("/", "\\"):
        drive = raw_dir[0].lower()
        rest = raw_dir[3:].replace("\\", "/")
        return f"/mnt/{drive}/{rest}"
    return raw_dir


def _git_bytes(*args: str) -> bytes:
    git_dir = _resolve_git_dir_for_platform()
    if git_dir is not None and sys.platform != "win32":
        return subprocess.check_output(["git", f"--git-dir={git_dir}", *args])
    return subprocess.check_output(["git", "-C", str(REPO_ROOT), *args])


def ensure_a01_public_types_loaded() -> dict[str, Any]:
    """Ensure omega_agent.contracts and omega_agent.planning are importable without duplicating A01 types."""
    global _STAGED_DIR, _VERIFICATION_RECEIPT
    if _VERIFICATION_RECEIPT is not None:
        return dict(_VERIFICATION_RECEIPT)

    direct_contracts = SRC_DIR / "omega_agent" / "contracts.py"
    if direct_contracts.exists():
        if str(SRC_DIR) not in sys.path:
            sys.path.insert(0, str(SRC_DIR))
        importlib.import_module("omega_agent.contracts")
        importlib.import_module("omega_agent.planning")
        _VERIFICATION_RECEIPT = {
            "load_mode": "DIRECT_UNIFIED_REPO_SRC",
            "pinned_a01_commit": PINNED_A01_TYPES_COMMIT,
            "contracts_path": str(direct_contracts),
        }
        return dict(_VERIFICATION_RECEIPT)

    # Isolated parallel branch: cryptographically verify pinned A01 checkpoint commit & extract read-only outside repo
    parent_sha = _git_bytes("rev-parse", f"{PINNED_A01_TYPES_COMMIT}^").decode().strip()
    if parent_sha != PINNED_MAIN_COMMIT:
        raise RuntimeError(
            f"A01 checkpoint parent mismatch: got {parent_sha}, expected {PINNED_MAIN_COMMIT}"
        )

    tree_sha = _git_bytes("rev-parse", f"{PINNED_A01_TYPES_COMMIT}^{{tree}}").decode().strip()
    if tree_sha != PINNED_A01_TYPES_TREE:
        raise RuntimeError(
            f"A01 checkpoint tree mismatch: got {tree_sha}, expected {PINNED_A01_TYPES_TREE}"
        )

    subject = _git_bytes("show", "-s", "--format=%s", PINNED_A01_TYPES_COMMIT).decode().strip()
    if subject != PINNED_A01_TYPES_SUBJECT:
        raise RuntimeError(
            f"A01 checkpoint subject mismatch: got {subject!r}, expected {PINNED_A01_TYPES_SUBJECT!r}"
        )

    changed_files = [
        line.strip()
        for line in _git_bytes(
            "diff", "--name-only", PINNED_MAIN_COMMIT, PINNED_A01_TYPES_COMMIT
        ).decode().splitlines()
        if line.strip()
    ]
    if set(changed_files) != set(PINNED_A01_CHECKPOINT_FILES.keys()) or len(changed_files) != 2:
        raise RuntimeError(
            f"A01 checkpoint diff scope mismatch: got {changed_files}, expected exact 2 public-type files"
        )

    stage_root = Path(tempfile.mkdtemp(prefix="omega_p05_a01_types_ro_"))
    _STAGED_DIR = stage_root
    atexit.register(lambda: shutil.rmtree(stage_root, ignore_errors=True))

    pkg_dir = stage_root / "omega_agent"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    verified_files: dict[str, dict[str, Any]] = {}

    for rel_path, expected in PINNED_A01_CHECKPOINT_FILES.items():
        data = _git_bytes("show", f"{PINNED_A01_TYPES_COMMIT}:{rel_path}")
        blob_sha = _git_bytes("rev-parse", f"{PINNED_A01_TYPES_COMMIT}:{rel_path}").decode().strip()
        raw_sha = hashlib.sha256(data).hexdigest()
        lf_sha = hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
        if blob_sha != expected["blob_sha1"] or raw_sha != expected["sha256"]:
            raise RuntimeError(
                f"A01 checkpoint integrity mismatch on {rel_path}: blob={blob_sha}, sha256={raw_sha}"
            )
        target_name = Path(rel_path).name
        (pkg_dir / target_name).write_bytes(data)
        verified_files[rel_path] = {
            "blob_sha1": blob_sha,
            "raw_sha256": raw_sha,
            "lf_sha256": lf_sha,
            "size_bytes": len(data),
        }

    if str(stage_root) not in sys.path:
        sys.path.insert(0, str(stage_root))
    omega_pkg = importlib.import_module("omega_agent")
    a03_parent = str(SRC_DIR / "omega_agent")
    if a03_parent not in omega_pkg.__path__:
        omega_pkg.__path__.append(a03_parent)

    importlib.import_module("omega_agent.contracts")
    importlib.import_module("omega_agent.planning")

    _VERIFICATION_RECEIPT = {
        "load_mode": "READONLY_PINNED_A01_GIT_CHECKPOINT_OUTSIDE_REPO",
        "pinned_a01_commit": PINNED_A01_TYPES_COMMIT,
        "pinned_a01_parent": parent_sha,
        "pinned_a01_tree": tree_sha,
        "pinned_a01_subject": subject,
        "verified_checkpoint_files": verified_files,
        "staged_temp_dir": str(stage_root),
    }
    return dict(_VERIFICATION_RECEIPT)
