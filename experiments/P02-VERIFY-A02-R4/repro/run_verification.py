"""Run the original verification commands on verified exports of the fixed commits."""

import argparse
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time


MAIN = "9e438e1da4b206e49cc28ec9ad0912c2b6fc0911"
R4 = "31eec05754944d1c70fde05042ba6ddd97eadb82"
A02 = "fa57f4fcc3c306d068d1bb58262f0c3acaf1b6e3"
A02_DRIVER = "experiments/P02-VERIFY-A02/run_r2_security_verification.py"
LEGACY_LABEL = "cbf2e6ad759843178705f3df33ee7db43cfbf410"


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def tree_entries(repo, commit, paths):
    raw = git(repo, "ls-tree", "--full-tree", "-rz", commit, "--", *paths)
    entries = {}
    for record in raw.strip(b"\x00").split(b"\x00"):
        metadata, name = record.split(b"\t", 1)
        mode, object_type, object_id = metadata.decode("ascii").split()
        if object_type != "blob" or mode not in {"100644", "100755"}:
            raise ValueError(f"Unexpected Git entry {metadata!r} {name!r}")
        entries[name.decode("utf-8")] = (mode, object_id)
    return entries


def manifest_for_tree(root, entries, *, check_mode=True):
    actual_paths = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    if actual_paths != set(entries):
        raise ValueError(
            f"Snapshot file set differs: missing={sorted(set(entries) - actual_paths)} "
            f"extra={sorted(actual_paths - set(entries))}"
        )
    files = []
    for name, (mode, object_id) in sorted(entries.items()):
        path = root / name
        content = path.read_bytes()
        blob = hashlib.sha1(f"blob {len(content)}\x00".encode("ascii") + content).hexdigest()
        if blob != object_id:
            raise ValueError(f"Git blob SHA differs at {name}")
        if check_mode and os.name != "nt" and (path.stat().st_mode & 0o111 != 0) != (mode == "100755"):
            raise ValueError(f"Git executable bit differs at {name}")
        files.append({
            "path": name, "bytes": len(content), "git_mode": mode,
            "git_blob_sha1": blob, "sha256": sha256(content),
        })
    return files


def export(repo, commit, root, paths=()):
    entries = tree_entries(repo, commit, paths)
    archive = git(repo, "archive", "--format=tar", commit, *paths)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        tar.extractall(root, filter="data")
    files = manifest_for_tree(root, entries)
    digest_input = "".join(f"{file['sha256']}  {file['path']}\n" for file in files)
    return {
        "git_commit": commit,
        "git_tree": git(repo, "rev-parse", f"{commit}^{{tree}}").decode().strip(),
        "git_parents": git(repo, "show", "-s", "--format=%P", commit).decode().split(),
        "git_archive_tar_sha256": sha256(archive),
        "file_count": len(files),
        "byte_count": sum(file["bytes"] for file in files),
        "file_set_digest_format": "sha256 of UTF-8 LF lines: <sha256><two spaces><relative path>, sorted by path",
        "file_set_sha256": sha256(digest_input.encode("utf-8")),
        "files": files,
    }


def manifest_entries(manifest):
    return {file["path"]: (file["git_mode"], file["git_blob_sha1"]) for file in manifest["files"]}


def validate_driver(root, manifest):
    driver_path = root / A02_DRIVER
    driver_item = next(item for item in manifest["files"] if item["path"] == A02_DRIVER)
    if sha256(driver_path.read_bytes()) != driver_item["sha256"]:
        raise ValueError("A02 harness bytes differ from the original A02 commit")
    return driver_item["sha256"]


def prepare(scratch, repo):
    for commit in (MAIN, R4, A02):
        resolved = git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()
        if resolved != commit:
            raise ValueError(f"Unexpected revision identity {resolved}")
    git(repo, "merge-base", "--is-ancestor", MAIN, R4)
    native = Path(tempfile.mkdtemp(prefix="omega-a02-r4-", dir="/tmp"))
    r4_root = native / "r4"
    a02_root = native / "r4_with_a02"
    a02_sources = native / "a02_sources"
    windows = scratch / "windows_r4_a02_verified"
    r4 = export(repo, R4, r4_root)
    a02 = export(repo, A02, a02_sources, (
        "experiments/P02-VERIFY-A02/README.md", A02_DRIVER, "tests/p02_verify_a02",
    ))
    for target in (a02_root, windows):
        shutil.copytree(r4_root, target)
        manifest_for_tree(target, manifest_entries(r4), check_mode=target != windows)
        shutil.copytree(a02_sources, target, dirs_exist_ok=True)
        validate_driver(target, a02)
    binding = {
        "verification_id": "P02-01-R4-VERIFY-A02",
        "execution_window": "OMEGA-AGENT-A02-安全与可靠性",
        "bound_at_utc": utc_now(),
        "tested_r4_commit": R4,
        "fixed_main_commit": MAIN,
        "original_a02_commit": A02,
        "r4_git_tree": r4["git_tree"],
        "r4_snapshot_file_count": r4["file_count"],
        "r4_snapshot_file_set_sha256": r4["file_set_sha256"],
        "original_a02_driver_path": A02_DRIVER,
        "original_a02_driver_sha256": validate_driver(a02_root, a02),
        "original_a02_embedded_r2_label": LEGACY_LABEL,
        "legacy_fields": ["target_r2_commit", "verification_id", "Legacy R2 titles"],
        "attribution": "The original A02 labels are preserved verbatim. The clean R4 export supplies every tested product file.",
        "native_linux_work_directory": str(native),
        "native_linux_r4_tree": str(r4_root),
        "native_linux_a02_tree": str(a02_root),
        "native_linux_a02_sources": str(a02_sources),
        "windows_overlay_relative_to_scratch": windows.name,
    }
    write_json(scratch / "data/r4_source_manifest.json", r4)
    write_json(scratch / "data/a02_source_manifest.json", a02)
    write_json(scratch / "data/R4_RUN_BINDING.json", binding)
    print(json.dumps({
        "r4": R4, "tree": r4["git_tree"], "files": r4["file_count"],
        "file_set_sha256": r4["file_set_sha256"], "native": str(native),
        "a02_source_files": a02["file_count"], "a02_driver_sha256": binding["original_a02_driver_sha256"],
    }, ensure_ascii=False))


def capture(scratch, name, cwd, args):
    raw_dir = scratch / "raw_logs"
    raw_dir.mkdir(exist_ok=True)
    log = raw_dir / f"{name}.log"
    started = utc_now()
    clock = time.monotonic()
    command = [sys.executable, "-B", *[str(arg) for arg in args]]
    if os.name == "nt":
        env = {key: os.environ[key] for key in (
            "SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT",
        ) if key in os.environ}
        temp = scratch / "windows_tmp"
        temp.mkdir(exist_ok=True)
        env.update(TEMP=str(temp), TMP=str(temp))
    else:
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    env.update(PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1", TZ="Asia/Shanghai")
    exit_code = None
    execution_error = None
    with log.open("xb") as out:
        try:
            result = subprocess.run(
                command, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT,
                timeout=240, check=False,
            )
            exit_code = result.returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            execution_error = f"{type(exc).__name__}: {exc}"
    receipt = {
        "tested_r4_commit": R4, "command": command, "cwd": str(cwd),
        "started_at_utc": started, "finished_at_utc": utc_now(),
        "wall_seconds": round(time.monotonic() - clock, 6),
        "exit_code": exit_code, "execution_error": execution_error,
        "stdout_and_stderr": log.relative_to(scratch).as_posix(),
        "log_sha256": sha256(log.read_bytes()),
        "platform": platform.platform(), "python_version": sys.version,
        "environment_policy": "Explicit process environment with no inherited API or GitHub credentials",
    }
    write_json(scratch / "data" / f"{name}_execution.json", receipt)
    print(f"{name} exit={exit_code} log_sha256={receipt['log_sha256']}", flush=True)
    return receipt


def verify_overlay(root, r4, a02):
    manifest_for_tree(root, manifest_entries(r4) | manifest_entries(a02))
    validate_driver(root, a02)


def execute(scratch, suite):
    binding = read_json(scratch / "data/R4_RUN_BINDING.json")
    r4 = read_json(scratch / "data/r4_source_manifest.json")
    a02 = read_json(scratch / "data/a02_source_manifest.json")
    if binding["tested_r4_commit"] != R4 or r4["git_commit"] != R4 or a02["git_commit"] != A02:
        raise ValueError("Execution metadata does not match the fixed inputs")
    if suite == "windows":
        root = scratch / binding["windows_overlay_relative_to_scratch"]
        verify_overlay(root, r4, a02)
        output = scratch / "data/a02_original"
        capture(scratch, "a02_native_windows_v6_w1", root, [
            A02_DRIVER, "--windows-fail-closed", "--output-dir", output,
        ])
        verify_overlay(root, r4, a02)
        return
    if sys.platform != "linux" or "WSL2" not in os.uname().release:
        raise ValueError("The Linux suites require the actual WSL2 kernel")
    if suite == "a02":
        root = Path(binding["native_linux_a02_tree"])
        verify_overlay(root, r4, a02)
        capture(scratch, "a02_26_security_checks_wsl2", root, [
            A02_DRIVER, "--output-dir", scratch / "data/a02_original",
        ])
        verify_overlay(root, r4, a02)
        return
    root = Path(binding["native_linux_r4_tree"])
    manifest_for_tree(root, manifest_entries(r4))
    if suite == "autotests":
        capture(scratch, "r4_53_automated_tests_wsl2", root, [
            "-m", "unittest", "discover", "-s", "tests", "-v",
        ])
    else:
        capture(scratch, "r4_14_governance_checks_wsl2", root, [
            "-m", "unittest", "tests/validate_p01_specs.py", "-v",
        ])
    manifest_for_tree(root, manifest_entries(r4))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "autotests", "governance", "a02", "windows"])
    parser.add_argument("--scratch", required=True, type=Path)
    parser.add_argument("--repo", type=Path)
    options = parser.parse_args()
    if options.action == "prepare":
        if options.repo is None:
            parser.error("--repo is required for prepare")
        prepare(options.scratch.resolve(), options.repo)
    else:
        execute(options.scratch.resolve(), options.action)


if __name__ == "__main__":
    main()
