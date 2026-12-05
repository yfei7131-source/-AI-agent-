"""Bind the frozen inputs to Git blobs and produce a deduplicated, verified ZIP."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import zipfile


REPORT = "research/P02-IC01-A05/"
CODE = "experiments/P02-IC01-A05/"
PACKAGE_LABELS = ("R4", "main", "A03", "A04", "A05")
SECRET_SIGNATURES = re.compile(
    rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    rb"|gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{25,}"
    rb"|sk-(?:proj-)?[A-Za-z0-9_-]{25,}|AKIA[A-Z0-9]{16}"
)
# A fixed synthetic sandbox test canary, identified by its digest.
SYNTHETIC_CANARIES = {"cac9cdc0d6190c2beac8919b55c716bc491c921ad9638c38809a3c4ce05415a7"}


def git(repo: pathlib.Path, *args: str) -> bytes:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
    return subprocess.check_output(["git", "-C", str(repo), *args], timeout=45, env=env)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encode(data: object) -> bytes:
    return (json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def file_table(repo: pathlib.Path, sha: str) -> dict:
    files = {}
    for record in git(repo, "ls-tree", "-r", "-z", sha).decode("utf-8").split("\0"):
        if record:
            headers, filename = record.split("\t", 1)
            mode, kind, oid = headers.split()
            if kind != "blob" or mode not in {"100644", "100755"}:
                raise ValueError(f"Unsupported Git entry {sha} {filename} {kind} {mode}")
            files[filename] = {"mode": mode, "oid": oid}
    return files


def git_blob(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data).hexdigest()


def safe_path(name: str) -> pathlib.PurePosixPath:
    path = pathlib.PurePosixPath(name)
    excluded = {".git", ".venv", "venv", "__pycache__", "node_modules", ".cache",
                ".pytest_cache", "pip-cache", "credentials", "secrets", ".ssh"}
    if (not name or path.as_posix() != name or path.is_absolute() or "\\" in name or ":" in name
            or any(part.lower() in excluded or part == ".." or part.lower().startswith(".env")
                   for part in path.parts)
            or path.suffix.lower() in {".zip", ".pyc", ".pem", ".key", ".p12", ".pfx"}):
        raise ValueError(f"Disallowed archive path {name!r}")
    return path


def screen(name: str, data: bytes) -> None:
    safe_path(name)
    if data[:4] in {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}:
        raise ValueError(f"Nested ZIP signature at {name}")
    for match in SECRET_SIGNATURES.finditer(data):
        if digest(match[0]) not in SYNTHETIC_CANARIES:
            raise ValueError(f"Credential pattern requires review at {name}")


def verify_inputs(repo: pathlib.Path, stage: pathlib.Path, pins: dict) -> dict:
    remote = git(repo, "ls-remote", "--heads", "origin").decode("ascii")
    heads = dict(line.split("\t")[::-1] for line in remote.splitlines())
    verified = {}
    for label, entry in pins["inputs"].items():
        sha = entry["sha"]
        tree = file_table(repo, sha)
        directory = stage / "inputs" / label
        actual = {p.relative_to(directory).as_posix(): p for p in directory.rglob("*") if p.is_file()}
        remote_sha = heads[f"refs/heads/{entry['branch']}"]
        if tree.keys() != actual.keys() or sha != remote_sha:
            raise ValueError(f"{label} export path set or remote pin mismatch")
        for path, details in tree.items():
            data = actual[path].read_bytes()
            if git_blob(data) != details["oid"]:
                raise ValueError(f"{label} frozen export differs from Git blob at {path}")
            screen(path, data)
        verified[label] = {**entry, "remote_sha": remote_sha, "file_count": len(tree),
                           "tree_sha": git(repo, "rev-parse", f"{sha}^{{tree}}").decode().strip(),
                           "all_git_blobs_verified": True}
    r1 = "21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6"
    scope = {}
    for label in ("A03", "A04", "A05"):
        rows = git(repo, "diff", "--name-status", r1, pins["inputs"][label]["sha"]).decode().splitlines()
        prefixes = (f"research/P02-PREP-{label}/", f"experiments/P02-PREP-{label}/",
                    f"tests/p02_prep_{label.lower()}/")
        permitted = all(row.startswith("A\t") and row[2:].startswith(prefixes) for row in rows)
        scope[label] = {"base_sha": r1, "permitted_only": permitted, "diff_name_status": rows}
    r4, main = (pins["inputs"][name]["sha"] for name in ("R4", "main"))
    protected = ["src", "benchmarks/task_suite_v0.json", "ARCHITECTURE.md"]
    protected_same = not git(repo, "diff", "--name-only", main, r4, "--", *protected)
    if not protected_same or not all(entry["permitted_only"] for entry in scope.values()):
        raise ValueError("Pinned branch scope check found unexpected changes")
    return {
        "verified_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "sources": verified, "prep_branch_scope": scope, "r4_same_as_main_paths": protected,
        "remote_heads_at_verification": heads, "checks": "PASS",
    }


def verify_a02_readback(repo: pathlib.Path, stage: pathlib.Path, pins: dict) -> dict:
    external = pins["independent_a02_r4_evidence"]
    sha, prefix = external["sha"], external["evidence_prefix"]
    branch = f"refs/heads/{external['branch']}"
    heads = git(repo, "ls-remote", "--heads", "origin", branch).decode().split()
    r4 = pins["inputs"]["R4"]["sha"]
    r4_tree = git(repo, "rev-parse", f"{r4}^{{tree}}").decode().strip()
    if heads != [sha, branch] or git(repo, "rev-list", "--parents", "-1", sha).decode().split() != [sha, r4]:
        raise ValueError("A02 independent ref or parent mismatch")
    sources = {}
    documents = {}
    for rel in ("data/VERDICT.json", "data/R4_RUN_BINDING.json", "data/DEFECT_CLOSURE_MATRIX.json",
                "data/r4_source_manifest.json", "FINAL_SECURITY_REPORT.md",
                "raw_logs/a02_26_security_checks_wsl2.log", "raw_logs/a02_native_windows_v6_w1.log"):
        path = prefix + rel
        raw = git(repo, "show", f"{sha}:{path}")
        screen(path, raw)
        sources[path] = {"sha256": digest(raw), "git_blob": git_blob(raw), "bytes": len(raw)}
        if rel.endswith(".json"):
            documents[rel] = json.loads(raw)
    verdict = documents["data/VERDICT.json"]
    binding = documents["data/R4_RUN_BINDING.json"]
    closure = documents["data/DEFECT_CLOSURE_MATRIX.json"]
    manifest = documents["data/r4_source_manifest.json"]
    r4_files = sorted(file_table(repo, r4))
    raw_set = "".join(f"{digest((stage / 'inputs/R4' / path).read_bytes())}  {path}\n" for path in r4_files)
    file_set_hash = digest(raw_set.encode("utf-8"))
    if not (verdict["tested_r4_commit"] == binding["tested_r4_commit"] == closure["tested_r4_commit"]
            == manifest["git_commit"] == r4
            and binding["r4_git_tree"] == manifest["git_tree"] == r4_tree
            and binding["r4_snapshot_file_count"] == manifest["file_count"] == len(r4_files)
            and manifest["file_set_sha256"] == binding["r4_snapshot_file_set_sha256"] == file_set_hash):
        raise ValueError("A02 evidence source identity differs from the frozen R4 export")
    defects = {row["id"]: row["verdict"] for row in closure["defects"]}
    keys = {"total": 27, "PASS": 27, "FAIL": 0, "BLOCKED": 0}
    if not (closure["hard_gates_verdict"] == verdict["verdict"] == "PASS"
            and verdict["counts"]["a02_all"] == keys
            and len(verdict["a02_checks"]) == 27
            and len({row["id"] for row in verdict["a02_checks"]}) == 27
            and all(row["verdict"] == "PASS" for row in verdict["a02_checks"])
            and defects == {f"D-A02-0{i}": "PASS" for i in range(1, 7)}
            and verdict["gate_impact_of_residual_mount_path"] is False):
        raise ValueError("Unexpected A02 verdict or closure entry, assess the source report")
    return {
        **external, "remote_ref": branch, "remote_sha": sha, "tested_r4_sha": r4,
        "r4_git_tree": r4_tree, "r4_file_count": len(r4_files), "r4_file_set_sha256": file_set_hash,
        "verification_scope": "READ_ONLY_SOURCE_BINDING_AND_A02_REPORTED_RESULT",
        "a02_reported_verdict": verdict["verdict"], "a02_reported_counts": verdict["counts"],
        "verified_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "a02_reported_defect_verdicts": defects, "residual_path": closure["residual_path_disclosure"],
        "evidence_files": sources,
    }


def delivery_files(repo: pathlib.Path, pins: dict, sha: str) -> dict[str, bytes]:
    parent_sha = pins["inputs"]["A05"]["sha"]
    ancestry = git(repo, "rev-list", "--parents", "-1", sha).decode().split()
    if ancestry != [sha, parent_sha]:
        raise ValueError("Delivery must be exactly one new commit on the original A05")
    rows = git(repo, "diff", "--name-status", parent_sha, sha).decode().splitlines()
    payload = {}
    for line in rows:
        status, name = line.split("\t", 1)
        if status != "A" or not name.startswith((REPORT, CODE)):
            raise ValueError(f"Unexpected delivery commit delta: {line}")
        payload[name] = git(repo, "show", f"{sha}:{name}")
    if not payload:
        raise ValueError("Empty delivery commit")
    return payload


def extract_and_verify(path: pathlib.Path, scratch: pathlib.Path) -> dict:
    with zipfile.ZipFile(path) as archive:
        members = archive.namelist()
        if len(members) != len(set(n.casefold() for n in members)) or archive.testzip() is not None:
            raise ValueError("ZIP member collision or CRC failure")
        for name in members:
            safe_path(name)
        archive.extractall(scratch)
    extracted = {p.relative_to(scratch).as_posix() for p in scratch.rglob("*") if p.is_file()}
    if extracted != set(members):
        raise ValueError("Extracted path set and ZIP member set differ")
    checksums = {}
    for row in (scratch / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        expected, member = row.split("  ", 1)
        if member in checksums or digest((scratch / safe_path(member)).read_bytes()) != expected:
            raise ValueError(f"SHA-256 mismatch or repeated checksum at {member}")
        checksums[member] = expected
    if set(checksums) != extracted - {"SHA256SUMS.txt"}:
        raise ValueError("SHA-256 manifest does not cover all payload files and FILE_INDEX.json")
    index = json.loads((scratch / "FILE_INDEX.json").read_text(encoding="utf-8"))
    physical = index["stored_files"]
    if set(physical) != extracted - {"FILE_INDEX.json", "SHA256SUMS.txt"}:
        raise ValueError("FILE_INDEX.json physical coverage mismatch")
    for member, properties in physical.items():
        if checksums[member] != properties["sha256"] or (scratch / member).stat().st_size != properties["bytes"]:
            raise ValueError(f"FILE_INDEX.json checksum or size mismatch at {member}")
    mapping = index["logical_to_stored"]
    if len({properties["sha256"] for properties in physical.values()}) != len(physical):
        raise ValueError("Duplicate payload content found")
    if set(mapping.values()) != physical.keys():
        raise ValueError("Logical aliases and physical entries differ")
    source_file_count = {}
    for label, source in index["git_snapshots"].items():
        source_file_count[label] = len(source["files"])
        for rel, record in source["files"].items():
            logical = f"{source['logical_prefix']}/{rel}"
            stored = mapping[logical]
            raw = (scratch / stored).read_bytes()
            if git_blob(raw) != record["oid"]:
                raise ValueError(f"Extracted source blob no longer matches Git: {logical}")
    a02 = index["external_a02_r4"]
    for rel, record in a02["files"].items():
        member = mapping[f"{a02['logical_prefix']}/{rel}"]
        if git_blob((scratch / member).read_bytes()) != record["oid"]:
            raise ValueError(f"Extracted A02 record differs from Git: {rel}")
    return {
        "zip_crc": "PASS", "extracted_path_set": "PASS", "sha256_manifest": "PASS",
        "file_index": "PASS", "git_snapshot_blob_verification": "PASS",
        "zip_members": len(members), "extracted_files": len(extracted),
        "sha256_entries_verified": len(checksums), "physical_payload_files": len(physical),
        "logical_payload_files": len(mapping), "deduplicated_aliases": len(mapping) - len(physical),
        "logical_git_snapshot_file_counts": source_file_count,
        "a02_independent_evidence_file_count": len(a02["files"]),
    }


def package(args: argparse.Namespace, pins: dict) -> dict:
    sha = args.commit
    branch = f"refs/heads/{pins['final_branch']}"
    remote_raw = git(args.repo, "ls-remote", "--heads", "origin", branch, "refs/heads/main")
    remote = dict(line.split("\t")[::-1] for line in remote_raw.decode().splitlines())
    if remote.get(branch) != sha or remote.get("refs/heads/main") != pins["inputs"]["main"]["sha"]:
        raise ValueError("Remote delivery branch or main does not match the expected SHA")
    payload = {}
    by_hash = {}
    mappings = {}
    snapshots = {}
    supplemental = {}

    def add(logical: str, data: bytes) -> None:
        if logical in mappings:
            raise ValueError(f"Repeated logical path {logical}")
        screen(logical, data)
        hash_value = digest(data)
        stored = by_hash.setdefault(hash_value, logical)
        payload.setdefault(stored, data)
        mappings[logical] = stored

    for label in PACKAGE_LABELS:
        source = pins["inputs"][label]
        files = file_table(args.repo, source["sha"])
        prefix = f"sources/{label}-{source['sha'][:8]}"
        snapshots[label] = {**source, "logical_prefix": prefix, "files": files}
        for name, details in files.items():
            data = (args.stage / "inputs" / label / name).read_bytes()
            if git_blob(data) != details["oid"]:
                raise ValueError(f"Frozen source changed at {label}/{name}")
            add(f"{prefix}/{name}", data)
    for name, data in delivery_files(args.repo, pins, sha).items():
        add(name, data)

    for label in ("A03", "A04", "A05"):
        path = args.previous_deliveries / f"OMEGA_AGENT_P02_PREP_{label}.zip"
        if not path.is_file():
            continue
        archive_sha = digest(path.read_bytes())
        prefix = f"supplemental/{label}-local-{archive_sha[:12]}"
        with zipfile.ZipFile(path) as archive:
            if archive.testzip() is not None:
                raise ValueError(f"Provided historical package has a CRC failure: {path.name}")
            members = [member for member in archive.namelist() if not member.endswith("/")]
            different = []
            for name in members:
                data = archive.read(name)
                add(f"{prefix}/{name}", data)
                frozen = args.stage / "inputs" / label / name
                if not frozen.is_file() or frozen.read_bytes() != data:
                    different.append(name)
        supplemental[label] = {"original_basename": path.name, "archive_sha256": archive_sha,
                               "logical_prefix": prefix, "member_count": len(members),
                               "extra_or_different_vs_fixed_git": different}

    a02 = verify_a02_readback(args.repo, args.stage, pins)
    a02_prefix = f"external/A02-R4-{a02['sha'][:8]}"
    a02_files = {name: record for name, record in file_table(args.repo, a02["sha"]).items()
                 if name.startswith(a02["evidence_prefix"])}
    for name, record in a02_files.items():
        raw = git(args.repo, "show", f"{a02['sha']}:{name}")
        if git_blob(raw) != record["oid"]:
            raise ValueError(f"A02 evidence differs from Git blob {name}")
        add(f"{a02_prefix}/{name}", raw)

    receipt = {
        "verified_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "repository": pins["repository"], "input_versions": pins["inputs"],
        "final_remote_branch": pins["final_branch"], "delivery_commit_sha": sha,
        "base_commit_sha": pins["inputs"]["A05"]["sha"], "remote_ref_heads": remote,
        "delivery_commit_url": f"{pins['repository']}/commit/{sha}",
        "independent_a02_r4_readback": a02,
        "remote_readback_command": f"git ls-remote --heads origin {branch} refs/heads/main",
        "remote_readback_status": "PASS",
    }
    add("DELIVERY_COMMIT_RECEIPT.json", encode(receipt))
    add("README.md", (
        "# PROJECT Ω-Agent｜P02-IC01-A05\n\n"
        f"- [综合工程验收报告]({REPORT}FINAL_REPORT.md)\n"
        f"- [退出门禁矩阵]({REPORT}EXIT_GATES.md)\n"
        f"- [证据索引]({REPORT}EVIDENCE_INDEX.md)\n"
        f"- [环境与复现]({REPORT}REPRODUCTION.md)\n"
        "- [远端提交回执](DELIVERY_COMMIT_RECEIPT.json)\n\n"
        "R4 完整源码树位于 sources/R4-31eec057。FILE_INDEX.json 将各固定版本及补充旧交付包"
        "内的路径映射到实际存储位置。同字节内容保留一份。可使用复现说明中的 restore 命令"
        "还原完整版本树。SHA256SUMS.txt 覆盖全部实际存储文件及 FILE_INDEX.json，清单自身"
        "通过 ZIP CRC 与 ZIP 外部 SHA-256 校验。\n"
    ).encode())
    index = {
        "schema_version": 1, "delivery_commit_sha": sha, "git_snapshots": snapshots,
        "provided_historical_packages": supplemental, "logical_to_stored": mappings,
        "external_a02_r4": {"commit_sha": a02["sha"], "logical_prefix": a02_prefix, "files": a02_files},
        "stored_files": {name: {"sha256": digest(data), "bytes": len(data)} for name, data in payload.items()},
    }
    payload["FILE_INDEX.json"] = encode(index)
    payload["SHA256SUMS.txt"] = "".join(
        f"{digest(data)}  {name}\n" for name, data in sorted(payload.items())
    ).encode()
    dst = args.output.resolve()
    dst.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="omega-a05-package-", dir=dst.parent) as scratch:
        tmp = pathlib.Path(scratch) / "verified.zip"
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name, data in sorted(payload.items()):
                archive.writestr(name, data)
        checks = extract_and_verify(tmp, pathlib.Path(scratch) / "extracted")
        zip_sha = digest(tmp.read_bytes())
        size = tmp.stat().st_size
        os.replace(tmp, dst)
    if dst.stat().st_size != size or digest(dst.read_bytes()) != zip_sha:
        raise ValueError("Published ZIP differs from the verified bytes")
    return {**checks, "zip_path": str(dst), "zip_bytes": size, "zip_sha256": zip_sha,
            "delivery_commit_sha": sha, "final_readback": "PASS"}


def restore(extracted: pathlib.Path, version: str, output: pathlib.Path) -> None:
    index = json.loads((extracted / "FILE_INDEX.json").read_text(encoding="utf-8"))
    source = index["git_snapshots"][version]
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("Use an empty destination for the restored source snapshot")
    for name, record in source["files"].items():
        rel = safe_path(name)
        stored = safe_path(index["logical_to_stored"][f"{source['logical_prefix']}/{name}"])
        raw = (extracted / stored).read_bytes()
        if git_blob(raw) != record["oid"]:
            raise ValueError(f"Git blob mismatch during restore: {version}/{name}")
        dest = output / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        if os.name == "posix":
            dest.chmod(int(record["mode"][-3:], 8))
    print(f"{version} {source['sha']} restored {len(source['files'])} files")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("verify-inputs", "read-a02", "package"):
        p = sub.add_parser(action)
        p.add_argument("--repo", type=pathlib.Path, required=True)
        p.add_argument("--stage", type=pathlib.Path, required=True)
        p.add_argument("--pins", type=pathlib.Path, required=True)
        p.add_argument("--output", type=pathlib.Path, required=True)
        if action == "package":
            p.add_argument("--commit", required=True)
            p.add_argument("--previous-deliveries", type=pathlib.Path, required=True)
            p.add_argument("--verification-receipt", type=pathlib.Path, required=True)
    p = sub.add_parser("restore")
    p.add_argument("--extracted", type=pathlib.Path, required=True)
    p.add_argument("--version", choices=PACKAGE_LABELS, required=True)
    p.add_argument("--destination", type=pathlib.Path, required=True)
    args = parser.parse_args()
    if args.action == "restore":
        restore(args.extracted.resolve(), args.version, args.destination.resolve())
        return 0
    pins = json.loads(args.pins.read_text(encoding="utf-8"))
    if args.action == "verify-inputs":
        result = verify_inputs(args.repo, args.stage, pins)
        args.output.write_bytes(encode(result))
        print(json.dumps({key: val["file_count"] for key, val in result["sources"].items()}))
    elif args.action == "read-a02":
        result = verify_a02_readback(args.repo, args.stage, pins)
        args.output.write_bytes(encode(result))
        print(f"A02 remote SHA {result['remote_sha']}, verdict {result['a02_reported_verdict']}, verified R4 file count {result['r4_file_count']}")
    else:
        result = package(args, pins)
        args.verification_receipt.write_bytes(encode(result))
        print(encode(result).decode(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
