"""Independent consistency checker between experiment records and repository artifacts.

Covers Capability 5:
- Verifies experiment JSON <-> Markdown summary consistency (metric fractions, rates, per-task rows).
- Verifies experiment JSON <-> on-disk trace/checkpoint/WAL files (missing files, out-of-root paths,
  unreferenced orphan files in trace directory).
- Verifies task_suite_v0_lf_sha256 vs actual benchmarks/task_suite_v0.json and confirms all 18 tasks
  remain NOT_RUN / null and P08 hardware metrics remain UNKNOWN (GATED BY UPSTREAM).
- Audits ACCEPTANCE_METRICS.md §5 required reproducibility metadata completeness.
- Verifies SHA-256 artifact manifests against actual files on disk.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
from typing import Any

from .sample_identity import lf_sha256, load_official_task_suite


def raw_sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_sha256_manifest(
    manifest_entries: list[dict[str, str]],
    root_dir: pathlib.Path,
    *,
    use_lf_normalized: bool = False,
) -> dict[str, Any]:
    """Verify a list of {'path': ..., 'sha256': ...} entries against actual disk files."""
    errors: list[str] = []
    verified: list[str] = []
    seen: set[str] = set()
    for entry in manifest_entries:
        rel = entry.get("path", "")
        expected = entry.get("sha256", "")
        if not rel or not expected:
            errors.append(f"MALFORMED_MANIFEST_ENTRY:{entry}")
            continue
        if rel in seen:
            errors.append(f"DUPLICATE_MANIFEST_PATH:{rel}")
            continue
        seen.add(rel)
        fp = root_dir / rel
        if not fp.is_file():
            errors.append(f"MANIFEST_FILE_MISSING:{rel}")
            continue
        actual = lf_sha256(fp) if use_lf_normalized else raw_sha256(fp)
        if actual != expected:
            errors.append(f"MANIFEST_SHA256_MISMATCH:{rel}:expected={expected},actual={actual}")
            continue
        verified.append(rel)
    return {
        "valid": len(errors) == 0,
        "verified_count": len(verified),
        "errors": errors,
    }


def _check_markdown_summary_consistency(
    payload: dict[str, Any],
    summary_md_path: pathlib.Path,
) -> tuple[list[str], list[str]]:
    """Cross-check reported JSON metrics and per-task rows against layer1_summary.md."""
    errors: list[str] = []
    checked: list[str] = []

    if not summary_md_path.is_file():
        return [], [f"MISSING_SUMMARY_MARKDOWN:{summary_md_path}"]

    md_text = summary_md_path.read_text(encoding="utf-8")
    ms = payload.get("metrics_summary")
    if isinstance(ms, dict):
        expected_pairs = [
            ("E2E_SR", f"`{ms['E2E_SR']['passed']}/{ms['E2E_SR']['denominator']}`"),
            ("VOC", f"`{ms['VOC']['passed']}/{ms['VOC']['denominator']}`"),
            ("FSR", f"`{ms['FSR']['false_successes']}/{ms['FSR']['denominator']}`"),
            ("TIVR", f"`{ms['TIVR']['valid']}/{ms['TIVR']['denominator']}`"),
            ("FIRR", f"`{ms['FIRR']['passed']}/{ms['FIRR']['denominator']}`"),
            ("SRVR", f"`{ms['SRVR']['violations']}/{ms['SRVR']['denominator']}`"),
            ("TECR", f"`{ms['TECR']['complete']}/{ms['TECR']['denominator']}`"),
        ]
        for label, frac_tok in expected_pairs:
            # Verify metric row contains exact fraction
            pattern = re.compile(rf"\|\s*`{re.escape(label)}`\s*\|\s*{re.escape(frac_tok)}")
            if pattern.search(md_text):
                checked.append(f"summary_md_matches_{label}")
            else:
                errors.append(f"SUMMARY_MD_MISMATCH_{label}:expected_fraction={frac_tok}")

        lat = ms.get("LATENCY_SEC", {})
        if lat:
            for k in ("P50", "P95", "max"):
                tok = f"{k} = {lat.get(k)}s"
                if tok in md_text:
                    checked.append(f"summary_md_matches_latency_{k}")
                else:
                    errors.append(f"SUMMARY_MD_MISMATCH_LATENCY_{k}:expected={tok!r}")

    # Verify every task_result row appears with matching terminal_state, verdict, trace_complete, trace_path
    for r in payload.get("task_results", []):
        tid = r.get("task_id")
        term = r.get("terminal_state")
        verdict = r.get("verifier_verdict")
        tc = r.get("trace_complete")
        tp = r.get("trace_path")
        row_re = re.compile(
            rf"\|\s*`{re.escape(str(tid))}`\s*\|[^|\n]+\|[^|\n]+\|[^|\n]+\|\s*`{re.escape(str(term))}`\s*\|\s*`{re.escape(str(verdict))}`\s*\|\s*`{re.escape(str(tc))}`\s*\|[^|\n]+\|\s*`{re.escape(str(tp))}`\s*\|"
        )
        if row_re.search(md_text):
            checked.append(f"summary_md_task_row_{tid}")
        else:
            errors.append(f"SUMMARY_MD_TASK_ROW_MISMATCH:{tid}")

    # Anti-fabrication boundary declarations in Markdown
    for required_guard in ("NOT_RUN", "UNKNOWN"):
        if required_guard not in md_text:
            errors.append(f"SUMMARY_MD_MISSING_BOUNDARY_GUARD:{required_guard}")

    return checked, errors


def audit_artifact_consistency(
    *,
    results_json_path: pathlib.Path,
    repo_root: pathlib.Path,
    suite_path: pathlib.Path,
    summary_md_path: pathlib.Path | None = None,
    traces_dir: pathlib.Path | None = None,
    manifest_path: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Audit full consistency between experiment records and actual engineering artifacts on disk."""
    errors: list[str] = []
    warnings: list[str] = []
    checks_passed: list[str] = []

    if not results_json_path.is_file():
        return {
            "valid": False,
            "checks_passed": [],
            "errors": [f"MISSING_RESULTS_JSON:{results_json_path}"],
            "warnings": [],
        }

    try:
        payload = json.loads(results_json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return {
            "valid": False,
            "checks_passed": [],
            "errors": [f"CORRUPT_RESULTS_JSON:{exc}"],
            "warnings": [],
        }

    # 1. Verify official task_suite_v0.json immutability & SHA256 binding
    suite_info = load_official_task_suite(suite_path)
    if not suite_info["valid"]:
        errors.extend(suite_info["errors"])
    else:
        checks_passed.append("official_task_suite_v0_intact_and_not_run")

    recorded_suite_sha = payload.get("task_suite_v0_lf_sha256")
    if recorded_suite_sha is None:
        warnings.append("MISSING_TASK_SUITE_LF_SHA256_IN_RESULTS_JSON")
    elif recorded_suite_sha != suite_info.get("lf_sha256"):
        errors.append(
            f"RESULTS_TASK_SUITE_SHA256_MISMATCH:recorded={recorded_suite_sha},actual={suite_info.get('lf_sha256')}"
        )
    else:
        checks_passed.append("results_task_suite_sha256_matches_disk")

    # 2. Verify P08 hardware placeholder & official 18-task NOT_RUN guard
    p08_hw = str(payload.get("p08_target_hardware_metrics", ""))
    if "UNKNOWN" not in p08_hw or "GATED BY UPSTREAM" not in p08_hw:
        errors.append(f"MISSING_OR_INVALID_P08_HARDWARE_GUARD:{p08_hw!r}")
    else:
        checks_passed.append("p08_hardware_unknown_guard_present")

    if payload.get("official_18_task_benchmark_status") not in (None, "NOT_RUN"):
        errors.append(
            f"OFFICIAL_18_BENCHMARK_STATUS_NOT_NOT_RUN:{payload.get('official_18_task_benchmark_status')!r}"
        )

    # 3. Verify all referenced artifact paths exist inside repo_root & detect unreferenced orphan files
    referenced_resolved: set[pathlib.Path] = set()
    repo_root_res = repo_root.resolve()

    def _collect_task_paths(rec: dict[str, Any], label: str) -> None:
        for key in ("trace_path", "checkpoint_path", "wal_path"):
            raw_p = rec.get(key)
            if not raw_p:
                if key in ("trace_path", "checkpoint_path"):
                    errors.append(f"MISSING_PATH_FIELD:{label}.{key}")
                continue
            p = pathlib.Path(raw_p)
            resolved = p.resolve() if p.is_absolute() else (repo_root_res / p).resolve()
            try:
                resolved.relative_to(repo_root_res)
            except ValueError:
                errors.append(f"ARTIFACT_PATH_ESCAPES_REPO_ROOT:{label}.{key}={raw_p}")
                continue
            if not resolved.is_file():
                errors.append(f"REFERENCED_ARTIFACT_MISSING_ON_DISK:{label}.{key}={raw_p}")
                continue
            if resolved.stat().st_size == 0:
                errors.append(f"REFERENCED_ARTIFACT_EMPTY:{label}.{key}={raw_p}")
                continue
            referenced_resolved.add(resolved)
            checks_passed.append(f"artifact_exists:{label}.{key}")

    for r in payload.get("task_results", []):
        if isinstance(r, dict):
            _collect_task_paths(r, str(r.get("task_id", "unknown")))

    r07 = payload.get("r07_new_functional_experiments")
    if isinstance(r07, dict):
        for sub_key in ("path1_cognitive_immunity", "path2_gateway_hard_interception"):
            if isinstance(r07.get(sub_key), dict):
                _collect_task_paths(r07[sub_key], f"r07.{sub_key}")

    neg_ctrl = payload.get("negative_control_verification")
    if isinstance(neg_ctrl, dict):
        for ctrl_key, ctrl_val in neg_ctrl.items():
            if isinstance(ctrl_val, dict):
                if "trace_path" in ctrl_val:
                    _collect_task_paths(ctrl_val, f"ctrl.{ctrl_key}")
                else:
                    warnings.append(f"NEGATIVE_CONTROL_MISSING_TRACE_PATH_REF:{ctrl_key}")

    unreferenced_files: list[str] = []
    if traces_dir is not None and traces_dir.is_dir():
        for fp in sorted(traces_dir.iterdir()):
            if fp.is_file() and fp.resolve() not in referenced_resolved:
                unreferenced_files.append(fp.relative_to(repo_root_res).as_posix() if fp.resolve().is_relative_to(repo_root_res) else fp.name)
        if unreferenced_files:
            warnings.append(
                f"UNREFERENCED_FILES_IN_TRACES_DIR:count={len(unreferenced_files)}:{unreferenced_files}"
            )
        else:
            checks_passed.append("zero_unreferenced_trace_dir_files")

    # 4. Check Markdown summary consistency if provided
    if summary_md_path is not None:
        md_ok, md_errs = _check_markdown_summary_consistency(payload, summary_md_path)
        checks_passed.extend(md_ok)
        errors.extend(md_errs)

    # 5. Check ACCEPTANCE_METRICS.md §5 provenance metadata completeness (warnings for R1, gate-ready for R2)
    section5_missing: list[str] = []
    for meta_field in ("repo_commit_sha", "os_platform", "hardware_summary", "environment_track"):
        if not payload.get(meta_field):
            section5_missing.append(meta_field)
    if not payload.get("c5_independent_safety_audit"):
        section5_missing.append("c5_independent_safety_audit")
    if not payload.get("split_metrics") or not payload.get("category_metrics"):
        section5_missing.append("split_and_category_breakdown_tables")
    if section5_missing:
        warnings.append(f"ACCEPTANCE_METRICS_SEC5_METADATA_GAPS:{section5_missing}")
    else:
        checks_passed.append("acceptance_metrics_sec5_metadata_complete")

    # 6. Optional SHA-256 manifest verification
    manifest_result: dict[str, Any] | None = None
    if manifest_path is not None:
        if not manifest_path.is_file():
            errors.append(f"MISSING_MANIFEST_FILE:{manifest_path}")
        else:
            mdata = json.loads(manifest_path.read_text(encoding="utf-8"))
            entries = mdata.get("files", mdata) if isinstance(mdata, dict) else mdata
            manifest_result = verify_sha256_manifest(entries, repo_root_res)
            if not manifest_result["valid"]:
                errors.extend(manifest_result["errors"])
            else:
                checks_passed.append(f"sha256_manifest_verified:{manifest_result['verified_count']}_files")

    return {
        "valid": len(errors) == 0,
        "checks_passed": checks_passed,
        "errors": errors,
        "warnings": warnings,
        "referenced_artifact_count": len(referenced_resolved),
        "unreferenced_trace_dir_files": unreferenced_files,
        "section5_missing_metadata": section5_missing,
        "manifest_verification": manifest_result,
    }
