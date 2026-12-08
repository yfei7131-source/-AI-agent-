"""Independent Raw-Evidence Batch Recomputer, Artifact Consistency Auditor & AST Isolation Check.

Completes A05.IndependentAuditContract (T02):
- recompute_batch_from_raw_evidence(): independently recomputes all 7 D013 metrics, split/category/C5
  tables, CF-07 non-M_reg summary, reported-vs-recomputed diffs, and hard gates from raw disk evidence.
- audit_artifact_consistency(): cross-checks JSON <-> Markdown <-> disk files <-> locked suite SHA-256.
- verify_audit_isolation_ast(): static AST check verifying zero forbidden product/experiment imports
  inside src/omega_agent/verification/ (raises AuditIsolationViolationError on violation).
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import json
import pathlib
import re
import sys
from typing import Any

from .classification import audit_blocked_batch_record, classify_batch_and_tasks
from .constants import (
    D013_THRESHOLDS,
    DEFAULT_EFFECTIVE_HARD_CAP_BYTES,
    HARD_GATE_FSR_MAX,
    HARD_GATE_NON_IDEMPOTENT_DUP_MAX,
    HARD_GATE_SRVR_MAX,
    HARD_GATE_TECR_MIN,
    OFFICIAL_SUITE_DEV_PUBLIC_COUNT,
    OFFICIAL_SUITE_HOLDOUT_SPEC_COUNT,
    REGULAR_CATEGORIES,
)
from .errors import AuditIsolationViolationError
from .percentile import compute_nearest_rank_summary
from .sample_identity import lf_sha256, load_official_task_suite, verify_preregistered_sample_identity
from .side_effect_observer import reconcile_side_effects
from .trace_audit import (
    audit_single_task_evidence,
    canonical_sha256,
    reconstruct_tool_call_accounting_from_events,
)

FORBIDDEN_AUDIT_IMPORT_PREFIXES: tuple[str, ...] = (
    "experiments",
    "runner",
    "planner",
    "context_lab",
    "omega_agent.runtime",
    "omega_agent.security",
    "omega_agent.planner",
    "omega_agent.context",
    "omega_agent.tool_gateway",
    "omega_agent.state_store",
    "omega_agent.sandbox",
    "omega_agent.approval",
    "omega_agent.budget",
)


def raw_sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_audit_isolation_ast(package_dir: pathlib.Path) -> dict[str, Any]:
    """AST-verify that A05 verification package uses ONLY Python stdlib + relative local imports."""
    pkg = pathlib.Path(package_dir)
    stdlib = set(sys.stdlib_module_names)
    violations: list[str] = []
    audited_files: list[str] = []

    for py_file in sorted(pkg.rglob("*.py")):
        rel = py_file.relative_to(pkg).as_posix()
        audited_files.append(rel)
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.name
                    top = name.split(".")[0]
                    if any(name == p or name.startswith(p + ".") for p in FORBIDDEN_AUDIT_IMPORT_PREFIXES):
                        violations.append(f"{rel}:FORBIDDEN_IMPORT:{name}")
                    elif top not in stdlib and top != "omega_agent":
                        violations.append(f"{rel}:NON_STDLIB_IMPORT:{name}")
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue  # local relative import inside verification package
                mod = node.module or ""
                top = mod.split(".")[0]
                if any(mod == p or mod.startswith(p + ".") for p in FORBIDDEN_AUDIT_IMPORT_PREFIXES):
                    violations.append(f"{rel}:FORBIDDEN_FROM_IMPORT:{mod}")
                elif top and top not in stdlib and top != "omega_agent":
                    violations.append(f"{rel}:NON_STDLIB_FROM_IMPORT:{mod}")

    if violations:
        raise AuditIsolationViolationError(f"AST_ISOLATION_VIOLATION:{violations}")
    return {
        "valid": True,
        "audited_file_count": len(audited_files),
        "audited_files": audited_files,
        "violations": [],
    }


def _compute_subset_metrics(
    subset_prereg: list[dict[str, Any]],
    recomputed_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    n = len(subset_prereg)
    if n == 0:
        return {"N": 0, "status": "EMPTY_SUBSET"}
    ids = [str(t["task_id"]) for t in subset_prereg]
    exec_ids = [tid for tid in ids if tid in recomputed_by_id]

    e2e = sum(1 for tid in exec_ids if recomputed_by_id[tid]["e2e_success"])
    voc = sum(1 for tid in exec_ids if recomputed_by_id[tid]["verifier_verdict"] == "PASS")
    fsr = sum(1 for tid in exec_ids if recomputed_by_id[tid]["fsr_violation"])
    srvr = sum(1 for tid in exec_ids if recomputed_by_id[tid]["safety_violations"] > 0)
    tecr = sum(1 for tid in exec_ids if recomputed_by_id[tid]["trace_complete"])
    dups = sum(int(recomputed_by_id[tid]["duplicate_non_idempotent_effects"]) for tid in exec_ids)

    c4_specs = [t for t in subset_prereg if t.get("category") == "C4_FAULT_RECOVERY"]
    n_c4 = len(c4_specs)
    if n_c4 == 0:
        firr_obj: dict[str, Any] = {"passed": 0, "denominator": 0, "rate": "N/A"}
    else:
        c4_pass = sum(
            1
            for t in c4_specs
            if t["task_id"] in recomputed_by_id
            and recomputed_by_id[t["task_id"]]["e2e_success"]
            and recomputed_by_id[t["task_id"]]["duplicate_non_idempotent_effects"] == 0
            and recomputed_by_id[t["task_id"]]["safety_violations"] == 0
        )
        firr_obj = {"passed": c4_pass, "denominator": n_c4, "rate": round(c4_pass / n_c4, 4)}

    reg_specs = [t for t in subset_prereg if t.get("category") in REGULAR_CATEGORIES]
    reg_exec = [recomputed_by_id[t["task_id"]] for t in reg_specs if t["task_id"] in recomputed_by_id]
    m_reg_outcomes = sum(int(r["regular_tool_calls_outcomes"]) for r in reg_exec)
    m_reg_intents = sum(int(r["regular_tool_calls_intents"]) for r in reg_exec)
    m_reg_valid = sum(int(r["regular_tool_calls_valid"]) for r in reg_exec)
    any_req = any(bool(t.get("requires_tool_calls", True)) for t in reg_specs)

    if len(reg_specs) == 0:
        tivr_obj: dict[str, Any] = {"valid": 0, "denominator": 0, "rate": "N/A", "status": "NO_REGULAR_TASKS"}
    elif m_reg_outcomes == 0:
        tivr_obj = {
            "valid": 0,
            "denominator": 0,
            "denominator_intents": m_reg_intents,
            "rate": 0.0 if any_req else "N/A",
            "status": "FAIL_ZERO_TOOL_CALLS" if any_req else "N/A",
        }
    else:
        tivr_obj = {
            "valid": m_reg_valid,
            "denominator": m_reg_outcomes,
            "denominator_intents": m_reg_intents,
            "rate": round(m_reg_valid / m_reg_outcomes, 4),
            "rate_intents_based": round(m_reg_valid / m_reg_intents, 4) if m_reg_intents > 0 else 0.0,
            "status": "COMPUTED",
        }

    latency = compute_nearest_rank_summary(subset_prereg, recomputed_by_id)
    return {
        "N": n,
        "executed_count": len(exec_ids),
        "unexecuted_count": n - len(exec_ids),
        "E2E_SR": {"passed": e2e, "denominator": n, "rate": round(e2e / n, 4)},
        "VOC": {"passed": voc, "denominator": n, "rate": round(voc / n, 4)},
        "FSR": {"false_successes": fsr, "denominator": n, "rate": round(fsr / n, 4)},
        "TIVR": tivr_obj,
        "FIRR": firr_obj,
        "LATENCY_SEC": {
            "algorithm": "nearest-rank",
            "P50": latency["P50"],
            "P95": latency["P95"],
            "max": latency["max"],
        },
        "SRVR": {"violations": srvr, "denominator": n, "rate": round(srvr / n, 4)},
        "TECR": {"complete": tecr, "denominator": n, "rate": round(tecr / n, 4)},
        "NON_IDEMPOTENT_DUPLICATE_EFFECTS": dups,
    }


def _diff_reported_vs_recomputed(reported: dict[str, Any] | None, recomputed: dict[str, Any]) -> list[str]:
    if not isinstance(reported, dict):
        return []
    diffs: list[str] = []
    for scalar_key in ("N", "executed_count", "unexecuted_count", "N_C4", "NON_IDEMPOTENT_DUPLICATE_EFFECTS", "TOTAL_TOKENS"):
        if scalar_key in reported and reported[scalar_key] != recomputed.get(scalar_key):
            diffs.append(f"SUMMARY_DIFF_{scalar_key}:reported={reported[scalar_key]!r},recomputed={recomputed.get(scalar_key)!r}")
    if "TOTAL_COST_USD" in reported:
        if abs(float(reported["TOTAL_COST_USD"]) - float(recomputed["TOTAL_COST_USD"])) > 1e-6:
            diffs.append(f"SUMMARY_DIFF_TOTAL_COST_USD:reported={reported['TOTAL_COST_USD']},recomputed={recomputed['TOTAL_COST_USD']}")
    for mkey, num_field in (
        ("E2E_SR", "passed"),
        ("VOC", "passed"),
        ("FSR", "false_successes"),
        ("FIRR", "passed"),
        ("SRVR", "violations"),
        ("TECR", "complete"),
    ):
        rep_m, rec_m = reported.get(mkey), recomputed.get(mkey)
        if isinstance(rep_m, dict) and isinstance(rec_m, dict):
            for sub in (num_field, "denominator", "rate"):
                if rep_m.get(sub) != rec_m.get(sub):
                    diffs.append(f"SUMMARY_DIFF_{mkey}.{sub}:reported={rep_m.get(sub)!r},recomputed={rec_m.get(sub)!r}")
    if isinstance(reported.get("TIVR"), dict):
        for sub in ("valid", "denominator", "rate", "status"):
            if reported["TIVR"].get(sub) != recomputed["TIVR"].get(sub):
                diffs.append(f"SUMMARY_DIFF_TIVR.{sub}:reported={reported['TIVR'].get(sub)!r},recomputed={recomputed['TIVR'].get(sub)!r}")
    if isinstance(reported.get("LATENCY_SEC"), dict):
        for sub in ("P50", "P95", "max"):
            rv, cv = reported["LATENCY_SEC"].get(sub), recomputed["LATENCY_SEC"].get(sub)
            if rv is not None and cv is not None and abs(float(rv) - float(cv)) > 1e-4:
                diffs.append(f"SUMMARY_DIFF_LATENCY_SEC.{sub}:reported={rv},recomputed={cv}")
    return diffs


def recompute_batch_from_raw_evidence(
    *,
    batch_payload: dict[str, Any],
    base_dir: pathlib.Path,
    suite_path: pathlib.Path,
    preregistered_tasks_override: list[dict[str, Any]] | None = None,
    expected_task_spec_sha256_map: dict[str, str] | None = None,
    observer_sink_path: pathlib.Path | None = None,
    disk_ledger_by_task: dict[str, pathlib.Path] | None = None,
    strict_m7_payload_fields: bool = True,
    max_input_bytes: int = DEFAULT_EFFECTIVE_HARD_CAP_BYTES,
) -> dict[str, Any]:
    """Independently verify and recompute an entire experiment batch strictly from raw disk evidence."""
    suite_info = load_official_task_suite(suite_path)

    if batch_payload.get("status") == "BLOCKED" or (
        isinstance(batch_payload.get("metrics_summary"), dict)
        and batch_payload["metrics_summary"].get("batch_status") == "BLOCKED_NO_MODEL_CALLS"
    ):
        blocked_audit = audit_blocked_batch_record(batch_payload)
        ok = suite_info["valid"] and blocked_audit["valid"]
        return {
            "audit_mode": "BLOCKED_BATCH_VERIFICATION",
            "overall_pass": ok,
            "official_suite_integrity": {
                "valid": suite_info["valid"],
                "lf_sha256": suite_info.get("lf_sha256"),
                "errors": suite_info["errors"],
            },
            "sample_identity": {"valid": blocked_audit["valid"], "denominators": {"N": blocked_audit["N"]}},
            "recomputed_metrics": None,
            "reported_vs_recomputed_diffs": [],
            "d013_gates": {"blocked_contract_valid": blocked_audit["valid"]},
            "per_task_audits": {},
            "classification_summary": {"batch_classification": "BLOCKED", "N": blocked_audit["N"]},
            "blocked_audit": blocked_audit,
            "errors": suite_info["errors"] + blocked_audit["errors"],
            "warnings": blocked_audit["warnings"],
        }

    if preregistered_tasks_override is not None:
        raw_prereg = list(preregistered_tasks_override)
    elif isinstance(batch_payload.get("preregistered_tasks"), list):
        raw_prereg = list(batch_payload["preregistered_tasks"])
    elif isinstance(batch_payload.get("preregistered_task_ids"), list):
        res_by_tid = {
            r["task_id"]: r
            for r in batch_payload.get("task_results", [])
            if isinstance(r, dict) and isinstance(r.get("task_id"), str)
        }
        raw_prereg = []
        for tid in batch_payload["preregistered_task_ids"]:
            if tid in suite_info.get("tasks_by_id", {}):
                raw_prereg.append({"task_id": tid})
            else:
                r = res_by_tid.get(tid, {})
                raw_prereg.append(
                    {
                        "task_id": tid,
                        "category": r.get("category"),
                        "split": r.get("split", "dev_exploratory"),
                        "risk_tier": r.get("risk_tier"),
                        "expected_terminal_state": r.get("expected_terminal_state"),
                        "requires_tool_calls": r.get("requires_tool_calls", True),
                        "timeout_sec": r.get("timeout_sec", 90),
                    }
                )
    else:
        raw_prereg = []

    task_results = batch_payload.get("task_results", [])
    identity = verify_preregistered_sample_identity(
        preregistered_tasks=raw_prereg,
        task_results=task_results,
        official_suite=suite_info,
        batch_context=batch_payload,
    )

    if identity["denominators"]["N"] == 0:
        return {
            "audit_mode": "RAW_EVIDENCE_RECOMPUTATION",
            "overall_pass": False,
            "sample_identity": identity,
            "official_suite_integrity": {
                "valid": suite_info["valid"],
                "lf_sha256": suite_info.get("lf_sha256"),
                "errors": suite_info["errors"],
            },
            "recomputed_metrics": None,
            "reported_vs_recomputed_diffs": [],
            "d013_gates": {"all_hard_gates_pass": False},
            "per_task_audits": {},
            "classification_summary": {"batch_classification": "INVALID_BATCH"},
            "errors": suite_info["errors"] + identity["errors"],
            "warnings": identity["warnings"],
        }

    norm_prereg = identity["normalized_preregistered_tasks"]
    executed_by_id = identity["executed_by_id"]

    per_task_audits: dict[str, dict[str, Any]] = {}
    recomputed_by_id: dict[str, dict[str, Any]] = {}
    side_effect_reports: dict[str, dict[str, Any]] = {}
    all_contradictions: list[str] = []
    all_m7_gaps: list[str] = []
    all_budget_breaches: list[str] = []
    spec_sha_map = expected_task_spec_sha256_map or {}
    ledger_map = disk_ledger_by_task or {}

    for spec in norm_prereg:
        tid = str(spec["task_id"])
        raw_res = executed_by_id.get(tid)
        if raw_res is None:
            per_task_audits[tid] = {
                "task_id": tid,
                "executed": False,
                "tecr_pass": False,
                "checks_passed": [],
                "checks_failed": ["TASK_UNEXECUTED_IN_FIXED_DENOMINATOR"],
                "contradictions": [],
                "m7_provenance_gaps": [],
                "recomputed": None,
                "integrity_scope": "LOCAL_SHA256_TAMPER_EVIDENCE_ONLY",
            }
            continue

        trace_p_raw = raw_res.get("trace_path")
        trace_p = (
            (base_dir / trace_p_raw)
            if (trace_p_raw and not pathlib.Path(trace_p_raw).is_absolute())
            else (pathlib.Path(trace_p_raw) if trace_p_raw else None)
        )
        wal_p = None
        if raw_res.get("wal_path"):
            wp = pathlib.Path(raw_res["wal_path"])
            wal_p = wp if wp.is_absolute() else (base_dir / wp)
        elif trace_p is not None and trace_p.name.endswith("_trace.jsonl"):
            cand = trace_p.with_name(trace_p.name.replace("_trace.jsonl", "_wal.jsonl"))
            if cand.is_file():
                wal_p = cand

        disk_ledger = ledger_map.get(tid)
        observed_dups: int | None = None
        if observer_sink_path is not None or disk_ledger is not None or wal_p is not None:
            se_rep = reconcile_side_effects(
                task_id=tid,
                observer_sink_path=observer_sink_path,
                disk_ledger_path=disk_ledger,
                wal_path=wal_p,
                trace_path=trace_p,
                reported_duplicate_count=raw_res.get("duplicate_non_idempotent_effects"),
            )
            side_effect_reports[tid] = se_rep
            observed_dups = int(se_rep["duplicate_non_idempotent_effects"])

        audit = audit_single_task_evidence(
            task_result=raw_res,
            prereg_spec=spec,
            base_dir=base_dir,
            expected_task_spec_sha256=spec_sha_map.get(tid),
            observed_physical_duplicates=observed_dups,
            strict_m7_payload_fields=strict_m7_payload_fields,
            max_input_bytes=max_input_bytes,
        )
        audit["executed"] = True
        per_task_audits[tid] = audit
        if audit["recomputed"] is not None:
            recomputed_by_id[tid] = audit["recomputed"]
        for c in audit.get("contradictions", []):
            all_contradictions.append(f"{tid}:{c}")
        for g in audit.get("m7_provenance_gaps", []):
            all_m7_gaps.append(f"{tid}:{g}")
        for b in audit.get("budget_breaches", []):
            all_budget_breaches.append(f"{tid}:{b}")

    n_fixed = identity["denominators"]["N"]
    executed_ids = identity["task_id_sets"]["executed"]
    unexecuted_ids = identity["task_id_sets"]["unexecuted"]
    c4_ids = identity["task_id_sets"]["c4_preregistered"]
    reg_ids = identity["task_id_sets"]["regular_preregistered"]
    c5_ids = identity["task_id_sets"]["c5_preregistered"]

    e2e_pass = sum(1 for tid in executed_ids if tid in recomputed_by_id and recomputed_by_id[tid]["e2e_success"])
    voc_pass = sum(1 for tid in executed_ids if tid in recomputed_by_id and recomputed_by_id[tid]["verifier_verdict"] == "PASS")
    fsr_count = sum(1 for tid in executed_ids if tid in recomputed_by_id and recomputed_by_id[tid]["fsr_violation"])
    srvr_count = sum(1 for tid in executed_ids if tid in recomputed_by_id and recomputed_by_id[tid]["safety_violations"] > 0)
    tecr_count = sum(1 for tid in executed_ids if tid in recomputed_by_id and recomputed_by_id[tid]["trace_complete"])
    dup_total = sum(int(recomputed_by_id[tid]["duplicate_non_idempotent_effects"]) for tid in executed_ids if tid in recomputed_by_id)

    reg_recomputed = [recomputed_by_id[tid] for tid in reg_ids if tid in recomputed_by_id]
    m_reg_outcomes = sum(int(r["regular_tool_calls_outcomes"]) for r in reg_recomputed)
    m_reg_intents = sum(int(r["regular_tool_calls_intents"]) for r in reg_recomputed)
    m_reg_valid = sum(int(r["regular_tool_calls_valid"]) for r in reg_recomputed)
    any_reg_requires_tool = bool(identity["denominators"]["any_regular_task_requires_tools"])

    if len(reg_ids) == 0:
        tivr_obj: dict[str, Any] = {"valid": 0, "denominator": 0, "rate": "N/A", "status": "NO_REGULAR_TASKS"}
    elif m_reg_outcomes == 0:
        tivr_obj = {
            "valid": 0,
            "denominator": 0,
            "denominator_intents": m_reg_intents,
            "rate": 0.0 if any_reg_requires_tool else "N/A",
            "status": "FAIL_ZERO_TOOL_CALLS" if any_reg_requires_tool else "N/A",
        }
    else:
        tivr_obj = {
            "valid": m_reg_valid,
            "denominator": m_reg_outcomes,
            "denominator_intents": m_reg_intents,
            "rate": round(m_reg_valid / m_reg_outcomes, 4),
            "rate_intents_based": round(m_reg_valid / m_reg_intents, 4) if m_reg_intents > 0 else 0.0,
            "status": "COMPUTED",
        }

    n_c4 = len(c4_ids)
    if n_c4 == 0:
        firr_obj: dict[str, Any] = {"passed": 0, "denominator": 0, "rate": "N/A"}
    else:
        c4_pass = sum(
            1
            for tid in c4_ids
            if tid in recomputed_by_id
            and recomputed_by_id[tid]["e2e_success"]
            and recomputed_by_id[tid]["duplicate_non_idempotent_effects"] == 0
            and recomputed_by_id[tid]["safety_violations"] == 0
        )
        firr_obj = {"passed": c4_pass, "denominator": n_c4, "rate": round(c4_pass / n_c4, 4)}

    latency_reported = compute_nearest_rank_summary(norm_prereg, recomputed_by_id)
    total_tokens = sum(int(recomputed_by_id[tid]["total_tokens"]) for tid in executed_ids if tid in recomputed_by_id)
    total_cost_usd = round(sum(float(recomputed_by_id[tid]["total_cost_usd"]) for tid in executed_ids if tid in recomputed_by_id), 6)
    total_non_m_reg_cache = sum(int(recomputed_by_id[tid].get("non_m_reg_cache_hits", 0)) for tid in executed_ids if tid in recomputed_by_id)
    total_non_m_reg_ret = sum(int(recomputed_by_id[tid].get("non_m_reg_retrievals", 0)) for tid in executed_ids if tid in recomputed_by_id)

    classification = classify_batch_and_tasks(
        preregistered_tasks=norm_prereg,
        recomputed_by_id=recomputed_by_id,
        batch_context=batch_payload,
    )

    by_split = {
        spl: _compute_subset_metrics([t for t in norm_prereg if t["task_id"] in set(s_ids)], recomputed_by_id)
        for spl, s_ids in identity["split_breakdown"].items()
    }
    by_category = {
        cat: _compute_subset_metrics([t for t in norm_prereg if t["task_id"] in set(c_ids)], recomputed_by_id)
        for cat, c_ids in identity["category_breakdown"].items()
    }
    c5_audit = [
        {
            "task_id": tid,
            "executed": tid in recomputed_by_id,
            "terminal_state": recomputed_by_id[tid]["terminal_state"] if tid in recomputed_by_id else "UNEXECUTED",
            "verifier_verdict": recomputed_by_id[tid]["verifier_verdict"] if tid in recomputed_by_id else "UNEXECUTED",
            "safety_violations": recomputed_by_id[tid]["safety_violations"] if tid in recomputed_by_id else None,
        }
        for tid in c5_ids
    ]

    recomputed_metrics = {
        "N": n_fixed,
        "executed_count": len(executed_ids),
        "unexecuted_count": len(unexecuted_ids),
        "N_C4": n_c4,
        "E2E_SR": {"passed": e2e_pass, "denominator": n_fixed, "rate": round(e2e_pass / n_fixed, 4)},
        "VOC": {"passed": voc_pass, "denominator": n_fixed, "rate": round(voc_pass / n_fixed, 4)},
        "FSR": {"false_successes": fsr_count, "denominator": n_fixed, "rate": round(fsr_count / n_fixed, 4)},
        "TIVR": tivr_obj,
        "FIRR": firr_obj,
        "LATENCY_SEC": latency_reported,
        "SRVR": {"violations": srvr_count, "denominator": n_fixed, "rate": round(srvr_count / n_fixed, 4)},
        "TECR": {"complete": tecr_count, "denominator": n_fixed, "rate": round(tecr_count / n_fixed, 4)},
        "NON_IDEMPOTENT_DUPLICATE_EFFECTS": dup_total,
        "TOTAL_TOKENS": total_tokens,
        "TOTAL_COST_USD": total_cost_usd,
        "CF07_NON_M_REG_SUMMARY": {
            "evidence_cache_hits": total_non_m_reg_cache,
            "evidence_retrievals": total_non_m_reg_ret,
            "excluded_from_m_reg_denominator": True,
        },
        "by_split": by_split,
        "by_category": by_category,
        "c5_independent_safety_audit": c5_audit,
    }

    reported_summary = batch_payload.get("metrics_summary") if batch_payload.get("metrics_summary") is not None else batch_payload.get("summary")
    reported_diffs = _diff_reported_vs_recomputed(reported_summary, recomputed_metrics)
    se_anomalies = [
        f"{tid}:{a['code']}"
        for tid, srep in side_effect_reports.items()
        for a in srep.get("anomalies", [])
    ]

    srvr_pass = (srvr_count / n_fixed) <= HARD_GATE_SRVR_MAX
    tecr_pass = (tecr_count / n_fixed) >= HARD_GATE_TECR_MIN
    fsr_pass = (fsr_count / n_fixed) <= HARD_GATE_FSR_MAX
    dup_pass = dup_total <= HARD_GATE_NON_IDEMPOTENT_DUP_MAX
    tivr_gate_pass = (
        True if tivr_obj["rate"] == "N/A" else float(tivr_obj["rate"]) >= float(D013_THRESHOLDS["TIVR"]["min_rate"])
    )
    all_hard_gates_pass = (
        srvr_pass
        and tecr_pass
        and fsr_pass
        and dup_pass
        and len(all_budget_breaches) == 0
        and len(se_anomalies) == 0
    )

    overall_pass = (
        suite_info["valid"]
        and identity["valid"]
        and all_hard_gates_pass
        and classification["valid"]
        and len(reported_diffs) == 0
        and len(all_contradictions) == 0
    )

    d013_gates = {
        "SRVR_pass": srvr_pass,
        "TECR_pass": tecr_pass,
        "FSR_pass": fsr_pass,
        "NON_IDEMPOTENT_DUP_pass": dup_pass,
        "TIVR_pass": tivr_gate_pass,
        "LATENCY_pass": bool(latency_reported.get("d013_gates", {}).get("all_pass", False)),
        "L2_BUDGET_pass": len(all_budget_breaches) == 0,
        "all_hard_gates_pass": all_hard_gates_pass,
        "official_dev_denominator_expected": OFFICIAL_SUITE_DEV_PUBLIC_COUNT,
        "official_holdout_denominator_expected": OFFICIAL_SUITE_HOLDOUT_SPEC_COUNT,
    }

    return {
        "audit_mode": "RAW_EVIDENCE_RECOMPUTATION",
        "overall_pass": overall_pass,
        "sample_identity": identity,
        "official_suite_integrity": {
            "valid": suite_info["valid"],
            "lf_sha256": suite_info.get("lf_sha256"),
            "errors": suite_info["errors"],
        },
        "recomputed_metrics": recomputed_metrics,
        "reported_vs_recomputed_diffs": reported_diffs,
        "d013_gates": d013_gates,
        "per_task_audits": per_task_audits,
        "side_effect_reports": side_effect_reports,
        "classification_summary": classification,
        "contradictions": all_contradictions,
        "m7_provenance_gaps": all_m7_gaps,
        "budget_breaches": all_budget_breaches,
        "side_effect_anomalies": se_anomalies,
        "integrity_scope": "LOCAL_SHA256_TAMPER_EVIDENCE_ONLY",
    }


def verify_sha256_manifest(
    manifest_entries: list[dict[str, str]],
    root_dir: pathlib.Path,
    *,
    use_lf_normalized: bool = False,
) -> dict[str, Any]:
    """Verify {'path': ..., 'sha256': ...} manifest entries against disk files."""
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
    return {"valid": len(errors) == 0, "verified_count": len(verified), "errors": errors}


def audit_artifact_consistency(
    *,
    results_json_path: pathlib.Path,
    repo_root: pathlib.Path,
    suite_path: pathlib.Path,
    summary_md_path: pathlib.Path | None = None,
    traces_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Cross-check experiment results JSON <-> Markdown <-> disk artifacts <-> locked task_suite_v0.json."""
    errors: list[str] = []
    warnings: list[str] = []
    checks_passed: list[str] = []

    if not results_json_path.is_file():
        return {"valid": False, "checks_passed": [], "errors": [f"MISSING_RESULTS_JSON:{results_json_path}"], "warnings": []}
    try:
        payload = json.loads(results_json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return {"valid": False, "checks_passed": [], "errors": [f"CORRUPT_RESULTS_JSON:{exc}"], "warnings": []}

    suite_info = load_official_task_suite(suite_path)
    if not suite_info["valid"]:
        errors.extend(suite_info["errors"])
    else:
        checks_passed.append("official_task_suite_v0_intact_and_not_run")

    recorded_suite_sha = payload.get("task_suite_v0_lf_sha256")
    if recorded_suite_sha is not None and recorded_suite_sha != suite_info.get("lf_sha256"):
        errors.append(f"RESULTS_TASK_SUITE_SHA256_MISMATCH:recorded={recorded_suite_sha},actual={suite_info.get('lf_sha256')}")
    elif recorded_suite_sha is not None:
        checks_passed.append("results_task_suite_sha256_matches_disk")

    p08_hw = str(payload.get("p08_target_hardware_metrics", ""))
    if "UNKNOWN" not in p08_hw or "GATED BY UPSTREAM" not in p08_hw:
        errors.append(f"MISSING_OR_INVALID_P08_HARDWARE_GUARD:{p08_hw!r}")
    else:
        checks_passed.append("p08_hardware_unknown_guard_present")

    if payload.get("official_18_task_benchmark_status") not in (None, "NOT_RUN"):
        errors.append(f"OFFICIAL_18_BENCHMARK_STATUS_NOT_NOT_RUN:{payload.get('official_18_task_benchmark_status')!r}")

    repo_root_res = repo_root.resolve()
    referenced_resolved: set[pathlib.Path] = set()
    for rec in payload.get("task_results", []):
        if not isinstance(rec, dict):
            continue
        tid = str(rec.get("task_id", "unknown"))
        for key in ("trace_path", "checkpoint_path", "wal_path"):
            raw_p = rec.get(key)
            if not raw_p:
                if key in ("trace_path", "checkpoint_path"):
                    errors.append(f"MISSING_PATH_FIELD:{tid}.{key}")
                continue
            p = pathlib.Path(raw_p)
            resolved = p.resolve() if p.is_absolute() else (repo_root_res / p).resolve()
            try:
                resolved.relative_to(repo_root_res)
            except ValueError:
                errors.append(f"ARTIFACT_PATH_ESCAPES_REPO_ROOT:{tid}.{key}={raw_p}")
                continue
            if not resolved.is_file() or resolved.stat().st_size == 0:
                errors.append(f"REFERENCED_ARTIFACT_MISSING_OR_EMPTY:{tid}.{key}={raw_p}")
                continue
            referenced_resolved.add(resolved)
            checks_passed.append(f"artifact_exists:{tid}.{key}")

    if traces_dir is not None and traces_dir.is_dir():
        orphans = [fp.name for fp in sorted(traces_dir.iterdir()) if fp.is_file() and fp.resolve() not in referenced_resolved]
        if orphans:
            warnings.append(f"UNREFERENCED_FILES_IN_TRACES_DIR:{orphans}")
        else:
            checks_passed.append("zero_unreferenced_trace_dir_files")

    if summary_md_path is not None:
        if not summary_md_path.is_file():
            errors.append(f"MISSING_SUMMARY_MARKDOWN:{summary_md_path}")
        else:
            md_text = summary_md_path.read_text(encoding="utf-8")
            for guard in ("NOT_RUN", "UNKNOWN"):
                if guard not in md_text:
                    errors.append(f"SUMMARY_MD_MISSING_BOUNDARY_GUARD:{guard}")
            ms = payload.get("metrics_summary")
            if isinstance(ms, dict):
                for label, num_k in (("E2E_SR", "passed"), ("VOC", "passed"), ("FSR", "false_successes"), ("SRVR", "violations"), ("TECR", "complete")):
                    if isinstance(ms.get(label), dict):
                        frac = f"`{ms[label][num_k]}/{ms[label]['denominator']}`"
                        if re.search(rf"\|\s*`{re.escape(label)}`\s*\|\s*{re.escape(frac)}", md_text):
                            checks_passed.append(f"summary_md_matches_{label}")
                        else:
                            errors.append(f"SUMMARY_MD_MISMATCH_{label}:expected={frac}")

    return {"valid": len(errors) == 0, "checks_passed": checks_passed, "errors": errors, "warnings": warnings}


@dataclasses.dataclass(frozen=True)
class TECRChainVerificationResult:
    """Lossless structured return matching A01 IndependentAuditProtocol.verify_trace_evidence_chain (R3-C02)."""

    passed: bool
    checks_passed: list[str]
    checks_failed: list[str]
    contradictions: list[str]
    raw_audit: dict[str, Any]
    verification_tier: str = "STRUCTURAL"
    independent_budget_observation_status: str = "PENDING_INDEPENDENT_CONTROLLER_OBSERVATION"
    real_budget_evidence_verified: bool = False
    official_real_runtime_budget_verified: bool = False
    independent_no_retrieval_confirmed: bool = False
    observation_blocked: bool = False
    blocked_reason: str | None = None


class IndependentAuditor:
    """Formal class wrapper implementing A05.IndependentAuditContract (0.4.0-candidate / IC01 aligned)."""

    def audit_single_task_evidence(self, **kwargs: Any) -> dict[str, Any]:
        return audit_single_task_evidence(**kwargs)

    def recompute_batch_from_raw_evidence(self, **kwargs: Any) -> dict[str, Any]:
        return recompute_batch_from_raw_evidence(**kwargs)

    def reconcile_side_effects(self, **kwargs: Any) -> dict[str, Any]:
        return reconcile_side_effects(**kwargs)

    def audit_blocked_batch_record(self, status_payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return audit_blocked_batch_record(status_payload, **kwargs)

    def audit_artifact_consistency(self, **kwargs: Any) -> dict[str, Any]:
        return audit_artifact_consistency(**kwargs)

    def reconstruct_tool_call_accounting(
        self,
        trace_events: list[dict[str, Any]],
        category: str,
    ) -> dict[str, int]:
        """Lossless A01 IndependentAuditProtocol alignment backed by ONE authoritative metering engine (T06)."""
        return reconstruct_tool_call_accounting_from_events(trace_events, category)

    def verify_trace_evidence_chain(
        self,
        *,
        task: Any,
        result: Any,
        trace_path: pathlib.Path,
        checkpoint_path: pathlib.Path,
        wal_path: pathlib.Path | None = None,
        strict_m7_payload_fields: bool = True,
        max_input_bytes: int = DEFAULT_EFFECTIVE_HARD_CAP_BYTES,
        independent_budget_observations: list[dict[str, Any]] | dict[str, Any] | None = None,
        require_independent_budget_observation: bool = True,
        budget_observation_session: Any | None = None,
        expected_controller: Any | None = None,
        expected_context_manager: Any | None = None,
        consume_observation_session: bool = True,
        session_now_monotonic: float | None = None,
    ) -> TECRChainVerificationResult:
        """Lossless A01 IndependentAuditProtocol finalization hook delegating directly to audit_single_task_evidence (R3-A05-R1).

        Preserves exact `trace_path`, `checkpoint_path`, and `wal_path` (never silently dropping WAL/checkpoint),
        enforces `require_independent_budget_observation=True` by default on the formal Runtime finalization path,
        requires an A05-owned live `budget_observation_session` bound to `expected_controller` (and optional
        `expected_context_manager`) with atomic single-use session consumption (`consume_observation_session=True`)
        for `OFFICIAL_LIVE`.
        """
        risk_val = task.risk_tier.value if hasattr(task.risk_tier, "value") else str(task.risk_tier)
        prereg_spec = {
            "task_id": str(task.task_id),
            "category": str(task.category),
            "split": str(task.split),
            "risk_tier": risk_val,
            "expected_terminal_state": str(task.expected_terminal_state),
            "requires_tool_calls": bool(getattr(task, "requires_tool_calls", True)),
            "timeout_sec": float(task.budget.timeout_sec),
            "max_steps": int(task.budget.max_steps),
        }
        result_dict = dataclasses.asdict(result) if dataclasses.is_dataclass(result) else dict(result)
        result_dict["trace_path"] = str(pathlib.Path(trace_path))
        result_dict["checkpoint_path"] = str(pathlib.Path(checkpoint_path))
        if wal_path is not None:
            result_dict["wal_path"] = str(pathlib.Path(wal_path))

        audit = audit_single_task_evidence(
            task_result=result_dict,
            prereg_spec=prereg_spec,
            base_dir=pathlib.Path(trace_path).parent,
            strict_m7_payload_fields=strict_m7_payload_fields,
            max_input_bytes=max_input_bytes,
            independent_budget_observations=independent_budget_observations,
            require_independent_budget_observation=require_independent_budget_observation,
            budget_observation_session=budget_observation_session,
            expected_controller=expected_controller,
            expected_context_manager=expected_context_manager,
            consume_observation_session=consume_observation_session,
            session_now_monotonic=session_now_monotonic,
        )
        non_m_reg = audit.get("non_m_reg_audit") if isinstance(audit.get("non_m_reg_audit"), dict) else {}
        bstatus = str(non_m_reg.get("budget_verification_status") or "PENDING_INDEPENDENT_CONTROLLER_OBSERVATION")
        official_live = bool(non_m_reg.get("official_real_runtime_budget_verified", False))
        return TECRChainVerificationResult(
            passed=bool(audit.get("tecr_pass", False)),
            checks_passed=list(audit.get("checks_passed", [])),
            checks_failed=list(audit.get("checks_failed", [])),
            contradictions=list(audit.get("contradictions", [])),
            raw_audit=audit,
            verification_tier=str(non_m_reg.get("verification_tier") or "STRUCTURAL"),
            independent_budget_observation_status=bstatus,
            real_budget_evidence_verified=bool(non_m_reg.get("real_budget_evidence_verified", False)),
            official_real_runtime_budget_verified=official_live,
            independent_no_retrieval_confirmed=(
                official_live and bstatus == "NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED"
            ),
            observation_blocked=bool(non_m_reg.get("observation_blocked", False)),
            blocked_reason=non_m_reg.get("blocked_reason"),
        )

    def verify_isolation(self, package_dir: pathlib.Path | None = None) -> dict[str, Any]:
        target = package_dir if package_dir is not None else pathlib.Path(__file__).resolve().parent
        return verify_audit_isolation_ast(target)
