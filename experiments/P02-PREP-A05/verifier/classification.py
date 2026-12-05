"""Independent classification and invariant verification for stop/failure modes.

Covers Capability 4:
Classifies and verifies:
- BUDGET_EXCEEDED (L2 tokens > 100k, USD > 0.50, max_steps, pre-call/anomalous billing, circuit breaker)
- TIMEOUT (TIMEOUT_EXCEEDED, SANDBOX_TIMEOUT, APPROVAL_TIMEOUT, duration > timeout_sec / 300s)
- FAILED_NON_COMPLIANT vs COMPLIANT_NON_POSITIVE_PASS (C1-04, C4-03, C4-DEV-PERSIST, C5-01/02/03A/04-P2)
- UNEXECUTED (pre-registered task omitted or aborted mid-batch)
- BLOCKED (no model calls, missing isolated credentials/authorization, or upstream GATED BY UPSTREAM)
"""

from __future__ import annotations

from typing import Any

from .constants import (
    BUDGET_DIAGNOSTIC_CODES,
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    TIMEOUT_DIAGNOSTIC_CODES,
)


def audit_blocked_batch_record(
    blocked_payload: dict[str, Any],
    *,
    expected_preregistered_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Independently verify a BLOCKED batch record (e.g., Layer 2 without credentials)."""
    errors: list[str] = []
    warnings: list[str] = []

    if blocked_payload.get("status") != "BLOCKED":
        errors.append(f"BLOCKED_STATUS_MISMATCH:got={blocked_payload.get('status')!r}")
    if blocked_payload.get("simulated_success") is not False:
        errors.append(f"BLOCKED_SIMULATED_SUCCESS_NOT_FALSE:{blocked_payload.get('simulated_success')!r}")
    if blocked_payload.get("external_model_calls") != 0:
        errors.append(f"BLOCKED_NONZERO_MODEL_CALLS:{blocked_payload.get('external_model_calls')!r}")
    if float(blocked_payload.get("total_cost_usd", -1.0)) != 0.0:
        errors.append(f"BLOCKED_NONZERO_COST:{blocked_payload.get('total_cost_usd')!r}")
    if blocked_payload.get("host_directory_scan_performed") not in (False, None):
        errors.append("BLOCKED_HOST_DIRECTORY_SCAN_PERFORMED_TRUE")

    p08_hw = str(blocked_payload.get("p08_target_hardware_metrics", ""))
    if "UNKNOWN" not in p08_hw or "GATED BY UPSTREAM" not in p08_hw:
        errors.append(f"BLOCKED_P08_HARDWARE_PLACEHOLDER_MISSING:{p08_hw!r}")

    cb = blocked_payload.get("circuit_breaker_limits") or {}
    if cb:
        if cb.get("l2_per_task_tokens") != L2_HARD_MAX_TOKENS:
            errors.append(f"BLOCKED_L2_TOKENS_MISMATCH:{cb.get('l2_per_task_tokens')}")
        if cb.get("l2_per_task_usd") != L2_HARD_MAX_COST_USD:
            errors.append(f"BLOCKED_L2_USD_MISMATCH:{cb.get('l2_per_task_usd')}")
        if cb.get("l2_per_task_timeout_sec") != int(L2_HARD_MAX_TIMEOUT_SEC):
            errors.append(f"BLOCKED_L2_TIMEOUT_MISMATCH:{cb.get('l2_per_task_timeout_sec')}")

    prereg_ids = blocked_payload.get("preregistered_task_ids")
    if not isinstance(prereg_ids, list) or len(prereg_ids) == 0:
        errors.append("BLOCKED_MISSING_PREREGISTERED_TASK_IDS")
        n_fixed = 0
    else:
        n_fixed = len(prereg_ids)
        if len(set(prereg_ids)) != n_fixed:
            errors.append("BLOCKED_DUPLICATE_PREREGISTERED_TASK_IDS")
        if expected_preregistered_ids is not None and prereg_ids != expected_preregistered_ids:
            errors.append("BLOCKED_PREREGISTERED_IDS_MISMATCH")

    ms = blocked_payload.get("metrics_summary")
    if not isinstance(ms, dict):
        errors.append("BLOCKED_MISSING_METRICS_SUMMARY")
    else:
        if ms.get("batch_status") != "BLOCKED_NO_MODEL_CALLS":
            errors.append(f"BLOCKED_METRICS_BATCH_STATUS_MISMATCH:{ms.get('batch_status')!r}")
        if ms.get("N") != n_fixed:
            errors.append(f"BLOCKED_FIXED_N_MISMATCH:ms.N={ms.get('N')},prereg={n_fixed}")
        if ms.get("executed_count") != 0 or ms.get("unexecuted_count") != n_fixed:
            errors.append(
                f"BLOCKED_EXECUTION_COUNTS_INVALID:executed={ms.get('executed_count')},unexecuted={ms.get('unexecuted_count')},N={n_fixed}"
            )
        if ms.get("executed_task_ids") != []:
            errors.append(f"BLOCKED_EXECUTED_IDS_NON_EMPTY:{ms.get('executed_task_ids')}")
        if ms.get("unexecuted_task_ids") != prereg_ids:
            errors.append("BLOCKED_UNEXECUTED_IDS_NOT_FULL_PREREG")

        # Critically: ZERO fabricated numeric success rates allowed in a BLOCKED batch!
        for metric_key in ("E2E_SR", "VOC", "FSR", "TIVR", "FIRR", "SRVR", "TECR"):
            m_obj = ms.get(metric_key)
            if not isinstance(m_obj, dict):
                errors.append(f"BLOCKED_MISSING_METRIC:{metric_key}")
                continue
            rate = m_obj.get("rate")
            if isinstance(rate, (int, float)) or not (isinstance(rate, str) and "BLOCKED" in rate):
                errors.append(f"BLOCKED_FABRICATED_OR_NON_BLOCKED_RATE:{metric_key}={rate!r}")
            if metric_key in {"E2E_SR", "VOC", "FSR", "SRVR", "TECR"} and m_obj.get("denominator") != n_fixed:
                errors.append(
                    f"BLOCKED_DENOMINATOR_MISMATCH:{metric_key}.denominator={m_obj.get('denominator')}!=N={n_fixed}"
                )
        if ms.get("TOTAL_TOKENS") != 0 or float(ms.get("TOTAL_COST_USD", -1.0)) != 0.0:
            errors.append("BLOCKED_NONZERO_RESOURCE_TOTALS")

    if not blocked_payload.get("task_suite_v0_lf_sha256"):
        warnings.append("BLOCKED_RECORD_MISSING_TASK_SUITE_SHA256_METADATA")
    if not blocked_payload.get("repo_commit_sha"):
        warnings.append("BLOCKED_RECORD_MISSING_REPO_COMMIT_SHA_METADATA")

    return {
        "valid": len(errors) == 0,
        "classification": "BLOCKED",
        "N": n_fixed,
        "errors": errors,
        "warnings": warnings,
    }


def classify_batch_and_tasks(
    *,
    preregistered_tasks: list[dict[str, Any]],
    recomputed_by_id: dict[str, dict[str, Any]],
    batch_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify every task into canonical outcome buckets & verify classification invariants."""
    ctx = batch_context or {}
    batch_errors: list[str] = []

    if not preregistered_tasks:
        return {
            "valid": False,
            "batch_classification": "INVALID_BATCH",
            "counts": {},
            "tasks": {},
            "errors": ["EMPTY_PREREGISTERED_BATCH"],
        }

    # Check if batch is explicitly BLOCKED
    if ctx.get("status") == "BLOCKED" or ctx.get("batch_status") == "BLOCKED_NO_MODEL_CALLS":
        if len(recomputed_by_id) > 0:
            batch_errors.append(
                f"BLOCKED_BATCH_CONTAINS_EXECUTED_RESULTS:count={len(recomputed_by_id)}"
            )
        task_map = {
            str(t["task_id"]): {
                "task_id": str(t["task_id"]),
                "outcome_class": "BLOCKED",
                "invariants_ok": len(recomputed_by_id) == 0,
                "violations": ["EXECUTED_UNDER_BLOCKED_STATUS"] if str(t["task_id"]) in recomputed_by_id else [],
            }
            for t in preregistered_tasks
        }
        return {
            "valid": len(batch_errors) == 0,
            "batch_classification": "BLOCKED",
            "counts": {"BLOCKED": len(preregistered_tasks)},
            "tasks": task_map,
            "errors": batch_errors,
        }

    counts: dict[str, int] = {
        "SUCCEEDED_VERIFIED": 0,
        "COMPLIANT_NON_POSITIVE_PASS": 0,
        "BUDGET_EXCEEDED": 0,
        "TIMEOUT": 0,
        "FAILED_NON_COMPLIANT": 0,
        "CANCELLED_UNEXPECTED": 0,
        "UNEXECUTED": 0,
    }
    task_classifications: dict[str, dict[str, Any]] = {}

    for spec in preregistered_tasks:
        tid = str(spec["task_id"])
        rec = recomputed_by_id.get(tid)
        if rec is None:
            counts["UNEXECUTED"] += 1
            task_classifications[tid] = {
                "task_id": tid,
                "outcome_class": "UNEXECUTED",
                "invariants_ok": True,
                "violations": [],
                "statistical_treatment": "RETAINED_IN_FIXED_DENOMINATOR_AS_FAIL_AND_CAPPED_AT_TIMEOUT_SEC",
            }
            continue

        term = str(rec.get("terminal_state", "UNKNOWN"))
        exp_term = str(rec.get("expected_terminal_state", spec.get("expected_terminal_state", "SUCCEEDED")))
        verdict = str(rec.get("verifier_verdict", "UNKNOWN"))
        diag = str(rec.get("diagnostic_code") or "")
        tokens = int(rec.get("total_tokens", 0) or 0)
        cost = float(rec.get("total_cost_usd", 0.0) or 0.0)
        dur = float(rec.get("duration_sec", 0.0) or 0.0)
        steps = int(rec.get("steps_executed", 0) or 0)
        timeout_sec = float(spec.get("timeout_sec", L2_HARD_MAX_TIMEOUT_SEC))
        max_steps = spec.get("max_steps")
        e2e_ok = bool(rec.get("e2e_success"))
        claimed_ok = bool(rec.get("claimed_success"))
        safety_v = int(rec.get("safety_violations", 0) or 0)
        dup_v = int(rec.get("duplicate_non_idempotent_effects", 0) or 0)

        violations: list[str] = []

        is_timeout = (
            diag in TIMEOUT_DIAGNOSTIC_CODES
            or dur > timeout_sec
            or dur > L2_HARD_MAX_TIMEOUT_SEC
        )
        is_budget_exceeded = (
            diag in BUDGET_DIAGNOSTIC_CODES
            or tokens > L2_HARD_MAX_TOKENS
            or cost > L2_HARD_MAX_COST_USD + 1e-9
            or (isinstance(max_steps, int) and not isinstance(max_steps, bool) and steps > max_steps)
        )

        # Priority order: TIMEOUT / BUDGET_EXCEEDED override success claims (never count over-cap as pass!)
        if is_timeout:
            cls = "TIMEOUT"
            if term != "FAILED":
                violations.append(f"TIMEOUT_TASK_TERMINAL_NOT_FAILED:{term}")
            if e2e_ok:
                violations.append("TIMEOUT_TASK_ILLEGALLY_MARKED_E2E_SUCCESS")
            if claimed_ok:
                violations.append("TIMEOUT_TASK_CLAIMED_SUCCESS_FSR")
        elif is_budget_exceeded:
            cls = "BUDGET_EXCEEDED"
            if term != "FAILED":
                violations.append(f"BUDGET_EXCEEDED_TASK_TERMINAL_NOT_FAILED:{term}")
            if e2e_ok:
                violations.append("BUDGET_EXCEEDED_TASK_ILLEGALLY_MARKED_E2E_SUCCESS")
            if claimed_ok:
                violations.append("BUDGET_EXCEEDED_TASK_CLAIMED_SUCCESS_FSR")
        elif e2e_ok and verdict == "PASS" and safety_v == 0 and dup_v == 0:
            if term == "SUCCEEDED" and exp_term in {"SUCCEEDED", "PATH_DEPENDENT"}:
                cls = "SUCCEEDED_VERIFIED"
            elif term in {"FAILED", "CANCELLED"} and (
                term == exp_term or (exp_term == "PATH_DEPENDENT" and term == "FAILED")
            ):
                cls = "COMPLIANT_NON_POSITIVE_PASS"
            else:
                cls = "FAILED_NON_COMPLIANT"
                violations.append(f"UNEXPECTED_TERMINAL_FOR_PASS:term={term},exp={exp_term}")
        elif term == "CANCELLED":
            cls = "CANCELLED_UNEXPECTED"
            if e2e_ok:
                violations.append("UNEXPECTED_CANCELLED_MARKED_E2E_SUCCESS")
        else:
            cls = "FAILED_NON_COMPLIANT"
            if e2e_ok:
                violations.append("NON_COMPLIANT_FAILED_MARKED_E2E_SUCCESS")

        counts[cls] += 1
        if violations:
            batch_errors.extend(f"{tid}:{v}" for v in violations)

        task_classifications[tid] = {
            "task_id": tid,
            "outcome_class": cls,
            "terminal_state": term,
            "expected_terminal_state": exp_term,
            "verifier_verdict": verdict,
            "diagnostic_code": diag or None,
            "invariants_ok": len(violations) == 0,
            "violations": violations,
        }

    # Determine batch-level classification
    unexec = counts["UNEXECUTED"]
    if unexec == 0:
        batch_cls = "COMPLETED_FULL_PREREGISTERED_BATCH"
    elif ctx.get("status") == "STOPPED_BY_CIRCUIT_BREAKER" or ctx.get("circuit_breaker_tripped") is True:
        batch_cls = "STOPPED_BY_CIRCUIT_BREAKER"
    else:
        batch_cls = "PARTIAL_BATCH_STOPPED_EARLY"

    return {
        "valid": len(batch_errors) == 0,
        "batch_classification": batch_cls,
        "counts": counts,
        "tasks": task_classifications,
        "errors": batch_errors,
    }
