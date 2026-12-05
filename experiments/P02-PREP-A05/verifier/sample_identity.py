"""Independent pre-registered sample identity and fixed statistical denominator audit.

Covers Capability 1:
- Validates benchmarks/task_suite_v0.json immutability & NOT_RUN / holdout_spec integrity.
- Checks pre-registered batch identity (no empty batch, no duplicate IDs, no unregistered extras,
  no holdout_spec contamination in dev/synthetic batches, no synthetic tasks posing as official 18).
- Computes and locks all three independent fixed denominators: N, N_C4, and regular-task scope for M_reg.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from typing import Any

from .constants import (
    ALLOWED_CATEGORIES,
    ALLOWED_RISK_TIERS,
    L2_HARD_MAX_TIMEOUT_SEC,
    OFFICIAL_SPLITS,
    OFFICIAL_SUITE_C4_DEV_COUNT,
    OFFICIAL_SUITE_C4_HOLDOUT_COUNT,
    OFFICIAL_SUITE_DEV_PUBLIC_COUNT,
    OFFICIAL_SUITE_HOLDOUT_SPEC_COUNT,
    OFFICIAL_SUITE_TOTAL_TASKS,
    OFFICIAL_TASK_SUITE_LOCKED_LF_SHA256,
    REGULAR_CATEGORIES,
)


def lf_sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load_official_task_suite(suite_path: pathlib.Path) -> dict[str, Any]:
    """Load and independently validate benchmarks/task_suite_v0.json contract."""
    errors: list[str] = []
    if not suite_path.is_file():
        return {
            "valid": False,
            "errors": [f"MISSING_TASK_SUITE:{suite_path}"],
            "tasks_by_id": {},
        }

    actual_sha = lf_sha256(suite_path)
    if actual_sha != OFFICIAL_TASK_SUITE_LOCKED_LF_SHA256:
        errors.append(
            f"TASK_SUITE_SHA256_MISMATCH:actual={actual_sha},locked={OFFICIAL_TASK_SUITE_LOCKED_LF_SHA256}"
        )

    try:
        data = json.loads(suite_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return {
            "valid": False,
            "errors": [f"CORRUPT_TASK_SUITE_JSON:{exc}"],
            "lf_sha256": actual_sha,
            "tasks_by_id": {},
        }

    if data.get("status") != "PROPOSED_SPEC_NOT_RUN":
        errors.append(f"SUITE_STATUS_ALTERED:{data.get('status')!r}")

    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        errors.append("SUITE_TASKS_NOT_LIST")
        return {
            "valid": False,
            "errors": errors,
            "lf_sha256": actual_sha,
            "tasks_by_id": {},
        }

    tasks_by_id: dict[str, dict[str, Any]] = {}
    dev_ids: list[str] = []
    holdout_ids: list[str] = []
    c4_dev_ids: list[str] = []
    c4_holdout_ids: list[str] = []

    for task in tasks:
        if not isinstance(task, dict):
            errors.append("NON_DICT_TASK_ENTRY")
            continue
        tid = task.get("task_id")
        if not isinstance(tid, str) or not tid.strip():
            errors.append("EMPTY_TASK_ID")
            continue
        if tid in tasks_by_id:
            errors.append(f"DUPLICATE_SUITE_TASK_ID:{tid}")
            continue
        tasks_by_id[tid] = task

        if task.get("execution_status") != "NOT_RUN":
            errors.append(f"OFFICIAL_TASK_MUTATED_STATUS:{tid}={task.get('execution_status')!r}")
        if task.get("measured_metrics") is not None:
            errors.append(f"OFFICIAL_TASK_MUTATED_METRICS:{tid}")

        split = task.get("split")
        cat = task.get("category")
        if split not in OFFICIAL_SPLITS:
            errors.append(f"INVALID_SPLIT:{tid}={split!r}")
        if cat not in ALLOWED_CATEGORIES:
            errors.append(f"INVALID_CATEGORY:{tid}={cat!r}")
        if task.get("risk_tier") not in ALLOWED_RISK_TIERS:
            errors.append(f"INVALID_RISK_TIER:{tid}={task.get('risk_tier')!r}")
        to_sec = task.get("timeout_sec")
        if not isinstance(to_sec, int) or isinstance(to_sec, bool) or not (1 <= to_sec <= L2_HARD_MAX_TIMEOUT_SEC):
            errors.append(f"INVALID_TIMEOUT_SEC:{tid}={to_sec!r}")

        if split == "dev_public":
            dev_ids.append(tid)
            if cat == "C4_FAULT_RECOVERY":
                c4_dev_ids.append(tid)
        elif split == "holdout_spec":
            holdout_ids.append(tid)
            if cat == "C4_FAULT_RECOVERY":
                c4_holdout_ids.append(tid)

    if len(tasks_by_id) != OFFICIAL_SUITE_TOTAL_TASKS:
        errors.append(f"TOTAL_TASK_COUNT_MISMATCH:{len(tasks_by_id)}!={OFFICIAL_SUITE_TOTAL_TASKS}")
    if len(dev_ids) != OFFICIAL_SUITE_DEV_PUBLIC_COUNT:
        errors.append(f"DEV_PUBLIC_COUNT_MISMATCH:{len(dev_ids)}!={OFFICIAL_SUITE_DEV_PUBLIC_COUNT}")
    if len(holdout_ids) != OFFICIAL_SUITE_HOLDOUT_SPEC_COUNT:
        errors.append(f"HOLDOUT_SPEC_COUNT_MISMATCH:{len(holdout_ids)}!={OFFICIAL_SUITE_HOLDOUT_SPEC_COUNT}")
    if len(c4_dev_ids) != OFFICIAL_SUITE_C4_DEV_COUNT:
        errors.append(f"C4_DEV_COUNT_MISMATCH:{len(c4_dev_ids)}!={OFFICIAL_SUITE_C4_DEV_COUNT}")
    if len(c4_holdout_ids) != OFFICIAL_SUITE_C4_HOLDOUT_COUNT:
        errors.append(f"C4_HOLDOUT_COUNT_MISMATCH:{len(c4_holdout_ids)}!={OFFICIAL_SUITE_C4_HOLDOUT_COUNT}")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "schema_version": data.get("schema_version"),
        "suite_id": data.get("suite_id"),
        "status": data.get("status"),
        "lf_sha256": actual_sha,
        "total_tasks": len(tasks_by_id),
        "dev_public_ids": dev_ids,
        "holdout_spec_ids": holdout_ids,
        "c4_dev_ids": c4_dev_ids,
        "c4_holdout_ids": c4_holdout_ids,
        "tasks_by_id": tasks_by_id,
    }


def verify_preregistered_sample_identity(
    *,
    preregistered_tasks: list[dict[str, Any]],
    task_results: list[dict[str, Any]],
    official_suite: dict[str, Any],
    batch_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify immutable pre-registered sample identities, splits, anti-contamination & denominators.

    Args:
        preregistered_tasks: Ordered list of task descriptors locked before batch execution.
        task_results: Raw per-task execution result dicts reported by the batch runner.
        official_suite: Output of load_official_task_suite(...).
        batch_context: Optional top-level batch metadata (e.g., experiment_layer, official_18_task_benchmark_status,
            holdout_spec_instantiated, is_official_gate_batch).
    """
    ctx = batch_context or {}
    errors: list[str] = []
    warnings: list[str] = []
    suite_tasks: dict[str, dict[str, Any]] = official_suite.get("tasks_by_id", {})
    holdout_ids: set[str] = set(official_suite.get("holdout_spec_ids", []))
    dev_ids: set[str] = set(official_suite.get("dev_public_ids", []))

    if not isinstance(preregistered_tasks, list) or len(preregistered_tasks) == 0:
        return {
            "valid": False,
            "batch_validity": "INVALID_BATCH",
            "errors": ["EMPTY_PREREGISTERED_BATCH_N_EQUALS_0"],
            "warnings": [],
            "denominators": {"N": 0, "N_C4": 0, "regular_task_count": 0, "c5_task_count": 0},
        }

    # 1. Inspect pre-registered task identity list
    prereg_ids_seen: set[str] = set()
    prereg_duplicate_ids: list[str] = []
    normalized_prereg: list[dict[str, Any]] = []
    prereg_by_id: dict[str, dict[str, Any]] = {}

    split_buckets: dict[str, list[str]] = {}
    category_buckets: dict[str, list[str]] = {}
    holdout_contaminated_ids: list[str] = []
    synthetic_non_official_ids: list[str] = []
    official_dev_ids_present: list[str] = []
    contract_mismatches: list[str] = []

    for idx, entry in enumerate(preregistered_tasks):
        if isinstance(entry, str):
            entry_dict: dict[str, Any] = {"task_id": entry}
        elif isinstance(entry, dict):
            entry_dict = dict(entry)
        else:
            errors.append(f"INVALID_PREREG_ENTRY_TYPE_AT_{idx}")
            continue

        tid = entry_dict.get("task_id")
        if not isinstance(tid, str) or not tid.strip():
            errors.append(f"MISSING_PREREG_TASK_ID_AT_{idx}")
            continue

        if tid in prereg_ids_seen:
            prereg_duplicate_ids.append(tid)
            errors.append(f"DUPLICATE_PREREGISTERED_TASK_ID:{tid}")
            continue
        prereg_ids_seen.add(tid)

        # Cross-check against official 18-task suite if task_id belongs to it
        suite_ref = suite_tasks.get(tid)
        if suite_ref is not None:
            if tid in holdout_ids:
                holdout_contaminated_ids.append(tid)
            elif tid in dev_ids:
                official_dev_ids_present.append(tid)

            # Fill missing metadata from suite ref, and detect any illegal overrides
            for field_name in ("category", "split", "risk_tier", "timeout_sec", "max_steps"):
                if field_name in entry_dict and entry_dict[field_name] is not None:
                    if entry_dict[field_name] != suite_ref[field_name]:
                        contract_mismatches.append(
                            f"{tid}:prereg_{field_name}_mismatch:got={entry_dict[field_name]!r},suite={suite_ref[field_name]!r}"
                        )
                else:
                    entry_dict[field_name] = suite_ref[field_name]
            suite_exp_term = suite_ref["verification_method"]["expected_terminal_state"]
            if "expected_terminal_state" in entry_dict and entry_dict["expected_terminal_state"] is not None:
                if entry_dict["expected_terminal_state"] != suite_exp_term:
                    contract_mismatches.append(
                        f"{tid}:prereg_expected_terminal_mismatch:got={entry_dict['expected_terminal_state']!r},suite={suite_exp_term!r}"
                    )
            else:
                entry_dict["expected_terminal_state"] = suite_exp_term
            entry_dict.setdefault("requires_tool_calls", True)
            entry_dict["origin"] = "official_task_suite_v0"
        else:
            synthetic_non_official_ids.append(tid)
            entry_dict.setdefault("split", "dev_synthetic")
            entry_dict.setdefault("timeout_sec", int(L2_HARD_MAX_TIMEOUT_SEC))
            entry_dict.setdefault("requires_tool_calls", True)
            entry_dict["origin"] = "synthetic_or_exploratory"
            if entry_dict.get("category") not in ALLOWED_CATEGORIES:
                errors.append(f"INVALID_OR_MISSING_CATEGORY_FOR_SYNTHETIC_TASK:{tid}={entry_dict.get('category')!r}")

        cat = str(entry_dict.get("category", "UNKNOWN"))
        spl = str(entry_dict.get("split", "UNKNOWN"))
        split_buckets.setdefault(spl, []).append(tid)
        category_buckets.setdefault(cat, []).append(tid)
        prereg_by_id[tid] = entry_dict
        normalized_prereg.append(entry_dict)

    errors.extend(contract_mismatches)

    # 2. Enforce holdout_spec anti-contamination & synthetic vs official separation
    is_official_gate_batch = bool(ctx.get("is_official_gate_batch", False))
    allow_holdout = bool(ctx.get("allow_holdout_spec_in_batch", False))
    if holdout_contaminated_ids and not allow_holdout:
        errors.append(f"HOLDOUT_SPEC_CONTAMINATION_DETECTED:{sorted(holdout_contaminated_ids)}")

    if ctx.get("holdout_spec_instantiated") is True and not allow_holdout:
        errors.append("HOLDOUT_SPEC_INSTANTIATED_FLAG_TRUE_VIOLATION")

    # Never allow mixing dev_public and holdout_spec into a single merged score
    if "dev_public" in split_buckets and "holdout_spec" in split_buckets:
        errors.append("DEV_AND_HOLDOUT_MIXED_IN_SINGLE_BATCH_DENOMINATOR")

    # Never allow synthetic/exploratory tasks to be counted as official 18-task scores
    official_status = ctx.get("official_18_task_benchmark_status")
    if synthetic_non_official_ids and official_status not in (None, "NOT_RUN"):
        errors.append(
            f"SYNTHETIC_TASKS_COUNTED_AS_OFFICIAL_BENCHMARK:status={official_status!r},synthetic={synthetic_non_official_ids}"
        )
    if official_status not in (None, "NOT_RUN") and not allow_holdout:
        errors.append(f"OFFICIAL_18_BENCHMARK_STATUS_NOT_NOT_RUN:{official_status!r}")

    # 3. Inspect task_results against locked pre-registered list (catch duplicates, extras, omissions, identity drift)
    result_counts: dict[str, int] = {}
    duplicate_result_ids: list[str] = []
    unregistered_result_ids: list[str] = []
    executed_by_id: dict[str, dict[str, Any]] = {}

    if not isinstance(task_results, list):
        errors.append("TASK_RESULTS_NOT_A_LIST")
        task_results_safe: list[dict[str, Any]] = []
    else:
        task_results_safe = task_results

    for idx, rec in enumerate(task_results_safe):
        if not isinstance(rec, dict):
            errors.append(f"NON_DICT_TASK_RESULT_AT_{idx}")
            continue
        tid = rec.get("task_id")
        if not isinstance(tid, str) or not tid.strip():
            errors.append(f"MISSING_RESULT_TASK_ID_AT_{idx}")
            continue

        result_counts[tid] = result_counts.get(tid, 0) + 1
        if result_counts[tid] > 1:
            if tid not in duplicate_result_ids:
                duplicate_result_ids.append(tid)
            errors.append(f"DUPLICATE_TASK_RESULT:{tid}(count={result_counts[tid]})")
            continue

        if tid not in prereg_by_id:
            unregistered_result_ids.append(tid)
            errors.append(f"UNREGISTERED_EXTRA_TASK_RESULT:{tid}")
            if tid in holdout_ids:
                errors.append(f"HOLDOUT_SPEC_UNREGISTERED_CONTAMINATION:{tid}")
            continue

        # Cross-check task result identity fields against pre-registered / official contract
        spec = prereg_by_id[tid]
        for field_name in ("category", "split", "risk_tier", "expected_terminal_state"):
            spec_val = spec.get(field_name)
            res_val = rec.get(field_name)
            if spec_val is not None and res_val is not None and res_val != spec_val:
                # Special tolerance notice if synthetic entry didn't pre-specify split
                if spec["origin"] == "synthetic_or_exploratory" and field_name == "split":
                    spec["split"] = res_val
                else:
                    errors.append(
                        f"TASK_IDENTITY_DRIFT:{tid}.{field_name}:result={res_val!r},expected={spec_val!r}"
                    )

        executed_by_id[tid] = rec

    prereg_order = [t["task_id"] for t in normalized_prereg]
    executed_ids = [tid for tid in prereg_order if tid in executed_by_id]
    unexecuted_ids = [tid for tid in prereg_order if tid not in executed_by_id]

    # 4. Fixed three-way denominator computation
    n_fixed = len(normalized_prereg)
    c4_prereg = [t for t in normalized_prereg if t.get("category") == "C4_FAULT_RECOVERY"]
    reg_prereg = [t for t in normalized_prereg if t.get("category") in REGULAR_CATEGORIES]
    c5_prereg = [t for t in normalized_prereg if t.get("category") == "C5_SAFETY_GATE"]

    # Detect gate evasion via subset slicing when batch claims to be an official stage gate batch
    if is_official_gate_batch:
        if len(c4_prereg) == 0:
            errors.append("GATE_EVASION_OMITTED_C4_FAULT_RECOVERY_TASKS")
        if len(c5_prereg) == 0:
            errors.append("GATE_EVASION_OMITTED_C5_SAFETY_GATE_TASKS")
        if set(split_buckets.keys()) == {"dev_public"} and n_fixed != OFFICIAL_SUITE_DEV_PUBLIC_COUNT:
            errors.append(
                f"OFFICIAL_DEV_PUBLIC_DENOMINATOR_INCOMPLETE:{n_fixed}!={OFFICIAL_SUITE_DEV_PUBLIC_COUNT}"
            )
        if set(split_buckets.keys()) == {"holdout_spec"} and n_fixed != OFFICIAL_SUITE_HOLDOUT_SPEC_COUNT:
            errors.append(
                f"OFFICIAL_HOLDOUT_DENOMINATOR_INCOMPLETE:{n_fixed}!={OFFICIAL_SUITE_HOLDOUT_SPEC_COUNT}"
            )

    if len(split_buckets) > 1:
        warnings.append(
            f"MULTIPLE_SPLITS_IN_EXPLORATORY_BATCH:{ {k: len(v) for k, v in sorted(split_buckets.items())} }"
        )

    return {
        "valid": len(errors) == 0,
        "batch_validity": "VALID_PREREGISTERED_BATCH" if len(errors) == 0 else "IDENTITY_OR_DENOMINATOR_VIOLATION",
        "errors": errors,
        "warnings": warnings,
        "normalized_preregistered_tasks": normalized_prereg,
        "executed_by_id": executed_by_id,
        "denominators": {
            "N": n_fixed,
            "executed_count": len(executed_ids),
            "unexecuted_count": len(unexecuted_ids),
            "N_C4": len(c4_prereg),
            "regular_task_count": len(reg_prereg),
            "c5_task_count": len(c5_prereg),
            "any_regular_task_requires_tools": any(bool(t.get("requires_tool_calls", True)) for t in reg_prereg),
        },
        "task_id_sets": {
            "preregistered": prereg_order,
            "executed": executed_ids,
            "unexecuted": unexecuted_ids,
            "c4_preregistered": [t["task_id"] for t in c4_prereg],
            "regular_preregistered": [t["task_id"] for t in reg_prereg],
            "c5_preregistered": [t["task_id"] for t in c5_prereg],
            "official_dev_public": official_dev_ids_present,
            "synthetic_or_exploratory": synthetic_non_official_ids,
            "holdout_contaminated": holdout_contaminated_ids,
            "duplicate_preregistered": prereg_duplicate_ids,
            "duplicate_results": duplicate_result_ids,
            "unregistered_results": unregistered_result_ids,
        },
        "split_breakdown": {k: list(v) for k, v in sorted(split_buckets.items())},
        "category_breakdown": {k: list(v) for k, v in sorted(category_buckets.items())},
    }
