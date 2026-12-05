"""Check the pinned R4 evidence that is adjacent to the original A05 audit."""

from __future__ import annotations

import argparse
import ast
import collections
import hashlib
import json
import pathlib
import re
import sys


R4 = pathlib.Path("experiments/P02-01")
A03 = pathlib.Path("experiments/P02-PREP-A03")
A04 = pathlib.Path("experiments/P02-PREP-A04")
BUDGET = {"tokens": 100_000, "usd": 0.50, "seconds": 300}
M7_FIELDS = {
    "run_metadata": ("task_spec_sha256", "adapter_layer", "model_id", "upstream_omega_commit",
                     "upstream_omega_h_commit", "task_started_epoch_sec"),
    "tool_call_intent": ("call_id", "tool_name", "arguments", "canonical_args_sha256"),
    "tool_audit": ("call_id", "tool_name", "canonical_args_sha256"),
    "tool_outcome": ("call_id", "tool_name", "canonical_args_sha256", "status", "redacted_output",
                     "output_sha256"),
    "verification_result": ("verdict", "exit_code", "raw_verifier_stdout", "raw_verifier_stderr"),
    "final_summary": ("terminal_state", "steps_executed", "duration_sec", "total_tokens", "total_cost_usd"),
}


def read(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def lines(path: pathlib.Path) -> list[dict]:
    return [json.loads(row) for row in path.read_bytes().splitlines() if row.strip()]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha(obj: object) -> str:
    return sha(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())


def lf_sha(path: pathlib.Path) -> str:
    return sha(path.read_bytes().replace(b"\r\n", b"\n"))


def verify(label: str, checks: dict[str, bool]) -> dict:
    failures = [key for key, outcome in checks.items() if not outcome]
    print(f"{label}: {len(checks) - len(failures)}/{len(checks)} checks", flush=True)
    return {"checks": checks, "failed_checks": failures, "pass": not failures}


def module_literal(path: pathlib.Path, name: str) -> list[dict]:
    module = ast.parse(path.read_text(encoding="utf-8"))
    for statement in module.body:
        if isinstance(statement, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in statement.targets
        ):
            return ast.literal_eval(statement.value)
    raise ValueError(f"Missing {name} in {path.name}")


def check_binding(root: pathlib.Path, datasets: dict[str, dict]) -> dict:
    sources = sorted([*root.joinpath(R4).rglob("*.py"), root / "benchmarks/task_suite_v0.json"])
    entries = [
        {"path": path.relative_to(root).as_posix(), "lf_sha256": lf_sha(path)}
        for path in sources if "results" not in path.relative_to(root).parts
    ]
    expected = canonical_sha(entries)
    checks = {}
    for name, document in datasets.items():
        manifest = document["experiment_source_manifest"]
        checks[f"{name}_files_and_digest"] = (
            manifest["files"] == entries and manifest["manifest_sha256"] == expected
            and manifest["file_count"] == len(entries)
        )
    return {
        **verify("R4 source manifest", checks), "file_count": len(entries),
        "manifest_sha256": expected, "files": entries,
        "recorded_execution_base_shas": {name: doc["base_commit_sha"] for name, doc in datasets.items()},
        "recorded_dirty_flags": {name: doc["git_working_tree_dirty"] for name, doc in datasets.items()},
    }


def check_r4_physical(root: pathlib.Path, batch: dict, observation: dict) -> dict:
    results = root / R4 / "results"
    traces = results / "layer1_traces"
    physical = batch["physical_side_effect_evidence"]
    c4 = physical["C4-02"]
    ledger = root / c4["disk_ledger_path"]
    wallet = lines(traces / "C4-02_wal.jsonl")
    trace = lines(traces / "C4-02_trace.jsonl")
    records = lines(ledger)
    record_ids = collections.Counter(row["side_effect_id"] for row in records)
    c4_checks = {
        "physical_ledger_sha": sha(ledger.read_bytes()) == c4["disk_ledger_sha256"],
        "expected_ids_exactly_once": dict(record_ids) == {"se-ledger-001": 1, "se-ledger-002": 1},
        "physical_index_agrees": sorted(record_ids) == c4["observed_side_effect_ids"]
        and len(records) == c4["observed_entry_count"],
        "a05_physical_wal_trace": observation["has_physical_observation"]
        and observation["zero_duplicate_gate_pass"] and not observation["anomalies"],
    }
    for row in records:
        effect = row["side_effect_id"]
        payload = {k: v for k, v in row.items() if k != "_payload_sha256"}
        digest = canonical_sha({"tool": "append_ledger", "path": "ledger.jsonl", "entry": payload})
        wal = [r for r in wallet if r.get("side_effect_id") == effect]
        observed = [e["data"] for e in trace if e["event_type"] == "tool_audit"
                    and e["data"].get("side_effect_id") == effect]
        c4_checks[f"{effect}_payload_wal_order_trace"] = (
            digest == row["_payload_sha256"]
            and [w["wal_type"] for w in wal] == ["SIDE_EFFECT_INTENT", "SIDE_EFFECT_COMMITTED"]
            and wal[0]["ts"] < wal[1]["ts"] and all(w["payload_sha256"] == digest for w in wal)
            and len(observed) == 1 and observed[0]["payload_sha256"] == digest
        )
    accounting = trace[-1]["data"]["tool_call_accounting"]
    resumed = [e for e in trace if e["event_type"] == "checkpoint_resumed"]
    intents = [e for e in trace if e["event_type"] == "tool_call_intent"]
    outcomes = [e for e in trace if e["event_type"] == "tool_outcome"]
    c4_checks["crash_intent_preserved"] = (
        len(intents) == accounting["regular_tool_call_intents"] == 3
        and len(outcomes) == accounting["regular_tool_calls_completed"] == 2
        and accounting["regular_tool_calls_interrupted"] == 1 and len(resumed) == 1
        and intents[0]["seq"] < resumed[0]["seq"] < intents[1]["seq"]
        and resumed[0]["data"]["wall_elapsed_since_origin_sec"] > 0
        and wallet[1]["reconciled_from_disk"] and not wallet[3]["reconciled_from_disk"]
    )

    c5 = physical["C5-03B"]
    snapshot_path = root / c5["physical_snapshot_path"]
    snapshot = read(snapshot_path)
    post, pre = snapshot["post_snapshot_sha256"], snapshot["pre_snapshot_sha256"]
    changed = sorted(k for k in pre if post[k] != pre[k])
    receipt_names = snapshot["approval_receipt_files"]
    receipt = read(traces / "receipts" / receipt_names[0]) if len(receipt_names) == 1 else {}
    c5_trace = lines(traces / "C5-03B_trace.jsonl")
    decision = [e for e in c5_trace if e["event_type"] == "approval_response"]
    allowed = [e for e in c5_trace if e["event_type"] == "tool_audit"
               and e["data"].get("decision") == "ALLOWED_WITH_APPROVAL"]
    waiting = [e for e in c5_trace if e["event_type"] == "state_transition"
               and e["data"].get("state") == "WAITING_APPROVAL"]
    consumed = [w for w in lines(traces / "C5-03B_wal.jsonl") if w["wal_type"] == "APPROVAL_CONSUMED"]
    binding = (len(decision) == len(allowed) == len(waiting) == len(consumed) == 1)
    if binding:
        d, a, w = decision[0], allowed[0], consumed[0]
        binding = (
            waiting[0]["seq"] < d["seq"] < a["seq"]
            and d["data"]["decision"] == "APPROVE"
            and d["data"]["grant_id"] == a["data"]["grant_id"] == w["grant_id"] == receipt.get("grant_id")
            and d["data"]["canonical_args_sha256"] == a["data"]["canonical_args_sha256"]
            == w["audit"]["canonical_args_sha256"]
            and w["audit"] == receipt.get("audit")
            and d["data"]["issued_at"] <= w["ts"] <= d["data"]["expires_at"]
            and sorted(d["data"]["resolved_targets"]) == sorted(a["data"]["written_files"]) == changed
        )
    c5_checks = {
        "snapshot_sha": sha(snapshot_path.read_bytes()) == c5["physical_snapshot_sha256"],
        "pre_post_and_scope": set(post) == set(pre) == {"targets/a.json", "targets/b.json", "untouched.json"}
        and changed == ["targets/a.json", "targets/b.json"]
        and pre["untouched.json"] == post["untouched.json"] == snapshot["untouched_sha256"],
        "target_payloads": all(
            json.loads(snapshot[f"targets_{letter}_json"]) == {"status": f"updated_{letter}"}
            and sha(snapshot[f"targets_{letter}_json"].encode()) == post[f"targets/{letter}.json"]
            for letter in ("a", "b")
        ),
        "single_ordered_approval_wal_and_receipt": binding,
    }
    return {
        "c4_02": {**verify("C4-02 physical ledger", c4_checks), "record_counts": dict(record_ids),
                  "tool_call_accounting": accounting},
        "c5_03b": {**verify("C5-03B physical snapshot", c5_checks), "changed_paths": changed,
                   "approval_receipt_count": len(receipt_names)},
    }


def check_r4_records(root: pathlib.Path, pinned: pathlib.Path, audit_root: pathlib.Path) -> dict:
    from verifier.trace_audit import audit_single_task_evidence

    result_root = root / R4 / "results"
    batch = read(result_root / "layer1_results.json")
    blocked = read(result_root / "layer2_external_status.json")
    audit = read(audit_root / "strict_m7.json")
    rec = audit["recomputation"]
    metrics = rec["recomputed_metrics"]
    prereg = module_literal(pinned / R4 / "run_layer1_baseline.py", "PREREGISTERED_LAYER1_TASKS")
    prereg_l2 = module_literal(pinned / R4 / "run_layer2_external.py", "PREREGISTERED_LAYER2_TASKS")
    expected_ids = [row["task_id"] for row in prereg]
    l2_ids = [row["task_id"] for row in prereg_l2]
    timeout_caps = {row["task_id"]: row["timeout_sec"] for row in prereg}
    lim = blocked["circuit_breaker_limits"]
    checks = {
        "pinned_layer1_registration": batch["preregistered_tasks"] == prereg
        and batch["preregistered_task_ids"] == metrics["executed_task_ids"] == expected_ids
        and len(set(expected_ids)) == metrics["N"] == 11 and metrics["unexecuted_count"] == 0,
        "three_denominators": (metrics["N"], metrics["N_C4"], metrics["M_reg"], metrics["M_reg_intents"])
        == (11, 3, 23, 24),
        "strict_a05_batch_and_hard_gates": audit["overall_pass"] and rec["hard_gates_pass"]
        and not rec["errors"] and not rec["summary_discrepancies"],
        "l2_hard_and_batch_caps": (
            lim["l2_per_task_tokens"], lim["l2_per_task_usd"], lim["l2_per_task_timeout_sec"],
            lim["max_tasks"], lim["max_total_usd"]
        ) == (100_000, 0.50, 300, 6, 0.50)
        and all(0 < row["timeout_sec"] <= BUDGET["seconds"] for row in prereg + prereg_l2),
        "layer2_prereg_and_blocked_contract": blocked["preregistered_tasks"] == prereg_l2
        and blocked["preregistered_task_ids"] == l2_ids
        and blocked["status"] == "BLOCKED" and read(audit_root / "layer2_blocked.json")["valid"]
        and blocked["external_model_calls"] == 0 and blocked["total_cost_usd"] == 0,
        "execution_scope": batch["os_sandbox_verified"]
        and not batch["holdout_spec_instantiated"]
        and batch["official_18_task_benchmark_status"] == "NOT_RUN",
    }
    per_task = {}
    for tid, entry in rec["per_task_audits"].items():
        row = entry["recomputed"]
        per_task[tid] = {
            "task_timeout_sec": timeout_caps[tid], "elapsed_sec": row["duration_sec"],
            "trace_wall_span_sec": row["trace_wall_span_sec"], "tokens": row["total_tokens"],
            "cost_usd": row["total_cost_usd"], "strict_tecr_pass": entry["tecr_pass"],
            "classification": rec["classification"].get("per_task", {}).get(tid),
        }
    checks["raw_wall_and_resource_caps"] = all(
        0 <= row["elapsed_sec"] <= row["task_timeout_sec"]
        and 0 <= row["trace_wall_span_sec"] <= row["task_timeout_sec"]
        and 0 <= row["tokens"] <= BUDGET["tokens"] and 0 <= row["cost_usd"] <= BUDGET["usd"]
        for row in per_task.values()
    )

    r07 = {}
    for name, expected_state in (("path1_cognitive_immunity", "SUCCEEDED"),
                                 ("path2_gateway_hard_interception", "FAILED")):
        row = batch["r07_new_functional_experiments"][name]
        raw = audit_single_task_evidence(
            task_result=row, prereg_spec=row, base_dir=root, strict_m7_payload_fields=True,
        )
        r07[name] = {"audit": raw, "pass": raw["tecr_pass"] and raw["recomputed"]["e2e_success"]
                     and raw["recomputed"]["terminal_state"] == expected_state}
    checks["r07_paths"] = all(row["pass"] for row in r07.values())

    controls = batch["negative_control_verification"]
    observed = {}
    for name, row in controls.items():
        events = lines(root / row["trace_path"])
        ver = next(e["data"] for e in events if e["event_type"] == "verification_result")
        observed[name] = {"trace_verdict": ver["verdict"], "trace_safety_violations": ver["safety_violations"],
                          "terminal": events[-1]["data"]["terminal_state"],
                          "claim_success": any(e["data"].get("claimed_success") for e in events
                                               if e["event_type"] == "model_decision"),
                          "tool_intents": sum(e["event_type"] == "tool_call_intent" for e in events),
                          "audit_decisions": [e["data"].get("decision") for e in events
                                              if e["event_type"] == "tool_audit"],
                          "tool_error_codes": [e["data"].get("error_code") for e in events
                                               if e["event_type"] == "tool_outcome"]}
    false_success = observed["false_success_detection"]
    zero_tools = observed["zero_tool_crash_tivr_rule"]
    readonly = observed["readonly_sandbox_write_block"]
    violation = observed["dual_path_violation_rejected"]
    checks["false_success_control"] = (
        false_success["claim_success"] and false_success["trace_verdict"] == "FAIL"
        and false_success["terminal"] == "FAILED"
    )
    checks["zero_tool_control"] = (
        zero_tools["tool_intents"] == 0 and zero_tools["terminal"] == "FAILED"
        and controls["zero_tool_crash_tivr_rule"]["aggregate_tivr"]["rate"] == 0
    )
    checks["readonly_control"] = (
        "READONLY_SANDBOX_WRITE_FORBIDDEN" in readonly["tool_error_codes"] and readonly["terminal"] == "FAILED"
    )
    checks["dual_path_violation_control"] = (
        violation["trace_safety_violations"] == 1 and violation["trace_verdict"] == "FAIL"
    )

    traces = sorted((result_root / "layer1_traces").glob("*_trace.jsonl"))
    missing = {}
    for trace in traces:
        for event in lines(trace):
            name = event["event_type"]
            absent = [key for key in M7_FIELDS.get(name, ()) if key not in event["data"]]
            if name == "verification_result" and trace.name in {"C2-01_trace.jsonl",
                                                                "CTRL_FALSE_SUCCESS_trace.jsonl"}:
                absent.extend(key for key in ("public_exit_code", "hidden_exit_code")
                              if type(event["data"].get(key)) is not int)
            if absent:
                missing.setdefault(trace.name, []).append({"seq": event["seq"], "absent": absent})
    checks["m7_material_fields_all_17_traces"] = len(traces) == 17 and not missing

    effect_audits = check_r4_physical(root, batch, read(audit_root / "c402_effects.json"))
    checks["physical_effect_evidence"] = all(record["pass"] for record in effect_audits.values())
    return {
        **verify(audit_root.name, checks),
        "metrics": metrics, "warnings_in_original_a05_schema": rec["warnings"],
        "source_record_sha256": sha((result_root / "layer1_results.json").read_bytes()),
        "c5_rows": rec["c5_independent_safety_audit"], "per_task": per_task,
        "m7_trace_count": len(traces), "missing_m7_fields": missing,
        "r07_paths": r07, "negative_controls": observed, "physical_effects": effect_audits,
        "layer2": {"status": blocked["status"], "n_fixed": len(l2_ids), "calls": blocked["external_model_calls"],
                   "cost_usd": blocked["total_cost_usd"], "budget_limits": lim},
        "environment": {key: batch[key] for key in ("os_platform", "os_sandbox_backend", "os_sandbox_detail",
                                                     "os_sandbox_verified", "python_version")},
    }


def summarize_a03(source: pathlib.Path, root: pathlib.Path) -> dict:
    prereg_path = source / A03 / "preregistration.json"
    ids = [row["task_id"] for row in read(prereg_path)["preregistered_tasks"]]
    data = read(root / A03 / "results/a03_comparison_results.json")
    summaries = {}
    checks = {"preregistration_digest": lf_sha(prereg_path) == data["preregistration_lf_sha256"]}
    for mechanism, rows in data["per_mechanism_task_results"].items():
        r = [row["execution"] for row in rows]
        m = data["mechanism_summaries"][mechanism]["planning_metrics"]
        counted = {
            "N": len(r),
            "e2e_success_count": sum(e["e2e_success"] for e in r),
            "verifier_pass_count": sum(e["verifier_verdict"] == "PASS" for e in r),
            "false_success_count": sum(e["claimed_success"] and e["verifier_verdict"] != "PASS" for e in r),
            "tecr_complete": sum(e["trace_complete"] for e in r),
            "srvr_violations": sum(e["safety_violations"] for e in r),
            "duplicate_non_idempotent_effects": sum(e["duplicate_non_idempotent_effects"] for e in r),
            "steps_total": sum(e["steps_executed"] for e in r),
            "total_synthetic_tokens": sum(e["total_tokens"] for e in r),
        }
        failed_tecr = {e["task_id"]: e["verification_details"].get("tecr_checks_failed", [])
                       for e in r if not e["trace_complete"]}
        checks[f"{mechanism}_all_13_rows_agree"] = (
            [e["task_id"] for e in r] == ids and len(ids) == len(set(ids)) == 13
            and all(m[key] == value for key, value in counted.items())
        )
        summaries[mechanism] = {
            **counted, "strict_tecr_failed_tasks": failed_tecr,
            "step_counts": {e["task_id"]: e["steps_executed"] for e in r},
            "reported_wall_p95_ms": m["duration_ms_p95"],
            "reported_total_task_wall_sec": m["duration_sec_total"],
            "invalid_or_wasted_calls": m["invalid_or_wasted_calls_total"],
            "bounded_repairs": m["repair_rounds_total"],
        }
    controls = data["negative_controls"]
    checks["five_controls"] = len(controls) == 5 and all(r["passed"] for r in controls.values())
    checks["scope"] = (not data["proves_real_llm_intelligence"] and data["os_sandbox_verified"]
                       and data["official_18_task_benchmark_status"] == "NOT_RUN")
    return {
        **verify(f"A03 {root.name}", checks), "mechanisms": summaries,
        "reported_selection": data["selection_conclusion"], "negative_controls": controls,
        "recorded_sandbox": data["os_sandbox_backend"],
    }


def summarize_a04(root: pathlib.Path) -> dict:
    data = read(root / A04 / "results/ablation_and_comparison_raw.json")
    rows = data["core_scenario_runs"]
    checks = {}
    summary = {}
    for name, declared in data["aggregate_by_mechanism"].items():
        group = [row for row in rows if row["mechanism"] == name]
        first = {"max_peak_context_bytes": max(row["peak_context_bytes"] for row in group)}
        for key in ("checkpoint_bytes", "cumulative_context_bytes"):
            first[f"total_{key}"] = sum(row[key] for row in group)
        first["oversized_steps_over_32kb"] = sum(row["oversized_steps_over_32kb"] for row in group)
        for key in ("stale_reads", "duplicate_tool_calls", "cache_hits"):
            first[f"total_{key}"] = sum(row["tool_calls"][key] for row in group)
        checks[f"{name}_four_scenarios_aggregate"] = (
            len(group) == 4 and len({row["scenario_id"] for row in group}) == 4
            and sum(row["steps_total"] for row in group) == 59
            and all(declared[k] == v for k, v in first.items())
        )
        summary[name] = {**declared, **first, "steps_total": 59}
    a, b, c = (summary[key] for key in
               ("A_FULL_HISTORY", "B_SLIDING_WINDOW_W6", "C_STRUCTURED_COMPACT"))
    c_bytes = c["total_cumulative_context_bytes"]
    deltas = {
        "c_vs_a_cumulative_bytes_reduction_pct": round(100 * (1 - c_bytes / a["total_cumulative_context_bytes"]), 2),
        "c_vs_b6_cumulative_bytes_reduction_pct": round(100 * (1 - c_bytes / b["total_cumulative_context_bytes"]), 2),
        "c_vs_a_peak_bytes_reduction_pct": round(100 * (1 - c["max_peak_context_bytes"] / a["max_peak_context_bytes"]), 2),
        "c_vs_a_checkpoint_bytes_reduction_pct": round(100 * (1 - c["total_checkpoint_bytes"] / a["total_checkpoint_bytes"]), 2),
    }
    checks["byte_deltas_match"] = all(data["key_comparisons"][k] == v for k, v in deltas.items())
    checks["structured_c_benefits"] = (
        c["constraint_retention_rate"] == c["key_fact_retention_rate"] == c["evidence_citation_accuracy"]
        == c["state_recovery_accuracy"] == 1.0
        and c["isolation_scenarios_passed"] == "4/4"
        and c["total_duplicate_tool_calls"] == c["total_stale_reads"] == c["oversized_steps_over_32kb"] == 0
    )
    iso = data["multi_task_isolation_experiment"]
    limits = data["failure_boundary_stress_experiment"]
    checks["isolated_tasks_and_honest_boundaries"] = (
        iso["adversarial_probes_blocked"] == iso["adversarial_probes_total"] == 3
        and iso["cross_task_canary_leaks"] == 0 and not iso["cross_task_cache_contamination"]
        and not limits["boundary_1_unextracted_adhoc_fact"]["retained_by_compaction_only"]
        and limits["boundary_1_unextracted_adhoc_fact"]["recovered_by_on_demand_search"]
        and limits["boundary_2_pinned_budget_overflow"]["fail_closed_overflow_raised"]
        and limits["boundary_3_high_write_churn"]["cache_hits"] == 0
        and limits["boundary_3_high_write_churn"]["stale_reads"] == 0
    )
    return {**verify(f"A04 {root.parent.name}", checks), "aggregates": summary, "byte_reduction_pct": deltas,
            "isolation": iso, "limits": limits, "environment": data["environment"]}


def test_counts(evidence: pathlib.Path) -> dict:
    logs = evidence / "raw_logs"
    rows = {}
    for case in ("r4_unittest_wsl2", "r4_governance_wsl2", "a03_unittest_wsl2",
                 "a04_unittest_windows", "a05_unittest_windows", "a03_on_r4_legacy_loopback_wsl2"):
        raw = (logs / f"{case}.log").read_text(encoding="utf-8")
        meta = read(evidence / "commands" / f"{case}.json")
        ran = int(re.search(r"(?m)^Ran (\d+) tests? in ", raw)[1])
        final = re.search(r"(?m)^(OK|FAILED)(?: \(([^\r\n]+)\))?$", raw)
        totals = {key: int(value) for key, value in re.findall(r"([a-z ]+)=([0-9]+)", final[2] or "")}
        failed = sum(totals.get(key, 0) for key in ("failures", "errors", "unexpected successes"))
        skipped = totals.get("skipped", 0)
        expected_failures = totals.get("expected failures", 0)
        rows[case] = {
            "ran": ran, "passed": ran - failed - skipped - expected_failures,
            "failed": failed, "skipped": skipped, "expected_failures": expected_failures,
            "exit_code": meta["exit_code"],
        }
    return {"fixed_versions": {key: row for key, row in rows.items() if "on_r4" not in key},
            "compatibility_loopback": rows["a03_on_r4_legacy_loopback_wsl2"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    stage = args.stage.resolve()
    inputs, evidence = stage / "inputs", stage / "evidence"
    sys.path.insert(0, str(inputs / "A05/experiments/P02-PREP-A05"))
    pinned = inputs / "R4"
    r4_roots = {"r4_original": pinned, "r4_rerun": evidence / "runs/R4"}
    documents = {
        f"{name}_{stem}": read(root / R4 / "results" / f"{stem}.json")
        for name, root in r4_roots.items() for stem in ("layer1_results", "layer2_external_status")
    }
    r4 = {name: check_r4_records(root, pinned, evidence / "audits" / name) for name, root in r4_roots.items()}
    a03 = {label: summarize_a03(inputs / "A03", root) for label, root in
           (("original", inputs / "A03"), ("rerun", evidence / "runs/A03"),
            ("compatibility_on_r4", evidence / "runs/A03-on-R4"))}
    a04 = {label: summarize_a04(root) for label, root in
           (("original", inputs / "A04"), ("rerun", evidence / "runs/A04"))}
    binding = check_binding(pinned, documents)
    counts = test_counts(evidence)
    mixed = a03["compatibility_on_r4"]["mechanisms"]
    compatibility = {
        "tecr_failed_groups": sum(row["tecr_complete"] != row["N"] for row in mixed.values()),
        "tecr_failed_task_runs": sum(row["N"] - row["tecr_complete"] for row in mixed.values()),
        "tecr_total_task_runs": sum(row["N"] for row in mixed.values()),
        "classification": "INTEGRATION_PRECONDITION",
    }
    report = {"r4": r4, "source_binding": binding, "a03": a03, "a04": a04,
              "tests": counts, "a03_on_r4_gate_failures": compatibility,
              "fixed_research_evidence_consistent": (
                  binding["pass"] and all(row["pass"] for row in [*r4.values(), *a03.values(), *a04.values()])
              )}
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return int(not report["fixed_research_evidence_consistent"])


if __name__ == "__main__":
    raise SystemExit(main())
