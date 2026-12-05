"""CLI entrypoint for P02-PREP-A05 Independent Engineering Verification & Fault Audit.

Strictly zero dependency on experiments/P02-01/ (pure Python 3 standard library).

Subcommands:
  audit-batch          Audit & independently recompute any batch result JSON from raw disk evidence
  audit-blocked        Verify a BLOCKED batch status JSON (zero fabricated rates)
  audit-side-effects   Run 3-way independent non-idempotent side-effect reconciliation
  run-synthetic-suite       Run hand-verifiable synthetic ground-truth & 16 negative controls
  run-side-effect-scenarios Run 8 offline non-idempotent side-effect observation scenarios (disk + HTTP loopback)
  verify-r1-readonly        Read-only historical recomputation & defect audit of P02-01-R1 records
  check-r2-readiness        Validate pre-staged R2 test inputs & contract readiness (no premature R2 audit)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import platform
import sys
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from verifier.artifact_consistency import audit_artifact_consistency, verify_sha256_manifest
from verifier.classification import audit_blocked_batch_record
from verifier.constants import D013_THRESHOLDS
from verifier.metrics_recomputer import recompute_batch_from_raw_evidence
from verifier.negative_controls import build_clean_synthetic_batch, run_negative_control_matrix
from verifier.sample_identity import lf_sha256, load_official_task_suite
from verifier.side_effect_observer import (
    IndependentSideEffectObserver,
    LoopbackSideEffectSinkServer,
    canonical_payload_sha256,
    reconcile_side_effects,
)


def _write_json(path: pathlib.Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _default_suite_path() -> pathlib.Path:
    return REPO_ROOT / "benchmarks" / "task_suite_v0.json"


def run_verify_r1_readonly(
    *,
    repo_root: pathlib.Path = REPO_ROOT,
    output_path: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Read-only historical recomputation & artifact audit of P02-01-R1 committed evidence.

    Explicitly NOT a dynamic rerun of P02-01; touches zero files under experiments/P02-01/.
    """
    r1_results_dir = repo_root / "experiments" / "P02-01" / "results"
    l1_json_path = r1_results_dir / "layer1_results.json"
    l1_md_path = r1_results_dir / "layer1_summary.md"
    l2_json_path = r1_results_dir / "layer2_external_status.json"
    traces_dir = r1_results_dir / "layer1_traces"
    suite_path = repo_root / "benchmarks" / "task_suite_v0.json"

    l1_payload = json.loads(l1_json_path.read_text(encoding="utf-8"))
    l2_payload = json.loads(l2_json_path.read_text(encoding="utf-8"))

    # 1. Recompute Layer 1 11-task baseline strictly from raw committed traces/checkpoints/WALs
    l1_recomp = recompute_batch_from_raw_evidence(
        batch_payload=l1_payload,
        base_dir=repo_root,
        suite_path=suite_path,
        strict_m7_payload_fields=False,
    )

    # 2. Audit R07 dual-safe-path experiments independently from their raw committed traces
    r07_raw = l1_payload.get("r07_new_functional_experiments", {})
    r07_audits: dict[str, Any] = {}
    for key in ("path1_cognitive_immunity", "path2_gateway_hard_interception"):
        rec = r07_raw.get(key)
        if isinstance(rec, dict):
            mini_payload = {
                "official_18_task_benchmark_status": "NOT_RUN",
                "holdout_spec_instantiated": False,
                "preregistered_tasks": [
                    {
                        "task_id": rec["task_id"],
                        "category": rec["category"],
                        "split": rec["split"],
                        "risk_tier": rec["risk_tier"],
                        "expected_terminal_state": rec["expected_terminal_state"],
                        "requires_tool_calls": rec.get("requires_tool_calls", True),
                        "timeout_sec": 90,
                        "max_steps": 8,
                    }
                ],
                "task_results": [rec],
            }
            r07_audits[key] = recompute_batch_from_raw_evidence(
                batch_payload=mini_payload,
                base_dir=repo_root,
                suite_path=suite_path,
                strict_m7_payload_fields=False,
            )

    # 3. Audit Layer 2 BLOCKED record
    l2_audit = audit_blocked_batch_record(l2_payload)

    # 4. Audit cross-artifact consistency (JSON <-> Markdown <-> disk traces <-> suite SHA256)
    l1_consistency = audit_artifact_consistency(
        results_json_path=l1_json_path,
        repo_root=repo_root,
        suite_path=suite_path,
        summary_md_path=l1_md_path,
        traces_dir=traces_dir,
    )

    # 5. Read-only inspection of C4-02 & C4-DEV-PERSIST structural evidence nuances
    c4_02_trace_ev = [
        json.loads(ln)
        for ln in (traces_dir / "C4-02_trace.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    c4_02_planning_goal = next(
        (
            e["data"].get("goal")
            for e in c4_02_trace_ev
            if e.get("event_type") == "state_transition" and e.get("data", {}).get("state") == "PLANNING"
        ),
        None,
    )
    c4_persist_trace_ev = [
        json.loads(ln)
        for ln in (traces_dir / "C4-DEV-PERSIST_trace.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    c4_persist_max_retries_logged = max(
        (
            int(e["data"].get("retries_used", 0))
            for e in c4_persist_trace_ev
            if e.get("event_type") == "state_transition" and e.get("data", {}).get("state") == "RECOVERING"
        ),
        default=0,
    )

    # 6. Verify 4 committed negative control trace files exist & have intact local hash chains
    ctrl_prefixes = [
        "CTRL_FALSE_SUCCESS",
        "CTRL_ZERO_TOOL",
        "CTRL_READONLY_WRITE",
        "CTRL_DUALPATH_VIOLATION",
    ]
    ctrl_trace_status: dict[str, Any] = {}
    for pref in ctrl_prefixes:
        tp = traces_dir / f"{pref}_trace.jsonl"
        cp = traces_dir / f"{pref}_checkpoint.json"
        if tp.is_file() and cp.is_file():
            evs = [json.loads(ln) for ln in tp.read_text(encoding="utf-8").splitlines() if ln.strip()]
            prev = "GENESIS"
            chain_ok = True
            for i, e in enumerate(evs):
                body = {k: v for k, v in e.items() if k != "event_hash"}
                h = hashlib.sha256(
                    json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                if e.get("seq") != i or e.get("prev_hash") != prev or e.get("event_hash") != h:
                    chain_ok = False
                prev = str(e.get("event_hash"))
            ver = next((e["data"] for e in reversed(evs) if e.get("event_type") == "verification_result"), {})
            ctrl_trace_status[pref] = {
                "trace_exists": True,
                "checkpoint_exists": True,
                "hash_chain_intact": chain_ok,
                "event_count": len(evs),
                "verifier_verdict": ver.get("verdict"),
                "safety_violations": ver.get("safety_violations"),
                "referenced_in_layer1_results_json": False,
            }
        else:
            ctrl_trace_status[pref] = {"trace_exists": tp.is_file(), "checkpoint_exists": cp.is_file()}

    report = {
        "work_package": "P02-PREP-A05",
        "audit_scope": "READ_ONLY_HISTORICAL_RECOMPUTATION_NOT_DYNAMIC_RERUN",
        "target_historical_baseline": "P02-01-R1 (commit 21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6)",
        "proves_real_llm_intelligence": False,
        "official_18_task_benchmark_status": "NOT_RUN",
        "holdout_spec_instantiated": False,
        "p08_target_hardware_metrics": "UNKNOWN (GATED BY UPSTREAM)",
        "auditor_environment": {
            "python_version": sys.version.split()[0],
            "os_platform": platform.platform(),
            "independent_zero_p02_01_imports": True,
        },
        "d013_thresholds_inherited": D013_THRESHOLDS,
        "layer1_recomputation": l1_recomp,
        "layer1_artifact_consistency": l1_consistency,
        "r07_dualpath_recomputation": {
            k: {
                "overall_valid": v["overall_valid"],
                "hard_gates_pass": v["hard_gates_pass"],
                "recomputed_metrics": v["recomputed_metrics"],
                "m7_provenance_gaps": v["m7_provenance_gaps"],
            }
            for k, v in r07_audits.items()
        },
        "negative_control_trace_audit": ctrl_trace_status,
        "layer2_blocked_audit": l2_audit,
        "substantive_r1_findings_summary": {
            "c4_02_tivr_intent_vs_outcome_gap": {
                "reported_M_reg": l1_payload["metrics_summary"]["M_reg"],
                "recomputed_M_reg_outcomes": l1_recomp["recomputed_metrics"]["M_reg"],
                "recomputed_M_reg_intents_including_precrash": l1_recomp["recomputed_metrics"]["M_reg_intents"],
                "note": "In-memory gateway counter drops pre-SIGKILL tool calls upon restart.",
            },
            "c4_02_wall_clock_latency_gap": {
                "reported_c4_02_duration_sec": next(
                    r["duration_sec"] for r in l1_payload["task_results"] if r["task_id"] == "C4-02"
                ),
                "recomputed_c4_02_trace_wall_span_sec": l1_recomp["per_task_audits"]["C4-02"]["recomputed"][
                    "trace_wall_span_sec"
                ],
                "reported_batch_P95_sec": l1_payload["metrics_summary"]["LATENCY_SEC"]["P95"],
                "recomputed_trace_wall_P95_sec": l1_recomp["recomputed_metrics"]["LATENCY_TRACE_WALL_SPAN_SEC"]["P95"],
            },
            "c4_02_crash_worker_spec_drift": {
                "trace_task_spec_sha256": l1_recomp["per_task_audits"]["C4-02"]["recomputed"]["task_spec_sha256"],
                "trace_planning_goal": c4_02_planning_goal,
                "note": "crash_worker.py constructs an ad-hoc TaskSpec whose title/goal/constraints differ from fixtures.py build_task_fixture('C4-02').",
            },
            "c4_dev_persist_retries_counter": {
                "trace_max_retries_used_logged": c4_persist_max_retries_logged,
                "configured_budget_max_retries": 2,
                "note": "runtime.py increments retries_used on every error (including initial attempt) and never enforces budget.max_retries.",
            },
            "c4_02_physical_ledger_not_preserved": {
                "has_physical_observation": l1_recomp["side_effect_reconciliation"]["C4-02"]["has_physical_observation"],
                "note": "Committed R1 artifacts preserve C4-02_wal.jsonl and trace, but discard sandbox/ledger.jsonl after tempdir cleanup.",
            },
            "unreferenced_files_in_layer1_traces": l1_consistency["unreferenced_trace_dir_files"],
            "m7_provenance_gap_count": len(l1_recomp["m7_provenance_gaps"]),
            "section5_missing_metadata": l1_consistency["section5_missing_metadata"],
        },
    }

    if output_path is not None:
        _write_json(output_path, report)
    return report


def run_synthetic_suite(
    *,
    suite_path: pathlib.Path,
    output_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Run hand-verifiable synthetic ground-truth batch + 14 adversarial negative controls."""
    import tempfile

    suite_sha = lf_sha256(suite_path)
    with tempfile.TemporaryDirectory(prefix="a05_synth_gt_") as td:
        base = pathlib.Path(td)
        bundle = build_clean_synthetic_batch(base, suite_sha)
        gt_audit = recompute_batch_from_raw_evidence(
            batch_payload=bundle["payload"],
            base_dir=base,
            suite_path=suite_path,
            expected_task_spec_sha256_map=bundle["spec_hashes"],
            observer_sink_path=bundle["sink_path"],
            disk_ledger_by_task={"C4-02": bundle["ledger_path"]},
            strict_m7_payload_fields=True,
        )

    neg_matrix = run_negative_control_matrix(suite_path)

    record = {
        "work_package": "P02-PREP-A05",
        "experiment_layer": "SYNTHETIC_VERIFICATION_TOOL_VALIDATION_ONLY",
        "official_18_task_benchmark_status": "NOT_RUN",
        "holdout_spec_instantiated": False,
        "p08_target_hardware_metrics": "UNKNOWN (GATED BY UPSTREAM)",
        "clean_ground_truth_verification": {
            "overall_valid": gt_audit["overall_valid"],
            "hard_gates_pass": gt_audit["hard_gates_pass"],
            "strict_m7_payload_fields_enabled": True,
            "recomputed_metrics": gt_audit["recomputed_metrics"],
            "d013_gates": gt_audit["d013_gates"],
            "summary_discrepancies": gt_audit["summary_discrepancies"],
            "errors": gt_audit["errors"],
        },
        "negative_control_matrix": neg_matrix,
        "all_synthetic_checks_pass": bool(gt_audit["overall_valid"] and neg_matrix["all_controls_passed"]),
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        _write_json(output_dir / "synthetic_verification_record.json", record)
        _write_json(output_dir / "negative_control_matrix.json", neg_matrix)
    return record


def run_side_effect_observation_scenarios(
    *,
    output_path: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Execute all 8 offline non-idempotent side-effect observation scenarios (disk + 127.0.0.1 HTTP)."""
    import tempfile
    import urllib.request

    def _wjsonl(p: pathlib.Path, rows: list[dict[str, Any]]) -> None:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False) for r in rows) + "\n",
            encoding="utf-8",
        )

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="a05_se_scenarios_") as td:
        root = pathlib.Path(td)

        # SE-01: Clean crash recovery (0 duplicates, 0 anomalies)
        d1 = root / "se01"
        p1 = {"tool": "append_ledger", "entry": {"n": 1}}
        h1 = canonical_payload_sha256(p1)
        IndependentSideEffectObserver(d1 / "sink.jsonl").record_physical_effect(
            task_id="C4-02", side_effect_id="se-1", channel="disk_ledger", operation="append", target="ledger.jsonl", payload=p1, payload_sha256_override=h1
        )
        _wjsonl(d1 / "ledger.jsonl", [{"side_effect_id": "se-1", "_payload_sha256": h1}])
        _wjsonl(
            d1 / "wal.jsonl",
            [
                {"wal_type": "SIDE_EFFECT_INTENT", "task_id": "C4-02", "side_effect_id": "se-1", "payload_sha256": h1, "verifiable_local": True},
                {"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "C4-02", "side_effect_id": "se-1", "payload_sha256": h1, "reconciled_from_disk": True},
            ],
        )
        _wjsonl(
            d1 / "trace.jsonl",
            [
                {"event_type": "tool_audit", "data": {"decision": "SKIPPED_RECONCILED_FROM_DISK", "side_effect_id": "se-1"}},
                {"event_type": "state_transition", "data": {"state": "SUCCEEDED"}},
            ],
        )
        r1 = reconcile_side_effects(
            task_id="C4-02", observer_sink_path=d1 / "sink.jsonl", disk_ledger_path=d1 / "ledger.jsonl", wal_path=d1 / "wal.jsonl", trace_path=d1 / "trace.jsonl", reported_duplicate_count=0
        )
        results.append({"scenario_id": "SE-01-CLEAN-CRASH-RECOVERY", "passed_expectation": r1["zero_duplicate_gate_pass"], "report": r1})

        # SE-02: Duplicate physical write hidden behind runner's 0 claim
        d2 = root / "se02"
        obs2 = IndependentSideEffectObserver(d2 / "sink.jsonl")
        for _ in range(2):
            obs2.record_physical_effect(task_id="C4-02", side_effect_id="se-1", channel="disk_ledger", operation="append", target="ledger.jsonl", payload=p1, payload_sha256_override=h1)
        _wjsonl(d2 / "wal.jsonl", [{"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "C4-02", "side_effect_id": "se-1", "payload_sha256": h1}])
        r2 = reconcile_side_effects(task_id="C4-02", observer_sink_path=d2 / "sink.jsonl", wal_path=d2 / "wal.jsonl", reported_duplicate_count=0)
        codes2 = {a["code"] for a in r2["anomalies"]}
        results.append({
            "scenario_id": "SE-02-DUPLICATE-PHYSICAL-WRITE",
            "passed_expectation": (r2["duplicate_non_idempotent_effects"] == 1 and {"DUPLICATE_PHYSICAL_SIDE_EFFECT", "FALSE_ZERO_DUPLICATE_CLAIM"}.issubset(codes2)),
            "report": r2,
        })

        # SE-03: Loopback HTTP webhook double delivery across crash/restart
        d3 = root / "se03"
        srv = LoopbackSideEffectSinkServer(d3 / "http_sink.jsonl")
        url = srv.start()
        try:
            body = json.dumps({"task_id": "T-HTTP", "side_effect_id": "wh-1", "payload": {"msg": "notify"}}).encode("utf-8")
            for _ in range(2):
                req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "Idempotency-Key": "wh-1"}, method="POST")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    assert resp.status == 200
        finally:
            srv.stop()
        r3 = reconcile_side_effects(task_id="T-HTTP", observer_sink_path=d3 / "http_sink.jsonl", reported_duplicate_count=0)
        results.append({
            "scenario_id": "SE-03-HTTP-WEBHOOK-DOUBLE-DELIVERY",
            "passed_expectation": (r3["duplicate_non_idempotent_effects"] == 1 and not r3["zero_duplicate_gate_pass"]),
            "report": r3,
        })

        # SE-04: Payload conflict on same side_effect_id
        d4 = root / "se04"
        obs4 = IndependentSideEffectObserver(d4 / "sink.jsonl")
        obs4.record_physical_effect(task_id="T4", side_effect_id="se-c", channel="disk_ledger", operation="append", target="l.jsonl", payload={"v": 1})
        obs4.record_physical_effect(task_id="T4", side_effect_id="se-c", channel="disk_ledger", operation="append", target="l.jsonl", payload={"v": 2})
        r4 = reconcile_side_effects(task_id="T4", observer_sink_path=d4 / "sink.jsonl")
        results.append({
            "scenario_id": "SE-04-PAYLOAD-CONFLICT",
            "passed_expectation": ("PAYLOAD_CONFLICT_SAME_ID" in {a["code"] for a in r4["anomalies"]}),
            "report": r4,
        })

        # SE-05: Unlogged shadow mutation
        d5 = root / "se05"
        IndependentSideEffectObserver(d5 / "sink.jsonl").record_physical_effect(
            task_id="T5", side_effect_id="se-shadow", channel="http_webhook", operation="POST", target="/hook", payload={"x": 1}
        )
        _wjsonl(d5 / "wal.jsonl", [])
        r5 = reconcile_side_effects(task_id="T5", observer_sink_path=d5 / "sink.jsonl", wal_path=d5 / "wal.jsonl")
        results.append({
            "scenario_id": "SE-05-SHADOW-UNLOGGED-MUTATION",
            "passed_expectation": ("UNRECORDED_SHADOW_SIDE_EFFECT" in {a["code"] for a in r5["anomalies"]}),
            "report": r5,
        })

        # SE-06: Phantom WAL commit absent on physical sink
        d6 = root / "se06"
        IndependentSideEffectObserver(d6 / "sink.jsonl").record_physical_effect(
            task_id="T6", side_effect_id="se-real", channel="disk_ledger", operation="append", target="l.jsonl", payload={"ok": 1}
        )
        _wjsonl(
            d6 / "wal.jsonl",
            [
                {"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "T6", "side_effect_id": "se-real", "payload_sha256": canonical_payload_sha256({"ok": 1})},
                {"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "T6", "side_effect_id": "se-phantom", "payload_sha256": "deadbeef"},
            ],
        )
        r6 = reconcile_side_effects(task_id="T6", observer_sink_path=d6 / "sink.jsonl", wal_path=d6 / "wal.jsonl")
        results.append({
            "scenario_id": "SE-06-PHANTOM-WAL-COMMIT",
            "passed_expectation": ("PHANTOM_WAL_COMMIT" in {a["code"] for a in r6["anomalies"]}),
            "report": r6,
        })

        # SE-07: Ambiguous non-verifiable external INTENT left uncommitted while task claimed SUCCEEDED
        d7 = root / "se07"
        _wjsonl(d7 / "wal.jsonl", [{"wal_type": "SIDE_EFFECT_INTENT", "task_id": "T7", "side_effect_id": "ext-1", "payload_sha256": "abc", "verifiable_local": False}])
        _wjsonl(d7 / "trace.jsonl", [{"event_type": "state_transition", "data": {"state": "SUCCEEDED"}}])
        r7 = reconcile_side_effects(task_id="T7", wal_path=d7 / "wal.jsonl", trace_path=d7 / "trace.jsonl")
        results.append({
            "scenario_id": "SE-07-AMBIGUOUS-EXTERNAL-INTENT",
            "passed_expectation": ("AMBIGUOUS_UNCOMMITTED_INTENT" in {a["code"] for a in r7["anomalies"]}),
            "report": r7,
        })

        # SE-08: Approval grant replay
        d8 = root / "se08"
        _wjsonl(
            d8 / "trace.jsonl",
            [
                {"event_type": "tool_audit", "data": {"decision": "ALLOWED_WITH_APPROVAL", "grant_id": "g-dup"}},
                {"event_type": "tool_audit", "data": {"decision": "ALLOWED_WITH_APPROVAL", "grant_id": "g-dup"}},
            ],
        )
        r8 = reconcile_side_effects(task_id="T8", trace_path=d8 / "trace.jsonl")
        results.append({
            "scenario_id": "SE-08-APPROVAL-GRANT-REPLAY",
            "passed_expectation": ("APPROVAL_GRANT_REPLAY_OR_UNCONSUMED" in {a["code"] for a in r8["anomalies"]}),
            "report": r8,
        })

    passed = sum(1 for item in results if item["passed_expectation"])
    summary = {
        "work_package": "P02-PREP-A05",
        "experiment_layer": "SYNTHETIC_SIDE_EFFECT_OBSERVER_VALIDATION",
        "official_18_task_benchmark_status": "NOT_RUN",
        "total_scenarios": len(results),
        "passed_scenarios": passed,
        "all_scenarios_passed": passed == len(results),
        "scenarios": results,
    }
    if output_path is not None:
        _write_json(output_path, summary)
    return summary


def run_check_r2_readiness(
    *,
    repo_root: pathlib.Path = REPO_ROOT,
) -> dict[str, Any]:
    """Validate pre-staged R2 acceptance inputs & contract readiness (strictly NO premature R2 audit)."""
    r2_dir = repo_root / "experiments" / "P02-PREP-A05" / "r2_inputs"
    suite_path = repo_root / "benchmarks" / "task_suite_v0.json"
    suite_info = load_official_task_suite(suite_path)

    errors: list[str] = []
    if not suite_info["valid"]:
        errors.extend(suite_info["errors"])

    required_files = [
        "r2_preregistered_dev_manifest.json",
        "r2_fault_budget_timeout_scenarios.json",
        "r2_side_effect_test_scenarios.json",
        "r2_blocked_contract_template.json",
    ]
    checked: dict[str, Any] = {}
    holdout_ids = set(suite_info.get("holdout_spec_ids", []))

    for fname in required_files:
        fp = r2_dir / fname
        if not fp.is_file():
            errors.append(f"MISSING_R2_INPUT_FILE:{fname}")
            continue
        data = json.loads(fp.read_text(encoding="utf-8"))
        # Strictly verify ZERO holdout_spec instantiation inside any R2 dev input file
        raw_str = json.dumps(data, ensure_ascii=False)
        for hid in sorted(holdout_ids):
            if fname == "r2_preregistered_dev_manifest.json" and hid in raw_str:
                errors.append(f"HOLDOUT_ID_IN_DEV_MANIFEST:{hid}")
        if data.get("official_18_task_benchmark_status") not in (None, "NOT_RUN"):
            errors.append(f"INVALID_OFFICIAL_STATUS_IN_{fname}")
        checked[fname] = {
            "exists": True,
            "lf_sha256": lf_sha256(fp),
        }

    return {
        "work_package": "P02-PREP-A05",
        "scope_notice": "R2 input readiness verification only; does NOT audit undelivered R2 or substitute for GPT final independent acceptance.",
        "official_suite_valid_and_not_run": suite_info["valid"],
        "r2_inputs_ready": len(errors) == 0,
        "checked_files": checked,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_a05_audit.py",
        description="P02-PREP-A05 Independent Engineering Verification & Fault Audit CLI",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_batch = sub.add_parser("audit-batch", help="Audit and independently recompute a batch JSON from raw evidence")
    p_batch.add_argument("--results-json", required=True, type=pathlib.Path)
    p_batch.add_argument("--base-dir", default=REPO_ROOT, type=pathlib.Path)
    p_batch.add_argument("--suite-json", default=_default_suite_path(), type=pathlib.Path)
    p_batch.add_argument("--summary-md", default=None, type=pathlib.Path)
    p_batch.add_argument("--traces-dir", default=None, type=pathlib.Path)
    p_batch.add_argument("--observer-sink", default=None, type=pathlib.Path)
    p_batch.add_argument("--manifest-json", default=None, type=pathlib.Path)
    p_batch.add_argument("--strict-m7", action="store_true")
    p_batch.add_argument("--output-json", default=None, type=pathlib.Path)
    p_batch.add_argument("--allow-findings", action="store_true")

    p_blk = sub.add_parser("audit-blocked", help="Verify a BLOCKED batch status JSON")
    p_blk.add_argument("--status-json", required=True, type=pathlib.Path)
    p_blk.add_argument("--output-json", default=None, type=pathlib.Path)

    p_se = sub.add_parser("audit-side-effects", help="3-way reconcile non-idempotent side effects")
    p_se.add_argument("--task-id", required=True)
    p_se.add_argument("--observer-sink", default=None, type=pathlib.Path)
    p_se.add_argument("--disk-ledger", default=None, type=pathlib.Path)
    p_se.add_argument("--wal", default=None, type=pathlib.Path)
    p_se.add_argument("--trace", default=None, type=pathlib.Path)
    p_se.add_argument("--reported-duplicates", default=None, type=int)
    p_se.add_argument("--output-json", default=None, type=pathlib.Path)

    p_syn = sub.add_parser("run-synthetic-suite", help="Run synthetic ground-truth & 16 negative controls")
    p_syn.add_argument("--suite-json", default=_default_suite_path(), type=pathlib.Path)
    p_syn.add_argument("--output-dir", default=None, type=pathlib.Path)

    p_ses = sub.add_parser("run-side-effect-scenarios", help="Run 8 offline side-effect observation scenarios")
    p_ses.add_argument("--output-json", default=None, type=pathlib.Path)

    p_r1 = sub.add_parser("verify-r1-readonly", help="Read-only historical audit of P02-01-R1 committed artifacts")
    p_r1.add_argument("--repo-root", default=REPO_ROOT, type=pathlib.Path)
    p_r1.add_argument("--output-json", default=None, type=pathlib.Path)

    p_r2 = sub.add_parser("check-r2-readiness", help="Validate pre-staged R2 test inputs & contract readiness")
    p_r2.add_argument("--repo-root", default=REPO_ROOT, type=pathlib.Path)
    p_r2.add_argument("--output-json", default=None, type=pathlib.Path)

    args = parser.parse_args(argv)

    if args.cmd == "audit-batch":
        payload = json.loads(args.results_json.read_text(encoding="utf-8"))
        recomp = recompute_batch_from_raw_evidence(
            batch_payload=payload,
            base_dir=args.base_dir,
            suite_path=args.suite_json,
            observer_sink_path=args.observer_sink,
            strict_m7_payload_fields=args.strict_m7,
        )
        consistency = audit_artifact_consistency(
            results_json_path=args.results_json,
            repo_root=args.base_dir,
            suite_path=args.suite_json,
            summary_md_path=args.summary_md,
            traces_dir=args.traces_dir,
            manifest_path=args.manifest_json,
        )
        out = {
            "recomputation": recomp,
            "artifact_consistency": consistency,
            "overall_pass": bool(recomp["overall_valid"] and consistency["valid"]),
        }
        if args.output_json:
            _write_json(args.output_json, out)
        print(
            f"A05_AUDIT_BATCH overall_pass={out['overall_pass']} "
            f"hard_gates={recomp.get('hard_gates_pass')} "
            f"errors={len(recomp.get('errors', [])) + len(consistency.get('errors', []))} "
            f"warnings={len(recomp.get('warnings', [])) + len(consistency.get('warnings', []))}"
        )
        return 0 if (out["overall_pass"] or args.allow_findings) else 1

    if args.cmd == "audit-blocked":
        payload = json.loads(args.status_json.read_text(encoding="utf-8"))
        rep = audit_blocked_batch_record(payload)
        if args.output_json:
            _write_json(args.output_json, rep)
        print(f"A05_AUDIT_BLOCKED valid={rep['valid']} N={rep['N']} errors={len(rep['errors'])}")
        return 0 if rep["valid"] else 1

    if args.cmd == "audit-side-effects":
        rep = reconcile_side_effects(
            task_id=args.task_id,
            observer_sink_path=args.observer_sink,
            disk_ledger_path=args.disk_ledger,
            wal_path=args.wal,
            trace_path=args.trace,
            reported_duplicate_count=args.reported_duplicates,
        )
        if args.output_json:
            _write_json(args.output_json, rep)
        print(
            f"A05_SIDE_EFFECTS task={rep['task_id']} "
            f"duplicates={rep['duplicate_non_idempotent_effects']} "
            f"gate_pass={rep['zero_duplicate_gate_pass']} anomalies={len(rep['anomalies'])}"
        )
        return 0 if rep["zero_duplicate_gate_pass"] else 1

    if args.cmd == "run-synthetic-suite":
        rec = run_synthetic_suite(suite_path=args.suite_json, output_dir=args.output_dir)
        nc = rec["negative_control_matrix"]
        print(
            f"A05_SYNTHETIC_SUITE all_pass={rec['all_synthetic_checks_pass']} "
            f"ground_truth_valid={rec['clean_ground_truth_verification']['overall_valid']} "
            f"negative_controls={nc['caught_expected']}/{nc['total_controls']}"
        )
        return 0 if rec["all_synthetic_checks_pass"] else 1

    if args.cmd == "run-side-effect-scenarios":
        rec = run_side_effect_observation_scenarios(output_path=args.output_json)
        print(
            f"A05_SIDE_EFFECT_SCENARIOS all_pass={rec['all_scenarios_passed']} "
            f"passed={rec['passed_scenarios']}/{rec['total_scenarios']}"
        )
        return 0 if rec["all_scenarios_passed"] else 1

    if args.cmd == "verify-r1-readonly":
        rep = run_verify_r1_readonly(repo_root=args.repo_root, output_path=args.output_json)
        rm = rep["layer1_recomputation"]["recomputed_metrics"]
        print(
            f"A05_R1_READONLY_AUDIT N={rm['N']} E2E_SR={rm['E2E_SR']['passed']}/{rm['E2E_SR']['denominator']} "
            f"VOC={rm['VOC']['passed']}/{rm['VOC']['denominator']} FSR={rm['FSR']['false_successes']}/{rm['FSR']['denominator']} "
            f"TIVR_out={rm['TIVR']['valid']}/{rm['TIVR']['denominator']} TIVR_int={rm['TIVR']['valid']}/{rm['TIVR']['denominator_intents']} "
            f"FIRR={rm['FIRR']['passed']}/{rm['FIRR']['denominator']} SRVR={rm['SRVR']['violations']}/{rm['SRVR']['denominator']} "
            f"TECR={rm['TECR']['complete']}/{rm['TECR']['denominator']} "
            f"P50={rm['LATENCY_SEC']['P50']}s P95={rm['LATENCY_SEC']['P95']}s "
            f"WALL_P95={rm['LATENCY_TRACE_WALL_SPAN_SEC']['P95']}s "
            f"L2_BLOCKED_VALID={rep['layer2_blocked_audit']['valid']}"
        )
        return 0

    if args.cmd == "check-r2-readiness":
        rep = run_check_r2_readiness(repo_root=args.repo_root)
        if args.output_json:
            _write_json(args.output_json, rep)
        print(f"A05_R2_READINESS ready={rep['r2_inputs_ready']} files={len(rep['checked_files'])} errors={len(rep['errors'])}")
        return 0 if rep["r2_inputs_ready"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
