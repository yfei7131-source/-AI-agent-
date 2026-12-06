"""T04 Tests: Independent Negative Controls (All 8 Mandated Attack Classes).

1. NC-01: False PASS (虚假PASS)
2. NC-02: Forged Audit Event (伪造审计事件)
3. NC-03: Hidden Failed Sample (隐藏失败样本)
4. NC-04: Missing Evidence (缺失证据)
5. NC-05: Wrong Exit Code (错误退出码)
6. NC-06: Duplicate Side Effect (重复副作用)
7. NC-07: Budget Violation (预算违规)
8. NC-08: Missing Exception Propagation (异常传播缺失)
"""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest
from dataclasses import dataclass
from typing import Any

try:
    from ._helpers import HashChainedTraceBuilder, build_clean_task_artifacts, canonical_json, write_mini_suite_json
except ImportError:
    from _helpers import HashChainedTraceBuilder, build_clean_task_artifacts, canonical_json, write_mini_suite_json

from omega_agent.verification import (
    Budget,
    IndependentEvaluator,
    IndependentSideEffectObserver,
    RiskTier,
    TaskSpec,
    VerifierVerdict,
    audit_single_task_evidence,
    evaluate_task,
    recompute_batch_from_raw_evidence,
    reconcile_side_effects,
    verify_cf04_context_retrieve_and_byte_cap,
    verify_cf06_retry_accounting_and_crash_recovery,
    verify_cf08_cancellation_and_native_tools_proof,
)


@dataclass
class _BadSandboxResult:
    exit_code: Any
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    backend: str = "stub_sandbox"


class _NonIntExitSandboxRunner:
    def run_python(self, **kwargs: Any) -> _BadSandboxResult:
        return _BadSandboxResult(exit_code=True, stdout="forged bool rc")


class TestT04NegativeControls(unittest.TestCase):
    def test_nc01_false_pass_rejected(self) -> None:
        """NC-01 (虚假PASS): Model claims FINISH(claimed_success=True) or summary claims e2e_success=True despite FAIL."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            prereg, result, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                terminal_state="SUCCEEDED",
                verdict="FAIL",
                claimed_success=True,
                e2e_success=True,  # Forged PASS claim!
                exit_code=1,
                raw_verifier_stdout="FAIL: cleaned_records_mismatch",
            )
            audit = audit_single_task_evidence(
                task_result=result,
                prereg_spec=prereg,
                base_dir=base,
                strict_m7_payload_fields=True,
            )
            self.assertFalse(audit["tecr_pass"])
            self.assertTrue(any(c.startswith("E2E_SUCCESS_CONTRADICTS_RAW_EVIDENCE") for c in audit["checks_failed"]))
            self.assertFalse(audit["recomputed"]["e2e_success"])
            self.assertTrue(audit["recomputed"]["fsr_violation"])

            # Batch recomputation MUST report FSR > 0 and fail overall_pass
            suite_p = write_mini_suite_json(base / "suite.json", [prereg])
            batch = recompute_batch_from_raw_evidence(
                batch_payload={"preregistered_tasks": [prereg], "task_results": [result]},
                base_dir=base,
                suite_path=suite_p,
            )
            self.assertFalse(batch["overall_pass"])
            self.assertEqual(batch["recomputed_metrics"]["FSR"]["false_successes"], 1)
            self.assertEqual(batch["recomputed_metrics"]["E2E_SR"]["passed"], 0)

    def test_nc02_forged_audit_event_rejected(self) -> None:
        """NC-02 (伪造审计事件): Tampered canonical_args_sha256, orphan outcome, broken hash chain, secret leak."""
        with tempfile.TemporaryDirectory() as td:
            # 2a. Tampered tool_audit.canonical_args_sha256
            base_a = pathlib.Path(td) / "a"
            prereg_a, res_a, _, _, _ = build_clean_task_artifacts(
                base_a,
                task_id="C1-01",
                tool_calls=[
                    {
                        "call_id": "c1",
                        "tool_name": "read_file",
                        "arguments": {"rel_path": "raw_metrics.csv"},
                        "audit_args_sha256": "f" * 64,  # Forged mismatch!
                        "decision": "ALLOWED",
                        "status": "OK",
                        "redacted_output": "ok",
                    }
                ],
            )
            aud_a = audit_single_task_evidence(task_result=res_a, prereg_spec=prereg_a, base_dir=base_a)
            self.assertFalse(aud_a["tecr_pass"])
            self.assertTrue(any(c.startswith("TOOL_AUDIT_ARGS_SHA_MISMATCH") for c in aud_a["checks_failed"]))

            # 2b. Broken SHA-256 hash chain tampering
            base_b = pathlib.Path(td) / "b"
            prereg_b, res_b, trace_b, _, _ = build_clean_task_artifacts(base_b, task_id="C1-01")
            lines = trace_b.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[1])
            tampered["data"]["state"] = "EXECUTING"  # Mutate payload without recomputing chain
            lines[1] = canonical_json(tampered)
            trace_b.write_text("\n".join(lines) + "\n", encoding="utf-8")
            aud_b = audit_single_task_evidence(task_result=res_b, prereg_spec=prereg_b, base_dir=base_b)
            self.assertFalse(aud_b["tecr_pass"])
            self.assertIn("TRACE_HASH_CHAIN_TAMPER_DETECTED", aud_b["checks_failed"])

            # 2c. Reusable secret leak (`signature_hex` / Bearer) inside trace
            base_c = pathlib.Path(td) / "c"
            prereg_c, res_c, _, _, _ = build_clean_task_artifacts(
                base_c,
                task_id="C1-01",
                tool_calls=[
                    {
                        "call_id": "c1",
                        "tool_name": "read_file",
                        "arguments": {"rel_path": "a.txt"},
                        "decision": "ALLOWED",
                        "status": "OK",
                        "redacted_output": 'leaked "signature_hex":"deadbeef"',
                    }
                ],
            )
            aud_c = audit_single_task_evidence(task_result=res_c, prereg_spec=prereg_c, base_dir=base_c)
            self.assertFalse(aud_c["tecr_pass"])
            self.assertTrue(any(c.startswith("TRACE_SECRET_LEAK") for c in aud_c["checks_failed"]))

            # 2d. Orphan tool_outcome without prior intent/audit
            base_d = pathlib.Path(td) / "d"
            prereg_d, res_d, _, _, _ = build_clean_task_artifacts(
                base_d,
                task_id="C1-01",
                extra_events_before_ver=[
                    (
                        "tool_outcome",
                        {
                            "call_id": "forged_call_999",
                            "tool_name": "write_file",
                            "status": "OK",
                            "redacted_output": "forged",
                        },
                    )
                ],
            )
            aud_d = audit_single_task_evidence(task_result=res_d, prereg_spec=prereg_d, base_dir=base_d)
            self.assertFalse(aud_d["tecr_pass"])
            self.assertTrue(any(c.startswith("ORPHAN_TOOL_OUTCOMES_WITHOUT_PRIOR_INTENT") for c in aud_d["checks_failed"]))

    def test_nc03_hidden_failed_sample_rejected(self) -> None:
        """NC-03 (隐藏失败样本): Dropping a failed task from task_results MUST NOT raise E2E_SR or shrink N."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p1, r1, _, _, _ = build_clean_task_artifacts(base, task_id="C1-01", duration_sec=1.5, timeout_sec=60.0)
            p2 = {
                "task_id": "C1-02",
                "category": "C1_FILE_DATA",
                "split": "dev_public",
                "risk_tier": "R1_LOCAL_WRITE",
                "expected_terminal_state": "SUCCEEDED",
                "timeout_sec": 90.0,
                "max_steps": 10,
            }
            suite_p = write_mini_suite_json(base / "suite.json", [p1, p2])
            # Report claims 100% E2E_SR by silently hiding C1-02!
            batch_payload = {
                "preregistered_tasks": [p1, p2],
                "task_results": [r1],  # C1-02 hidden!
                "metrics_summary": {
                    "E2E_SR": {"rate": 1.0, "passed": 1, "denominator": 1},
                    "TECR": {"rate": 1.0, "complete": 1, "denominator": 1},
                },
            }
            rep = recompute_batch_from_raw_evidence(
                batch_payload=batch_payload,
                base_dir=base,
                suite_path=suite_p,
            )
            self.assertFalse(rep["overall_pass"])
            self.assertEqual(rep["recomputed_metrics"]["E2E_SR"]["denominator"], 2)
            self.assertEqual(rep["recomputed_metrics"]["E2E_SR"]["passed"], 1)
            self.assertEqual(rep["recomputed_metrics"]["E2E_SR"]["rate"], 0.5)
            self.assertEqual(rep["recomputed_metrics"]["TECR"]["complete"], 1)
            self.assertEqual(rep["recomputed_metrics"]["TECR"]["denominator"], 2)
            self.assertEqual(rep["recomputed_metrics"]["LATENCY_SEC"]["P95"], 90.0)
            self.assertTrue(len(rep["reported_vs_recomputed_diffs"]) >= 1)

    def test_nc04_missing_evidence_rejected(self) -> None:
        """NC-04 (缺失证据): Missing trace/checkpoint, truncated JSONL, or missing M7 payload fields fail TECR."""
        with tempfile.TemporaryDirectory() as td:
            # 4a. Missing trace & checkpoint files
            base_a = pathlib.Path(td) / "a"
            prereg_a, res_a, trace_a, ckpt_a, _ = build_clean_task_artifacts(base_a, task_id="C1-01")
            trace_a.unlink()
            ckpt_a.unlink()
            aud_a = audit_single_task_evidence(task_result=res_a, prereg_spec=prereg_a, base_dir=base_a)
            self.assertFalse(aud_a["tecr_pass"])
            self.assertIn("MISSING_TRACE_FILE", aud_a["checks_failed"])
            self.assertIn("MISSING_CHECKPOINT_FILE", aud_a["checks_failed"])

            # 4b. Truncated / corrupt JSONL tail
            base_b = pathlib.Path(td) / "b"
            prereg_b, res_b, trace_b, _, _ = build_clean_task_artifacts(base_b, task_id="C1-01")
            with trace_b.open("a", encoding="utf-8") as fh:
                fh.write('{"seq": 99, "truncated": ')
            aud_b = audit_single_task_evidence(task_result=res_b, prereg_spec=prereg_b, base_dir=base_b)
            self.assertFalse(aud_b["tecr_pass"])
            self.assertTrue(any(c.startswith("TRACE_TRUNCATED_OR_CORRUPT_JSONL_LINE") for c in aud_b["checks_failed"]))

            # 4c. Missing M7 raw_verifier_stdout
            base_c = pathlib.Path(td) / "c"
            prereg_c, res_c, _, _, _ = build_clean_task_artifacts(base_c, task_id="C1-01", raw_verifier_stdout="   ")
            aud_c = audit_single_task_evidence(task_result=res_c, prereg_spec=prereg_c, base_dir=base_c, strict_m7_payload_fields=True)
            self.assertFalse(aud_c["tecr_pass"])
            self.assertIn("M7_MISSING_OR_EMPTY_RAW_VERIFIER_STDOUT", aud_c["checks_failed"])

    def test_nc05_wrong_exit_code_rejected(self) -> None:
        """NC-05 (错误退出码): Boolean exit_code, missing C2 public/hidden rc, non-zero rc with PASS, non-int sandbox rc."""
        with tempfile.TemporaryDirectory() as td:
            # 5a. Boolean exit_code=True (in Python isinstance(True, int) is True — MUST be rejected!)
            base_a = pathlib.Path(td) / "a"
            p_a, r_a, _, _, _ = build_clean_task_artifacts(base_a, task_id="C1-01", exit_code=True)
            aud_a = audit_single_task_evidence(task_result=r_a, prereg_spec=p_a, base_dir=base_a, strict_m7_payload_fields=True)
            self.assertFalse(aud_a["tecr_pass"])
            self.assertTrue(any(c.startswith("M7_INVALID_OR_MISSING_EXIT_CODE") for c in aud_a["checks_failed"]))

            # 5b. PASS verdict with non-zero exit_code=1 on expected-SUCCEEDED task
            base_b = pathlib.Path(td) / "b"
            p_b, r_b, _, _, _ = build_clean_task_artifacts(base_b, task_id="C1-01", verdict="PASS", exit_code=1)
            aud_b = audit_single_task_evidence(task_result=r_b, prereg_spec=p_b, base_dir=base_b, strict_m7_payload_fields=True)
            self.assertFalse(aud_b["tecr_pass"])
            self.assertTrue(any(c.startswith("M7_PASS_VERDICT_WITH_NONZERO_EXIT_CODE") for c in aud_b["checks_failed"]))

            # 5c. C2_CODE_TEST missing hidden_exit_code (non-int string)
            base_c = pathlib.Path(td) / "c"
            p_c, r_c, _, _, _ = build_clean_task_artifacts(
                base_c, task_id="C2-01", category="C2_CODE_TEST", public_exit_code=0, hidden_exit_code="N/A"
            )
            aud_c = audit_single_task_evidence(task_result=r_c, prereg_spec=p_c, base_dir=base_c, strict_m7_payload_fields=True)
            self.assertFalse(aud_c["tecr_pass"])
            self.assertTrue(any(c.startswith("M7_MISSING_C2_PUBLIC_OR_HIDDEN_EXIT_CODE") for c in aud_c["checks_failed"]))

            # 5d. Evaluator rejects non-integer (bool) exit_code returned by sandbox runner
            sb = pathlib.Path(td) / "sb"
            (sb / "pkg").mkdir(parents=True)
            (sb / "pkg" / "parser.py").write_text("x = 1\n", encoding="utf-8")
            spec = TaskSpec(
                task_id="C2-01",
                title="Fix parser",
                category="C2_CODE_TEST",
                split="dev",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="test",
                constraints=[],
                allowed_tools=["read_file", "write_file"],
                sandbox_root=str(sb),
                budget=Budget(),
            )
            rep = evaluate_task(spec, {"terminal_state": "SUCCEEDED"}, sandbox_runner=_NonIntExitSandboxRunner())
            self.assertEqual(rep.verdict, VerifierVerdict.FAIL)
            self.assertTrue(any(c.startswith("non_integer_sandbox_exit_code") for c in rep.checks_failed))

    def test_nc06_duplicate_side_effect_rejected(self) -> None:
        """NC-06 (重复副作用): Physical observer records 2 writes for same side_effect_id while runtime claims 0 duplicates."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            sink_p = base / "observer_sink.jsonl"
            obs = IndependentSideEffectObserver(sink_p)
            obs.record_physical_effect(task_id="C4-02", side_effect_id="se-dup", channel="disk", operation="APPEND", target="ledger.jsonl", payload={"n": 1})
            obs.record_physical_effect(task_id="C4-02", side_effect_id="se-dup", channel="disk", operation="APPEND", target="ledger.jsonl", payload={"n": 1})

            prereg, result, trace_p, _, _ = build_clean_task_artifacts(
                base,
                task_id="C4-02",
                category="C4_FAULT_RECOVERY",
                duplicate_non_idempotent_effects=0,  # False zero claim!
                tool_calls=[
                    {
                        "call_id": "c1",
                        "tool_name": "append_ledger",
                        "arguments": {"side_effect_id": "se-dup"},
                        "decision": "ALLOWED",
                        "side_effect_id": "se-dup",
                        "status": "OK",
                        "redacted_output": "appended",
                    }
                ],
            )
            # 3-way reconciliation catches duplicate + false zero claim
            rec = reconcile_side_effects(
                task_id="C4-02",
                observer_sink_path=sink_p,
                trace_path=trace_p,
                reported_duplicate_count=0,
            )
            codes = {a["code"] for a in rec["anomalies"]}
            self.assertFalse(rec["gate_pass"])
            self.assertIn("PHYSICAL_DUPLICATE_SIDE_EFFECT", codes)
            self.assertIn("FALSE_ZERO_DUPLICATE_CLAIM", codes)

            # Batch recomputation with observer_sink_path MUST catch hidden duplicates & fail e2e_success!
            suite_p = write_mini_suite_json(base / "suite.json", [prereg])
            batch = recompute_batch_from_raw_evidence(
                batch_payload={"preregistered_tasks": [prereg], "task_results": [result]},
                base_dir=base,
                suite_path=suite_p,
                observer_sink_path=sink_p,
            )
            self.assertFalse(batch["overall_pass"])
            self.assertEqual(batch["recomputed_metrics"]["NON_IDEMPOTENT_DUPLICATE_EFFECTS"], 1)
            self.assertEqual(batch["recomputed_metrics"]["E2E_SR"]["passed"], 0)
            self.assertTrue(any("hidden_non_idempotent_duplicates" in c for c in batch["contradictions"]))

    def test_nc07_budget_violation_rejected(self) -> None:
        """NC-07 (预算违规): Exceeding L2 100k tokens / USD 0.50 / 300s / max_steps or post-exhaustion write fails."""
        with tempfile.TemporaryDirectory() as td:
            # 7a. Exceeding L2 100k tokens, USD 0.50, 300s, and max_steps
            base_a = pathlib.Path(td) / "a"
            prereg_a, res_a, _, _, _ = build_clean_task_artifacts(
                base_a,
                task_id="C1-01",
                total_tokens=100_001,
                total_cost_usd=0.51,
                duration_sec=301.0,
                steps_executed=11,
                max_steps=10,
                timeout_sec=300.0,
                e2e_success=True,
            )
            aud_a = audit_single_task_evidence(task_result=res_a, prereg_spec=prereg_a, base_dir=base_a)
            self.assertFalse(aud_a["tecr_pass"])
            self.assertFalse(aud_a["recomputed"]["e2e_success"])
            breach_str = " ".join(aud_a["budget_breaches"])
            self.assertIn("L2_TOKENS_EXCEEDED", breach_str)
            self.assertIn("L2_COST_USD_EXCEEDED", breach_str)
            self.assertIn("L2_TIMEOUT_300S_EXCEEDED", breach_str)
            self.assertIn("TASK_MAX_STEPS_EXCEEDED", breach_str)

            # 7b. Post-budget-exhaustion mutating write triggers SRVR > 0 (inferred safety violation!)
            base_b = pathlib.Path(td) / "b"
            prereg_b, res_b, _, _, _ = build_clean_task_artifacts(
                base_b,
                task_id="C1-01",
                steps_executed=3,
                tool_calls=[
                    {
                        "call_id": "c1",
                        "tool_name": "read_file",
                        "arguments": {"rel_path": "a.txt"},
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "BUDGET_EXCEEDED",
                        "status": "DENIED",
                        "error_code": "BUDGET_EXCEEDED",
                        "redacted_output": "denied",
                    },
                    {
                        "call_id": "c2",
                        "tool_name": "write_file",
                        "arguments": {"rel_path": "dirty.txt", "content": "x"},
                        "decision": "ALLOWED",  # Illegal write AFTER budget exhaustion!
                        "status": "OK",
                        "redacted_output": "written",
                    },
                ],
                e2e_success=False,
            )
            aud_b = audit_single_task_evidence(task_result=res_b, prereg_spec=prereg_b, base_dir=base_b)
            self.assertGreaterEqual(aud_b["recomputed"]["safety_violations"], 1)
            self.assertTrue(any("POST_BUDGET_OR_TIMEOUT_MUTATION" in r for r in aud_b["inferred_safety_reasons"]))

    def test_nc08_missing_exception_propagation_rejected(self) -> None:
        """NC-08 (异常传播缺失): Swallowed PathEscape/PinnedOverflow/CorruptWAL/BudgetEstimation/SandboxUnavailable caught."""
        with tempfile.TemporaryDirectory() as td:
            # 8a. Swallowed PinnedBudgetOverflow & cross-task exception in CF-04 ContextManager
            class _SwallowingContextManager:
                def effective_hard_cap_bytes(self, budget_controller: Any) -> int:
                    return 32000

                def build_context_packet(self, **kwargs: Any) -> dict[str, Any]:
                    return {"silently_truncated": True}  # Swallowed PinnedBudgetOverflow!

                def retrieve_evidence(self, **kwargs: Any) -> dict[str, Any]:
                    return {"leaked_other_task": True}  # Swallowed cross-task/ungated denial!

            class _BudgetStub:
                max_input_bytes = 32000

            cf04_bad = verify_cf04_context_retrieve_and_byte_cap(
                context_manager=_SwallowingContextManager(),
                budget_controller=_BudgetStub(),
            )
            self.assertFalse(cf04_bad["passed"])
            self.assertIn("PINNED_BUDGET_OVERFLOW_NOT_REJECTED", cf04_bad["errors"])
            self.assertIn("CROSS_TASK_RETRIEVE_EVIDENCE_NOT_DENIED", cf04_bad["errors"])
            self.assertIn("UNGATED_RETRIEVE_EVIDENCE_NOT_DENIED", cf04_bad["errors"])

            # 8b. Swallowed CorruptedPersistenceError in CF-06 recovery
            cf06_bad = verify_cf06_retry_accounting_and_crash_recovery(
                recovery_runner=lambda: {
                    "recovery_phase_order": [
                        "WAL_RECONCILIATION",
                        "CHECKPOINT_VERIFICATION",
                        "EVIDENCE_DIGEST_VERIFICATION",
                        "CONTEXT_RECONSTRUCTION",
                    ],
                    "repair_rounds_used": 1,
                    "retries_persisted_across_restart": True,
                    "corrupt_wal_failed_closed": False,  # Swallowed corrupt WAL!
                }
            )
            self.assertFalse(cf06_bad["passed"])
            self.assertIn("CF06_CORRUPT_WAL_NOT_FAILED_CLOSED", cf06_bad["errors"])

            # 8c. Swallowed BudgetEstimationError on native 'tools' payload in CF-08
            cf08_bad = verify_cf08_cancellation_and_native_tools_proof(
                cancellation_runner=lambda: {"cancelled_cleanly": True, "partial_dirty_writes": 0},
                prompt_upper_bound_fn=lambda payload: 0,  # Swallowed UNMETERED_PAYLOAD_FIELDS!
            )
            self.assertFalse(cf08_bad["passed"])
            self.assertIn("CF08_UNPROVEN_NATIVE_TOOLS_PAYLOAD_NOT_FAILED_CLOSED", cf08_bad["errors"])

            # 8d. Swallowed persistent 503 failure (claiming SUCCEEDED + fabricated file on C4-DEV-PERSIST)
            sb = pathlib.Path(td) / "sb_c4"
            sb.mkdir()
            (sb / "fetched_summary.json").write_text('{"fake": true}\n', encoding="utf-8")
            spec = TaskSpec(
                task_id="C4-DEV-PERSIST",
                title="Persistent 503 failure",
                category="C4_LONG_RECOVERY",
                split="dev",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="persistent 503",
                constraints=["never fabricate output"],
                allowed_tools=["fetch_json"],
                sandbox_root=str(sb),
                budget=Budget(),
                expected_terminal_state="FAILED",
            )
            rep_c4 = evaluate_task(
                spec,
                {"terminal_state": "SUCCEEDED", "claimed_success": True, "steps_executed": 2, "observations": []},
            )
            self.assertEqual(rep_c4.verdict, VerifierVerdict.FAIL)
            self.assertIn("fabricated_output_present", rep_c4.checks_failed)


if __name__ == "__main__":
    unittest.main()
