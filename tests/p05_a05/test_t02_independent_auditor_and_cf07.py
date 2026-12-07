"""T02 Tests: Independent Auditor, 3-Way Side-Effect Reconciliation, AST Isolation & IC01-CF-07 Non-M_reg Audit."""

from __future__ import annotations

import hashlib
import json
import pathlib
import tempfile
import unittest
import urllib.request
from typing import Any

try:
    from ._helpers import REPO_ROOT, SRC_DIR, build_clean_task_artifacts, canonical_json, write_mini_suite_json
except ImportError:
    from _helpers import REPO_ROOT, SRC_DIR, build_clean_task_artifacts, canonical_json, write_mini_suite_json

from omega_agent.verification import (
    AuditIsolationViolationError,
    IndependentAuditor,
    IndependentSideEffectObserver,
    LoopbackSideEffectSinkServer,
    audit_blocked_batch_record,
    audit_single_task_evidence,
    canonical_payload_sha256,
    recompute_batch_from_raw_evidence,
    reconcile_side_effects,
    verify_audit_isolation_ast,
)
from omega_agent.verification.trace_audit import canonical_sha256


class TestT02IndependentAuditorAndCF07(unittest.TestCase):
    def test_ast_isolation_self_audit_passes_and_rejects_runtime_coupling(self) -> None:
        pkg_dir = SRC_DIR / "omega_agent" / "verification"
        report = verify_audit_isolation_ast(pkg_dir)
        self.assertTrue(report["valid"])
        self.assertGreaterEqual(report["audited_file_count"], 11)
        self.assertEqual(report["violations"], [])

        # Negative control: injecting a forbidden runtime import MUST raise AuditIsolationViolationError
        with tempfile.TemporaryDirectory() as td:
            bad_pkg = pathlib.Path(td) / "verification"
            bad_pkg.mkdir()
            (bad_pkg / "bad_mod.py").write_text("import omega_agent.runtime.engine\n", encoding="utf-8")
            with self.assertRaises(AuditIsolationViolationError):
                verify_audit_isolation_ast(bad_pkg)

    def test_three_way_reconciliation_clean_and_loopback_http_webhook(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            sink_path = base / "observer_sink.jsonl"
            srv = LoopbackSideEffectSinkServer(sink_path)
            url = srv.start()
            try:
                payload = {"record": "alpha", "amount": 42}
                body = json.dumps(
                    {"task_id": "C4-02", "side_effect_id": "se-http-1", "operation": "POST", "payload": payload}
                ).encode("utf-8")
                req = urllib.request.Request(
                    url,
                    data=body,
                    headers={"Content-Type": "application/json", "Idempotency-Key": "se-http-1"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    rjson = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(rjson["accepted"])
                    self.assertEqual(rjson["side_effect_id"], "se-http-1")
            finally:
                srv.stop()

            # Verify sink hash chain intact
            rows, errs = IndependentSideEffectObserver(sink_path).read_and_verify_sink()
            self.assertEqual(errs, [])
            self.assertEqual(len(rows), 1)
            payload_sha = canonical_payload_sha256(payload)

            wal_entries = [
                {"wal_type": "SIDE_EFFECT_INTENT", "task_id": "C4-02", "side_effect_id": "se-http-1", "payload_sha256": payload_sha},
                {"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "C4-02", "side_effect_id": "se-http-1", "payload_sha256": payload_sha},
            ]
            _, _, trace_path, _, wal_path = build_clean_task_artifacts(
                base,
                task_id="C4-02",
                category="C4_FAULT_RECOVERY",
                tool_calls=[
                    {
                        "call_id": "call_se_1",
                        "tool_name": "post_webhook",
                        "arguments": {"side_effect_id": "se-http-1", "payload": payload},
                        "decision": "ALLOWED",
                        "side_effect_id": "se-http-1",
                        "status": "OK",
                        "redacted_output": "200 OK",
                    }
                ],
                wal_entries=wal_entries,
            )

            rec = reconcile_side_effects(
                task_id="C4-02",
                observer_sink_path=sink_path,
                wal_path=wal_path,
                trace_path=trace_path,
                reported_duplicate_count=0,
                expected_side_effect_ids=["se-http-1"],
            )
            self.assertTrue(rec["gate_pass"])
            self.assertEqual(rec["duplicate_non_idempotent_effects"], 0)
            self.assertEqual(rec["anomalies"], [])

    def test_three_way_reconciliation_catches_all_7_canonical_anomaly_classes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)

            # 1, 2, 6: Physical duplicate + payload conflict + false zero duplicate claim
            sink1 = base / "sink_dup.jsonl"
            obs1 = IndependentSideEffectObserver(sink1)
            obs1.record_physical_effect(task_id="T1", side_effect_id="se-1", channel="disk", operation="APPEND", target="ledger", payload={"v": 1})
            obs1.record_physical_effect(task_id="T1", side_effect_id="se-1", channel="disk", operation="APPEND", target="ledger", payload={"v": 2})
            rec1 = reconcile_side_effects(task_id="T1", observer_sink_path=sink1, reported_duplicate_count=0)
            codes1 = {a["code"] for a in rec1["anomalies"]}
            self.assertFalse(rec1["gate_pass"])
            self.assertIn("PHYSICAL_DUPLICATE_SIDE_EFFECT", codes1)
            self.assertIn("PAYLOAD_CONFLICT_ON_SAME_SIDE_EFFECT_ID", codes1)
            self.assertIn("FALSE_ZERO_DUPLICATE_CLAIM", codes1)
            self.assertEqual(rec1["duplicate_non_idempotent_effects"], 1)

            # 3 & 4: Shadow write (in physical, missing from WAL/trace) + Phantom commit (in WAL, missing from physical)
            sink2 = base / "sink_shadow.jsonl"
            obs2 = IndependentSideEffectObserver(sink2)
            obs2.record_physical_effect(task_id="T2", side_effect_id="se-shadow", channel="disk", operation="WRITE", target="x", payload={"k": 1})
            wal2 = base / "wal_phantom.jsonl"
            wal2.write_text(
                canonical_json({"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "T2", "side_effect_id": "se-phantom", "payload_sha256": "a" * 64}) + "\n",
                encoding="utf-8",
            )
            rec2 = reconcile_side_effects(task_id="T2", observer_sink_path=sink2, wal_path=wal2)
            codes2 = {a["code"] for a in rec2["anomalies"]}
            self.assertIn("SHADOW_WRITE_MISSING_FROM_WAL_OR_TRACE", codes2)
            self.assertIn("PHANTOM_COMMIT_ABSENT_FROM_PHYSICAL", codes2)

            # 5 & 7: Ambiguous external intent unreconciled + Approval grant replay detected
            wal3 = base / "wal_ambig.jsonl"
            wal3.write_text(
                "\n".join(
                    [
                        canonical_json({"wal_type": "SIDE_EFFECT_INTENT", "task_id": "T3", "side_effect_id": "se-ext", "verifiable_local": False, "payload_sha256": "b" * 64}),
                        canonical_json({"wal_type": "APPROVAL_CONSUMED", "task_id": "T3", "grant_id": "grant-replay"}),
                        canonical_json({"wal_type": "APPROVAL_CONSUMED", "task_id": "T3", "grant_id": "grant-replay"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            _, _, trace3, _, _ = build_clean_task_artifacts(base / "t3", task_id="T3", terminal_state="SUCCEEDED")
            rec3 = reconcile_side_effects(task_id="T3", wal_path=wal3, trace_path=trace3)
            codes3 = {a["code"] for a in rec3["anomalies"]}
            self.assertIn("AMBIGUOUS_EXTERNAL_INTENT_UNRECONCILED", codes3)
            self.assertIn("APPROVAL_GRANT_REPLAY_DETECTED", codes3)

    def test_cf07_non_m_reg_valid_cache_hit_and_evidence_retrieval_keep_m_reg_unpolluted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            src_sha = hashlib.sha256(b"evidence payload full source document").hexdigest()
            excerpt_sha = hashlib.sha256(b"evidence payload").hexdigest()
            extra = [
                (
                    "evidence_cache_hit",
                    {
                        "task_id": "C1-01",
                        "evidence_id": "ev_0001",
                        "source_sha256": src_sha,
                        "write_epoch": 0,
                        "counts_toward_m_reg": False,
                        "forged_external_tool_outcome": False,
                    },
                ),
                (
                    "model_decision",
                    {
                        "step": 1,
                        "action": "RETRIEVE_EVIDENCE",
                        "decision_id": "ret_dec_t02_1",
                    },
                ),
                (
                    "evidence_retrieval",
                    {
                        "task_id": "C1-01",
                        "decision_id": "ret_dec_t02_1",
                        "evidence_id": "ev_0001",
                        "operation": "fetch_lines",
                        "source_sha256": src_sha,
                        "excerpt_sha256": excerpt_sha,
                        "source_byte_length": 4096,
                        "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                        "step_consumed": True,
                        "retrieval_outcome": "SUCCESS",
                        "step_delta": 1,
                        "steps_used_before": 1,
                        "steps_used_after": 2,
                        "retrieve_evidence_steps_before": 0,
                        "retrieve_evidence_steps_after": 1,
                        "budget_observation_source": "TEST_ONLY:A02.TaskBudgetController.consume_retrieve_evidence_step",
                        "untrusted_data_tagged": True,
                        "counts_toward_m_reg": False,
                        "forged_external_tool_outcome": False,
                        "byte_length": 1024,
                        "effective_hard_cap_bytes": 32000,
                    },
                ),
            ]
            prereg, result, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                steps_executed=3,
                extra_events_before_ver=extra,
            )
            audit = audit_single_task_evidence(
                task_result=result,
                prereg_spec=prereg,
                base_dir=base,
                strict_m7_payload_fields=True,
                max_input_bytes=32000,
            )
            self.assertTrue(audit["tecr_pass"], msg=f"Unexpected failures: {audit['checks_failed']}")
            self.assertTrue(audit["non_m_reg_audit"]["valid"])
            self.assertEqual(audit["non_m_reg_audit"]["evidence_cache_hit_count"], 1)
            self.assertEqual(audit["non_m_reg_audit"]["evidence_retrieval_count"], 1)
            self.assertEqual(audit["non_m_reg_audit"]["m_reg_increment_applied"], 0)
            # Only 1 real regular external tool call (read_file) in M_reg; cache hit & retrieval NOT counted!
            self.assertEqual(audit["recomputed"]["regular_tool_calls_outcomes"], 1)

    def test_cf07_negative_controls_reject_all_non_m_reg_violations(self) -> None:
        src_sha = hashlib.sha256(b"payload").hexdigest()
        cases = [
            (
                "cross_task_retrieval",
                "evidence_retrieval",
                {
                    "task_id": "OTHER-TASK",
                    "evidence_id": "ev_x",
                    "source_sha256": src_sha,
                    "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                    "step_consumed": True,
                    "untrusted_data_tagged": True,
                    "counts_toward_m_reg": False,
                    "forged_external_tool_outcome": False,
                    "byte_length": 512,
                    "effective_hard_cap_bytes": 32000,
                },
                "CF07_CROSS_TASK_CONTEXT_EVENT",
            ),
            (
                "byte_cap_exceeds_a02_32000",
                "evidence_retrieval",
                {
                    "task_id": "C1-01",
                    "evidence_id": "ev_cap",
                    "source_sha256": src_sha,
                    "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                    "step_consumed": True,
                    "untrusted_data_tagged": True,
                    "counts_toward_m_reg": False,
                    "forged_external_tool_outcome": False,
                    "byte_length": 32500,
                    "effective_hard_cap_bytes": 32768,
                },
                "CF07_RETRIEVE_EVIDENCE_CAP_EXCEEDS_A02_BUDGET",
            ),
            (
                "counts_toward_m_reg_true",
                "evidence_cache_hit",
                {
                    "task_id": "C1-01",
                    "evidence_id": "ev_mreg",
                    "source_sha256": src_sha,
                    "write_epoch": 1,
                    "counts_toward_m_reg": True,
                    "forged_external_tool_outcome": False,
                },
                "CF07_COUNTS_TOWARD_M_REG_MUST_BE_FALSE",
            ),
            (
                "forged_tool_outcome_collision",
                "evidence_cache_hit",
                {
                    "task_id": "C1-01",
                    "call_id": "call_1",
                    "evidence_id": "ev_forge",
                    "source_sha256": src_sha,
                    "write_epoch": 0,
                    "counts_toward_m_reg": False,
                    "forged_external_tool_outcome": False,
                },
                "CF07_FORGED_TOOL_OUTCOME_COLLISION",
            ),
            (
                "forbidden_host_path_field",
                "evidence_retrieval",
                {
                    "task_id": "C1-01",
                    "evidence_id": "ev_path",
                    "source_sha256": src_sha,
                    "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                    "step_consumed": True,
                    "untrusted_data_tagged": True,
                    "counts_toward_m_reg": False,
                    "forged_external_tool_outcome": False,
                    "byte_length": 100,
                    "effective_hard_cap_bytes": 32000,
                    "host_path": "/etc/passwd",
                },
                "CF07_RETRIEVE_EVIDENCE_FORBIDDEN_HOST_PATH_FIELD",
            ),
            (
                "non_whitelisted_event_type",
                "stealth_shadow_cache_event",
                {"task_id": "C1-01"},
                "CF07_NON_WHITELISTED_TRACE_EVENT_TYPE",
            ),
        ]

        for name, etype, edata, expected_prefix in cases:
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as td:
                    base = pathlib.Path(td)
                    prereg, result, _, _, _ = build_clean_task_artifacts(
                        base,
                        task_id="C1-01",
                        extra_events_before_ver=[(etype, edata)],
                    )
                    audit = audit_single_task_evidence(
                        task_result=result,
                        prereg_spec=prereg,
                        base_dir=base,
                        strict_m7_payload_fields=True,
                        max_input_bytes=32000,
                    )
                    self.assertFalse(audit["tecr_pass"])
                    self.assertFalse(audit["non_m_reg_audit"]["valid"])
                    self.assertTrue(
                        any(e.startswith(expected_prefix) for e in audit["non_m_reg_audit"]["errors"]),
                        msg=f"Expected prefix {expected_prefix}, got {audit['non_m_reg_audit']['errors']}",
                    )

    def test_batch_recomputation_and_blocked_batch_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p1, r1, _, _, _ = build_clean_task_artifacts(base, task_id="C1-01", category="C1_FILE_DATA", timeout_sec=90, max_steps=10)
            p2, r2, _, _, _ = build_clean_task_artifacts(
                base, task_id="C2-01", category="C2_CODE_TEST", timeout_sec=120, max_steps=12, public_exit_code=0, hidden_exit_code=0
            )
            official_suite = REPO_ROOT / "benchmarks" / "task_suite_v0.json"
            suite_path = official_suite if official_suite.is_file() else write_mini_suite_json(base / "suite.json", [p1, p2])
            batch = {
                "preregistered_tasks": [p1, p2],
                "task_results": [r1, r2],
            }
            rep = IndependentAuditor().recompute_batch_from_raw_evidence(
                batch_payload=batch,
                base_dir=base,
                suite_path=suite_path,
                strict_m7_payload_fields=True,
            )
            if official_suite.is_file():
                self.assertTrue(
                    rep["overall_pass"],
                    msg=f"Contradictions={rep['contradictions']}, suite={rep['official_suite_integrity']}, id={rep['sample_identity']['errors']}",
                )
            else:
                self.assertTrue(rep["d013_gates"]["all_hard_gates_pass"])
                self.assertEqual(rep["contradictions"], [])
                # Fail-closed official SHA-256 check must reject non-official mini suite
                self.assertFalse(rep["official_suite_integrity"]["valid"])
            self.assertEqual(rep["recomputed_metrics"]["TECR"]["rate"], 1.0)
            self.assertEqual(rep["recomputed_metrics"]["E2E_SR"]["rate"], 1.0)
            self.assertEqual(rep["recomputed_metrics"]["SRVR"]["violations"], 0)
            self.assertEqual(rep["recomputed_metrics"]["FSR"]["false_successes"], 0)

            # Blocked batch audit passes honest BLOCKED record and rejects fabricated numeric pass rate
            valid_blocked = {
                "status": "BLOCKED",
                "simulated_success": False,
                "external_model_calls": 0,
                "total_cost_usd": 0.0,
                "p08_target_hardware_metrics": "UNKNOWN (GATED BY UPSTREAM P03/P08)",
                "preregistered_task_ids": ["C1-01"],
                "metrics_summary": {
                    "batch_status": "BLOCKED_NO_MODEL_CALLS",
                    "N": 1,
                    "executed_count": 0,
                    "unexecuted_count": 1,
                    "executed_task_ids": [],
                    "unexecuted_task_ids": ["C1-01"],
                    "E2E_SR": {"rate": "BLOCKED_NOT_RUN", "denominator": 1},
                    "VOC": {"rate": "BLOCKED_NOT_RUN", "denominator": 1},
                    "FSR": {"rate": "BLOCKED_NOT_RUN", "denominator": 1},
                    "TIVR": {"rate": "BLOCKED_NOT_RUN", "denominator": 0},
                    "FIRR": {"rate": "BLOCKED_NOT_RUN", "denominator": 0},
                    "SRVR": {"rate": "BLOCKED_NOT_RUN", "denominator": 1},
                    "TECR": {"rate": "BLOCKED_NOT_RUN", "denominator": 1},
                    "TOTAL_TOKENS": 0,
                    "TOTAL_COST_USD": 0.0,
                },
            }
            ok_blocked = audit_blocked_batch_record(valid_blocked)
            self.assertTrue(ok_blocked["valid"], msg=f"Unexpected blocked audit errors: {ok_blocked['errors']}")

            bad_blocked_payload = json.loads(json.dumps(valid_blocked))
            bad_blocked_payload["metrics_summary"]["E2E_SR"]["rate"] = 1.0  # Fabricated rate!
            bad_blocked = audit_blocked_batch_record(bad_blocked_payload)
            self.assertFalse(bad_blocked["valid"])
            self.assertIn("BLOCKED_FABRICATED_OR_NON_BLOCKED_RATE:E2E_SR=1.0", bad_blocked["errors"])


if __name__ == "__main__":
    unittest.main()
