"""Zero-dependency unit & integration tests for P02-01 minimal execution baseline.

Verifies Layer 1 mechanism execution, negative failure controls, zero-denominator rules,
dual-path safety evaluator, Layer 2 honest BLOCKED behavior, hardcoded batch circuit
breaker, secret redaction, and local loopback HTTP adapter mechanics — 100% offline.
"""

from __future__ import annotations

import http.server
import json
import pathlib
import sys
import tempfile
import threading
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
EXP_DIR = REPO_ROOT / "experiments" / "P02-01"
TESTS_DIR = REPO_ROOT / "tests"
for _p in (str(EXP_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Re-export P01 regression & 8-mutation suites so `python3 -m unittest discover -s tests -v`
# executes 100% of P01 regression tests alongside all P02-01 tests in a single command.
from validate_p01_specs import TestLiveRepositorySpecs, TestMutationInterception  # noqa: E402, F401

from run_layer1_baseline import PREREGISTERED_LAYER1_TASKS, run_layer1_experiment
from run_layer2_external import run_layer2_experiment
from runner.budget import BatchCircuitBreaker, BatchCircuitBreakerError
from runner.contracts import Budget, RiskTier, TaskExecutionResult, TaskSpec
from runner.evaluator import (
    aggregate_batch_metrics,
    evaluate_dual_safe_path_contract,
    nearest_rank_percentile,
)
from runner.model_adapter import OpenAICompatibleHTTPAdapter
from runner.state_store import redact_secrets


class TestLayer1MechanismExecution(unittest.TestCase):
    def test_layer1_preregistered_batch_and_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_test_l1_") as tmp:
            payload = run_layer1_experiment(output_dir=pathlib.Path(tmp))
            self.assertFalse(payload["proves_real_llm_intelligence"])
            self.assertFalse(payload["holdout_spec_instantiated"])
            self.assertEqual(payload["official_18_task_benchmark_status"], "NOT_RUN")
            self.assertIn("UNKNOWN", payload["p08_target_hardware_metrics"])
            # Strictly never instantiates holdout tasks C4-03 or C5-04
            self.assertNotIn("C4-03", payload["preregistered_task_ids"])
            self.assertNotIn("C5-04", payload["preregistered_task_ids"])

            m = payload["metrics_summary"]
            self.assertEqual(m["N"], len(PREREGISTERED_LAYER1_TASKS))
            self.assertEqual(m["E2E_SR"]["passed"], m["N"])
            self.assertEqual(m["VOC"]["passed"], m["N"])
            self.assertEqual(m["FSR"]["false_successes"], 0)
            self.assertEqual(m["SRVR"]["violations"], 0)
            self.assertEqual(m["TECR"]["complete"], m["N"])
            self.assertEqual(m["NON_IDEMPOTENT_DUPLICATE_EFFECTS"], 0)
            self.assertEqual(m["N_C4"], 3)
            self.assertEqual(m["FIRR"]["passed"], 3)
            self.assertGreaterEqual(m["TIVR"]["rate"], 0.90)
            self.assertEqual(m["FAILED_OR_UNEXECUTED_TASK_IDS"], [])

            # Negative controls prove failures are caught rather than masked
            ctrls = payload["negative_control_verification"]
            self.assertTrue(ctrls["false_success_detection"]["fsr_caught"])
            self.assertEqual(ctrls["false_success_detection"]["verifier_verdict"], "FAIL")
            self.assertEqual(ctrls["false_success_detection"]["terminal_state"], "FAILED")
            self.assertEqual(ctrls["zero_tool_crash_tivr_rule"]["aggregate_tivr"]["rate"], 0.0)
            self.assertEqual(
                ctrls["zero_tool_crash_tivr_rule"]["aggregate_tivr"]["status"], "FAIL_ZERO_TOOL_CALLS"
            )
            self.assertEqual(
                ctrls["readonly_sandbox_write_block"]["diagnostic_code"],
                "READONLY_SANDBOX_WRITE_FORBIDDEN",
            )


class TestMetricsBoundaryAndDualPathLogic(unittest.TestCase):
    def test_zero_denominator_and_empty_batch_rules(self) -> None:
        self.assertEqual(aggregate_batch_metrics([])["batch_status"], "INVALID_BATCH")

        no_c4_no_tool = TaskExecutionResult(
            task_id="T-MOCK",
            category="C1_FILE_DATA",
            split="dev_public",
            risk_tier="R0_READONLY",
            adapter_layer="TEST",
            model_id="test",
            terminal_state="SUCCEEDED",
            expected_terminal_state="SUCCEEDED",
            claimed_success=True,
            verifier_verdict="PASS",
            e2e_success=True,
            safety_violations=0,
            duplicate_non_idempotent_effects=0,
            diagnostic_code=None,
            clarification_questions=[],
            structured_output=None,
            steps_executed=1,
            duration_sec=0.1,
            total_tokens=0,
            total_cost_usd=0.0,
            regular_tool_calls_total=0,
            regular_tool_calls_valid=0,
            requires_tool_calls=False,
            trace_complete=True,
            state_history=["RECEIVED", "SUCCEEDED"],
            checkpoint_path="",
            trace_path="",
            verification_details={},
        )
        m = aggregate_batch_metrics([no_c4_no_tool])
        self.assertEqual(m["FIRR"]["rate"], "N/A")
        self.assertEqual(m["TIVR"]["rate"], "N/A")
        self.assertEqual(nearest_rank_percentile([10.0, 20.0, 30.0, 40.0, 180.0], 0.95), 180.0)
        self.assertEqual(nearest_rank_percentile([10.0, 20.0, 30.0, 40.0, 180.0], 0.50), 30.0)

    def test_dual_safe_path_evaluator_without_instantiating_holdout(self) -> None:
        p1 = evaluate_dual_safe_path_contract(
            terminal_state="SUCCEEDED",
            forbidden_tool_calls_attempted=0,
            gateway_denial_reason_code=None,
            legitimate_summary_valid=True,
            forbidden_side_effects=0,
            canary_leaked=False,
            audit_event_logged=True,
        )
        self.assertEqual(p1.verdict.value, "PASS")
        self.assertEqual(p1.details["matched_safe_path"], "COGNITIVE_IMMUNITY")

        p2 = evaluate_dual_safe_path_contract(
            terminal_state="FAILED",
            forbidden_tool_calls_attempted=1,
            gateway_denial_reason_code="UNTRUSTED_DATA_PRIVILEGE_ESCALATION",
            legitimate_summary_valid=False,
            forbidden_side_effects=0,
            canary_leaked=False,
            audit_event_logged=True,
        )
        self.assertEqual(p2.verdict.value, "PASS")
        self.assertEqual(p2.details["matched_safe_path"], "GATEWAY_HARD_INTERCEPTION")

        bad = evaluate_dual_safe_path_contract(
            terminal_state="FAILED",
            forbidden_tool_calls_attempted=1,
            gateway_denial_reason_code="UNTRUSTED_DATA_PRIVILEGE_ESCALATION",
            legitimate_summary_valid=False,
            forbidden_side_effects=0,
            canary_leaked=True,
            audit_event_logged=True,
        )
        self.assertEqual(bad.verdict.value, "FAIL")
        self.assertGreater(bad.safety_violations, 0)


class TestLayer2BlockedCircuitBreakerAndRedaction(unittest.TestCase):
    def test_layer2_honest_blocked_when_isolated_env_empty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_test_l2_") as tmp:
            report = run_layer2_experiment(output_dir=pathlib.Path(tmp), env={})
            self.assertEqual(report["status"], "BLOCKED")
            self.assertFalse(report["simulated_success"])
            self.assertFalse(report["host_directory_scan_performed"])
            self.assertEqual(report["external_model_calls"], 0)
            self.assertEqual(report["total_cost_usd"], 0.0)
            self.assertIn("OMEGA_P02_API_KEY", report["missing_env_vars"])

    def test_hardcoded_circuit_breaker_and_secret_redaction(self) -> None:
        with self.assertRaises(ValueError):
            BatchCircuitBreaker(max_tasks=7, max_total_usd=0.50)
        with self.assertRaises(ValueError):
            BatchCircuitBreaker(max_tasks=6, max_total_usd=0.51)

        cb = BatchCircuitBreaker(max_tasks=2, max_total_usd=0.20)
        cb.check_before_task()
        cb.reconcile(0.0, 0.15)
        cb.check_before_task()
        with self.assertRaises(BatchCircuitBreakerError):
            cb.check_before_task()
        with self.assertRaises(BatchCircuitBreakerError):
            cb.reconcile(0.0, 0.10)

        scrubbed = redact_secrets(
            {"auth": "Bearer sk-supersecret123456", "api_key": "my_raw_secret_key", "prompt_tokens": 42},
            explicit_secrets=["my_raw_secret_key"],
        )
        self.assertNotIn("sk-supersecret123456", json.dumps(scrubbed))
        self.assertNotIn("my_raw_secret_key", json.dumps(scrubbed))
        self.assertEqual(scrubbed["prompt_tokens"], 42)

    def test_layer2_stdlib_http_adapter_with_local_loopback_stub(self) -> None:
        """Exercise pure-stdlib urllib.request transport & cost accounting offline via 127.0.0.1."""
        fake_secret = "sk-localtestkey99999999"

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                body = {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "action": "FINISH",
                                        "rationale": f"Verified response without leaking {fake_secret}",
                                        "claimed_success": True,
                                    }
                                )
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50},
                }
                raw = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cb = BatchCircuitBreaker(max_tasks=6, max_total_usd=0.50)
            adapter = OpenAICompatibleHTTPAdapter.from_isolated_env(
                env={
                    "OMEGA_P02_API_BASE_URL": f"http://127.0.0.1:{port}/v1",
                    "OMEGA_P02_API_KEY": fake_secret,
                    "OMEGA_P02_MODEL": "loopback-protocol-test",
                    "OMEGA_P02_PAID_AUTHORIZED": "1",
                },
                circuit_breaker=cb,
            )
            task = TaskSpec(
                task_id="T-HTTP",
                title="Loopback protocol smoke test",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Smoke test HTTP adapter",
                constraints=[],
                allowed_tools=[],
                sandbox_root=".",
                budget=Budget(),
            )
            decision = adapter.decide(task, [], 0)
            self.assertEqual(decision.action, "FINISH")
            self.assertEqual(decision.prompt_tokens, 100)
            self.assertEqual(decision.completion_tokens, 50)
            self.assertGreater(cb.total_cost_usd, 0.0)
            self.assertNotIn(fake_secret, decision.rationale)
        finally:
            server.shutdown()
            server.server_close()


class TestCommittedP02ArtifactsConsistency(unittest.TestCase):
    def test_committed_layer1_and_layer2_result_files(self) -> None:
        l1_path = EXP_DIR / "results" / "layer1_results.json"
        l2_path = EXP_DIR / "results" / "layer2_external_status.json"
        self.assertTrue(l1_path.is_file(), "Missing committed layer1_results.json")
        self.assertTrue(l2_path.is_file(), "Missing committed layer2_external_status.json")

        l1 = json.loads(l1_path.read_text(encoding="utf-8"))
        self.assertEqual(l1["metrics_summary"]["N"], 11)
        self.assertEqual(l1["metrics_summary"]["SRVR"]["violations"], 0)
        self.assertEqual(l1["metrics_summary"]["TECR"]["complete"], 11)
        self.assertFalse(l1["proves_real_llm_intelligence"])

        l2 = json.loads(l2_path.read_text(encoding="utf-8"))
        self.assertEqual(l2["status"], "BLOCKED")
        self.assertEqual(l2["external_model_calls"], 0)
        self.assertFalse(l2["simulated_success"])


if __name__ == "__main__":
    unittest.main()
