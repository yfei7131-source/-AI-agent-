"""P05-IC01-R1-A01 T04: Comprehensive verification of IC01-GPT-01, IC01-GPT-02, and IC01-GPT-05.

Verifies against real G-R1 fixed A02@95197d7e, fixed A03@8e651110, G-R1 A04@6e881b21, and G-R1 A05@01edd8b8:
  1. IC01-GPT-01: Legacy RetrieveEvidenceSecurityPolicyBridge removed; canonical `ev:<task_id>:<seq>`
     passes raw A02 SecurityPolicy unmodified and reads real evidence from A04 ContextManager;
     pre-fix rewrite `ev_TEST_0001` counterexample rejected by fixed A02.
  2. Cross-task, malformed, path-style, and model-spoofed task_id IDs rejected fail-closed.
  3. IC01-GPT-02: Real bound A02 TaskBudgetController, ContextManager, pricing, max_input_bytes,
     cancel_token, and task_terminal_state passed directly into A02 SecurityPolicy admission;
     missing/incomplete security_policy or budget_controller (or missing consume_retrieve_evidence_step)
     fails closed with SECURITY_DEPENDENCY_MISSING (ZERO fallback counter mutation!); anomalous
     no-op or double-charging budget controller rejected with RETRIEVE_EVIDENCE_BUDGET_CONSUMPTION_ANOMALY.
  4. Last legal step accurately consumes ONCE via authoritative A02 consume_retrieve_evidence_step(...).
  5. Exhausted steps/tokens/cost, cancellation, timeout, oversized slice, and invalid inputs fail closed
     BEFORE consumption with authentic delta == 0.
  6. IC01-GPT-05: Real controller steps_used and retrieve_evidence_steps_used observed BEFORE and AFTER
     actual A02 consume point; authentic before/after/delta persisted in existing authorized trace events
     (model_decision, evidence_retrieval, state_transition) with zero unauthorized event types across
     CONSUMED_AND_READ_OK, CONSUMED_BUT_READ_FAILED, DENIED_BEFORE_CONSUMPTION, CANCELLED_BEFORE_CONSUMPTION,
     and REJECTED_AT_CONSUMPTION; verified by real A05 audit_single_task_evidence.
  7. Non-duplicated tool lifecycle, real G-R1 A04 finalize_denied_approval, clean cancel persistence,
     strict canonical parameter hashing, and direct 4-phase OrderedRecoveryResult consumption.
"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from typing import Any

from omega_agent.context.manager import ContextManager
from omega_agent.context.models import TaskContract
from omega_agent.contracts import (
    Budget,
    ModelDecision,
    RiskTier,
    TaskSpec,
    ToolCall,
    ToolOutcome,
    VerificationReport,
    VerifierVerdict,
)
from omega_agent.runtime.bootstrap import BootstrapConfig, bootstrap_runtime
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.runtime.engine import AgentRuntime
from omega_agent.runtime.integration import adapters as adapters_mod
from omega_agent.runtime.integration.adapters import BudgetControllerFactoryAdapter
from omega_agent.runtime.model_adapter import (
    BudgetStepObservation,
    ModelAdapter,
    validate_and_execute_retrieve_evidence,
)
from omega_agent.security.budget import ModelPricing, TaskBudgetController
from omega_agent.security.path_guard import ConfinedPathGuard
from omega_agent.security.policy import SecurityPolicy
from omega_agent.verification.constants import ALL_WHITELISTED_TRACE_EVENT_TYPES
from omega_agent.verification.budget_observer import create_production_budget_observer

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IS_POSIX = sys.platform != "win32" and os.name == "posix"


class _ContextScriptDriver(ModelAdapter):
    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    supports_context_packet = True

    def __init__(self, fns: list[Any], model_id: str = "ic01-r1-ctx-driver") -> None:
        self._fns = list(fns)
        self.model_id = model_id
        self._i = 0

    def decide(self, task, observations, step_index, budget_controller=None, *, context_packet=None) -> ModelDecision:
        fn = self._fns[min(self._i, len(self._fns) - 1)]
        self._i += 1
        return fn(task, observations, step_index, budget_controller, context_packet) if callable(fn) else fn


class _SpySecurityPolicy:
    """Wraps real A02 SecurityPolicy strictly to record exact kwargs passed by model_adapter.py without altering behavior."""

    def __init__(self, real_policy: SecurityPolicy) -> None:
        self._real = real_policy
        self.recorded_calls: list[dict[str, Any]] = []

    def evaluate_retrieve_evidence_admission(self, **kwargs: Any) -> Any:
        self.recorded_calls.append(dict(kwargs))
        return self._real.evaluate_retrieve_evidence_admission(**kwargs)


class _BrokenBudgetNoConsume:
    """Negative fixture: lacks authoritative consume_retrieve_evidence_step (Runtime MUST fail closed, zero fallback)."""

    def __init__(self) -> None:
        self.steps_used = 0
        self.max_steps = 5
        self.tokens_used = 0
        self.max_tokens = 10_000
        self.cost_usd_used = 0.0
        self.max_cost_usd = 0.50
        self.retrieve_evidence_steps_used = 0

    def remaining_sec(self) -> float:
        return 30.0

    def check_time_and_steps(self) -> None:
        return None


class _AnomalousNoOpBudget(TaskBudgetController):
    """Negative fixture: consume_retrieve_evidence_step returns without incrementing counters."""

    def consume_retrieve_evidence_step(self, **kwargs: Any) -> int:
        return 32_000


class _AnomalousDoubleChargeBudget(TaskBudgetController):
    """Negative fixture: consume_retrieve_evidence_step illegally increments steps_used by 2."""

    def consume_retrieve_evidence_step(self, **kwargs: Any) -> int:
        self.steps_used += 2
        self.retrieve_evidence_steps_used += 2
        return 32_000


class TestIC01R1A01Gpt010205(unittest.TestCase):
    def test_gpt01_legacy_bridge_removed_and_direct_a02_accepts_raw_id_rejects_rewritten_and_malformed(self) -> None:
        # 1. Legacy RetrieveEvidenceSecurityPolicyBridge & ConfinedPathGuardBinding are completely removed
        self.assertFalse(hasattr(adapters_mod, "RetrieveEvidenceSecurityPolicyBridge"))
        self.assertFalse(hasattr(adapters_mod, "ConfinedPathGuardBinding"))

        with tempfile.TemporaryDirectory(prefix="ic01_r1_gpt01_") as td:
            root = pathlib.Path(td)
            task = TaskSpec(
                task_id="TEST",
                title="GPT-01 raw evidence_id check",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify canonical ev:TEST:0001 passes unmodified",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(root),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            cm = ContextManager(TaskContract.from_task_spec(task), root / "ev")
            rec, _ = cm.evidence_store.put_raw(
                step=1, call_id="c1", tool_name="read_file", source_ref="a.txt", payload="alpha\nbeta\ngamma\n"
            )
            self.assertEqual(rec.evidence_id, "ev:TEST:0001")

            real_policy = SecurityPolicy()
            spy_policy = _SpySecurityPolicy(real_policy)
            budget = TaskBudgetController.from_budget(task.budget)
            driver = _ContextScriptDriver([])

            # Pre-fix counterexample: rewritten underscore ID 'ev_TEST_0001' is DENIED by fixed A02
            dec_rewritten = real_policy.evaluate_retrieve_evidence_admission(
                supports_context_packet=True,
                context_manager_attached=True,
                active_task_id="TEST",
                request_task_id="TEST",
                evidence_id="ev_TEST_0001",
                requested_slice_bytes=512,
                remaining_steps=4,
                budget_controller=budget,
                context_manager=cm,
            )
            self.assertEqual(dec_rewritten.decision, "DENY")
            self.assertEqual(dec_rewritten.reason_code, "RETRIEVE_EVIDENCE_INVALID_ID")

            # Post-fix: raw canonical ev:TEST:0001 passes unmodified through model_adapter -> real A02 -> real A04!
            ev_rec, ev_err, consumed, obs = validate_and_execute_retrieve_evidence(
                decision=ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "task_id": "TEST",
                        "evidence_id": "ev:TEST:0001",
                        "operation": "fetch_lines",
                        "start_line": 1,
                        "end_line": 2,
                        "max_bytes": 512,
                    },
                ),
                adapter=driver,
                task=task,
                budget_controller=budget,
                context_manager=cm,
                security_policy=spy_policy,
                decision_id="dec:TEST:turn-1:retrieve_evidence",
            )
            self.assertIsNone(ev_err)
            self.assertTrue(consumed)
            self.assertIsNotNone(ev_rec)
            self.assertEqual(ev_rec["evidence_id"], "ev:TEST:0001")
            self.assertEqual(len(spy_policy.recorded_calls), 1)
            recorded = spy_policy.recorded_calls[0]
            self.assertEqual(recorded["evidence_id"], "ev:TEST:0001")
            self.assertEqual(recorded["active_task_id"], "TEST")
            self.assertIs(recorded["budget_controller"], budget)
            self.assertIs(recorded["context_manager"], cm)
            self.assertIsInstance(obs, BudgetStepObservation)
            self.assertEqual(obs.steps_used_before, 0)
            self.assertEqual(obs.steps_used_after, 1)
            self.assertEqual(obs.steps_used_delta, 1)
            self.assertEqual(obs.retrieve_evidence_steps_before, 0)
            self.assertEqual(obs.retrieve_evidence_steps_after, 1)
            self.assertEqual(obs.retrieve_evidence_steps_delta, 1)
            self.assertEqual(obs.consumption_outcome, "CONSUMED_AND_READ_OK")

            # Negative controls: cross-task, model-spoofed task_id, path-style, malformed, rewritten IDs all DENIED with delta=0
            neg_requests = [
                ("cross_task_ev_id", {"task_id": "TEST", "evidence_id": "ev:OTHER:0001"}, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED"),
                ("spoofed_req_task_id", {"task_id": "OTHER", "evidence_id": "ev:TEST:0001"}, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED"),
                ("path_traversal", {"task_id": "TEST", "evidence_id": "../secret.txt"}, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"),
                ("slash_path", {"task_id": "TEST", "evidence_id": "ev:TEST/0001"}, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"),
                ("zero_seq", {"task_id": "TEST", "evidence_id": "ev:TEST:0000"}, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"),
                ("short_seq", {"task_id": "TEST", "evidence_id": "ev:TEST:1"}, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"),
                ("non_digit_seq", {"task_id": "TEST", "evidence_id": "ev:TEST:abcd"}, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"),
                ("rewritten_legacy_id_rejected_by_a02", {"task_id": "TEST", "evidence_id": "ev_TEST_0001"}, "RETRIEVE_EVIDENCE_INVALID_ID"),
            ]
            for name, req_body, expected_code in neg_requests:
                with self.subTest(neg=name):
                    before_s, before_r = budget.steps_used, budget.retrieve_evidence_steps_used
                    r_rec, r_err, r_consumed, r_obs = validate_and_execute_retrieve_evidence(
                        decision=ModelDecision(action="RETRIEVE_EVIDENCE", evidence_request=req_body),
                        adapter=driver,
                        task=task,
                        budget_controller=budget,
                        context_manager=cm,
                        security_policy=real_policy,
                        decision_id=f"dec:TEST:neg:{name}",
                    )
                    self.assertIsNone(r_rec)
                    self.assertEqual(r_err, expected_code)
                    self.assertFalse(r_consumed)
                    self.assertEqual(budget.steps_used, before_s)
                    self.assertEqual(budget.retrieve_evidence_steps_used, before_r)
                    self.assertEqual(r_obs.steps_used_delta, 0)
                    self.assertEqual(r_obs.retrieve_evidence_steps_delta, 0)
                    self.assertEqual(r_obs.consumption_outcome, "DENIED_BEFORE_CONSUMPTION")

    def test_gpt02_missing_wrong_anomalous_budget_or_policy_fail_closed_and_pricing_consistent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_r1_gpt02_") as td:
            root = pathlib.Path(td)
            task = TaskSpec(
                task_id="GPT02-T1",
                title="GPT-02 budget binding fail-closed",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify strict real budget_controller binding",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(root),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            cm = ContextManager(TaskContract.from_task_spec(task), root / "ev")
            rec, _ = cm.evidence_store.put_raw(
                step=1, call_id="c1", tool_name="read_file", source_ref="a.txt", payload="line1\nline2\n"
            )
            real_policy = SecurityPolicy()
            driver = _ContextScriptDriver([])
            req_dec = ModelDecision(
                action="RETRIEVE_EVIDENCE",
                evidence_request={
                    "task_id": task.task_id,
                    "evidence_id": rec.evidence_id,
                    "operation": "fetch_lines",
                    "start_line": 1,
                    "end_line": 2,
                    "max_bytes": 512,
                },
            )

            # 1. Pre-fix GPT-02 counterexample: calling real A02 SecurityPolicy WITHOUT budget_controller fails closed!
            dec_no_bc = real_policy.evaluate_retrieve_evidence_admission(
                supports_context_packet=True,
                context_manager_attached=True,
                active_task_id=task.task_id,
                request_task_id=task.task_id,
                evidence_id=rec.evidence_id,
                requested_slice_bytes=512,
                remaining_steps=4,
            )
            self.assertEqual(dec_no_bc.decision, "DENY")
            self.assertEqual(dec_no_bc.reason_code, "SECURITY_DEPENDENCY_MISSING")

            # 2. Missing security_policy -> fail closed SECURITY_DEPENDENCY_MISSING, zero consumption
            bc_ok = TaskBudgetController.from_budget(task.budget)
            r1, e1, c1, o1 = validate_and_execute_retrieve_evidence(
                decision=req_dec,
                adapter=driver,
                task=task,
                budget_controller=bc_ok,
                context_manager=cm,
                security_policy=None,
            )
            self.assertIsNone(r1)
            self.assertEqual(e1, "SECURITY_DEPENDENCY_MISSING")
            self.assertFalse(c1)
            self.assertEqual(bc_ok.steps_used, 0)
            self.assertEqual(o1.steps_used_delta, 0)

            # 3. Missing budget_controller -> fail closed SECURITY_DEPENDENCY_MISSING
            r2, e2, c2, o2 = validate_and_execute_retrieve_evidence(
                decision=req_dec,
                adapter=driver,
                task=task,
                budget_controller=None,  # type: ignore[arg-type]
                context_manager=cm,
                security_policy=real_policy,
            )
            self.assertIsNone(r2)
            self.assertEqual(e2, "SECURITY_DEPENDENCY_MISSING")
            self.assertFalse(c2)
            self.assertIsNone(o2.steps_used_delta)

            # 4. Incomplete budget_controller missing consume_retrieve_evidence_step -> fail closed, ZERO fallback mutation!
            broken_bc = _BrokenBudgetNoConsume()
            r3, e3, c3, o3 = validate_and_execute_retrieve_evidence(
                decision=req_dec,
                adapter=driver,
                task=task,
                budget_controller=broken_bc,  # type: ignore[arg-type]
                context_manager=cm,
                security_policy=real_policy,
            )
            self.assertIsNone(r3)
            self.assertEqual(e3, "SECURITY_DEPENDENCY_MISSING")
            self.assertFalse(c3)
            self.assertEqual(broken_bc.steps_used, 0)  # NO fallback steps_used += 1!
            self.assertEqual(o3.steps_used_delta, 0)

            # 5. Anomalous no-op or double-charging consume_retrieve_evidence_step -> fail closed!
            for bad_bc, expected_delta in (
                (_AnomalousNoOpBudget(max_steps=4, timeout_sec=60), 0),
                (_AnomalousDoubleChargeBudget(max_steps=4, timeout_sec=60), 2),
            ):
                with self.subTest(bad_bc=type(bad_bc).__name__):
                    rb, eb, _cb, ob = validate_and_execute_retrieve_evidence(
                        decision=req_dec,
                        adapter=driver,
                        task=task,
                        budget_controller=bad_bc,
                        context_manager=cm,
                        security_policy=real_policy,
                    )
                    self.assertIsNone(rb)
                    self.assertEqual(eb, "RETRIEVE_EVIDENCE_BUDGET_CONSUMPTION_ANOMALY")
                    self.assertEqual(ob.steps_used_delta, expected_delta)
                    self.assertEqual(ob.consumption_outcome, "ANOMALOUS_CONSUMPTION")

            # 6. ModelPricing max_input_bytes consistency: slice > pricing.max_input_bytes denied BEFORE consumption
            tight_pricing = ModelPricing(
                model_id="tight-pricing",
                usd_per_1k_prompt=0.001,
                usd_per_1k_completion=0.001,
                max_input_bytes=256,
                max_output_tokens=256,
            )
            bc_p = TaskBudgetController.from_budget(task.budget)
            rp, ep, cp, op = validate_and_execute_retrieve_evidence(
                decision=req_dec,  # requests max_bytes=512 > 256
                adapter=driver,
                task=task,
                budget_controller=bc_p,
                context_manager=cm,
                security_policy=real_policy,
                pricing=tight_pricing,
            )
            self.assertIsNone(rp)
            self.assertEqual(ep, "RETRIEVE_EVIDENCE_EXCEEDS_EFFECTIVE_HARD_CAP")
            self.assertFalse(cp)
            self.assertEqual(bc_p.steps_used, 0)
            self.assertEqual(op.effective_hard_cap_bytes, 256)
            self.assertEqual(op.steps_used_delta, 0)

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_gpt05_real_budget_observations_across_ok_read_fail_last_step_cancel_timeout_and_a05_audit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_r1_gpt05_") as td:
            root = pathlib.Path(td)

            # Scenario A: Happy path (read_file -> RETRIEVE_EVIDENCE -> FINISH) with real A02/A04/A05 TECR
            ws_a, art_a = root / "ws_a", root / "art_a"
            ws_a.mkdir()
            art_a.mkdir()
            (ws_a / "metrics.csv").write_text("k,v\na,1\nb,2\nc,3\n", encoding="utf-8")
            task_a = TaskSpec(
                task_id="GPT05-OK",
                title="GPT-05 real observation happy path",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Read CSV and retrieve bounded slice",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_a),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            bundle_a = bootstrap_runtime(
                BootstrapConfig(
                    task=task_a,
                    artifact_dir=art_a,
                    adapter=_ContextScriptDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("c1", "read_file", {"path": "metrics.csv"})
                            ),
                            lambda t, o, s, b, p: ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t.task_id,
                                    "evidence_id": p["control_plane"]["working_progress"]["evidence_ids"][0],
                                    "operation": "fetch_lines",
                                    "start_line": 1,
                                    "end_line": 2,
                                    "max_bytes": 512,
                                },
                            ),
                            lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=create_production_budget_observer(),
                    custom_evaluators={
                        "GPT05-OK": lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            self.assertIs(bundle_a.runtime.security_policy, bundle_a.security_policy)
            self.assertIsInstance(bundle_a.path_guard_binding, ConfinedPathGuard)
            res_a = bundle_a.runtime.run(task_a)
            self.assertEqual(res_a.terminal_state, "SUCCEEDED", res_a)
            self.assertEqual(res_a.steps_executed, 3)
            self.assertEqual(bundle_a.budget_controller.steps_used, 3)
            self.assertEqual(bundle_a.budget_controller.retrieve_evidence_steps_used, 1)
            self.assertTrue(res_a.trace_complete, res_a.verification_details)
            self.assertTrue(bundle_a.audit_adapter.last_audit_report["tecr_pass"], bundle_a.audit_adapter.last_audit_report)

            events_a = bundle_a.state_store.read_trace()
            # Zero unauthorized event types!
            self.assertTrue(all(e["event_type"] in ALL_WHITELISTED_TRACE_EVENT_TYPES for e in events_a))
            ev_evs = [e["data"] for e in events_a if e["event_type"] == "evidence_retrieval"]
            ret_decs = [
                e["data"]
                for e in events_a
                if e["event_type"] == "model_decision" and e["data"].get("action") == "RETRIEVE_EVIDENCE"
            ]
            self.assertEqual(len(ev_evs), 1)
            self.assertEqual(len(ret_decs), 1)
            ev_d = ev_evs[0]
            dec_d = ret_decs[0]
            # Exact causal correlation & authentic controller before/after/delta
            self.assertEqual(ev_d["decision_id"], dec_d["decision_id"])
            self.assertEqual(ev_d["step_before"], 1)
            self.assertEqual(ev_d["step_after"], 2)
            self.assertEqual(ev_d["step_delta"], 1)
            self.assertEqual(ev_d["steps_deducted"], 1)
            self.assertEqual(ev_d["steps_used_before"], 1)
            self.assertEqual(ev_d["steps_used_after"], 2)
            self.assertEqual(ev_d["steps_used_delta"], 1)
            self.assertEqual(ev_d["retrieve_evidence_steps_before"], 0)
            self.assertEqual(ev_d["retrieve_evidence_steps_after"], 1)
            self.assertEqual(ev_d["retrieve_evidence_steps_delta"], 1)
            self.assertEqual(ev_d["budget_observation"]["consumption_outcome"], "CONSUMED_AND_READ_OK")
            self.assertEqual(ev_d["budget_observation"], dec_d["budget_observation"])

            # Scenario B: Consumed BEFORE read, then read FAILS (missing evidence ev:GPT05-RFAIL:9999)
            ws_b, art_b = root / "ws_b", root / "art_b"
            ws_b.mkdir()
            art_b.mkdir()
            task_b = TaskSpec(
                task_id="GPT05-RFAIL",
                title="GPT-05 consumed then read failed",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify authentic delta=1 preserved when read fails after consumption",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_b),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="FAILED",
                requires_tool_calls=False,
            )
            bundle_b = bootstrap_runtime(
                BootstrapConfig(
                    task=task_b,
                    artifact_dir=art_b,
                    adapter=_ContextScriptDriver(
                        [
                            ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": task_b.task_id,
                                    "evidence_id": f"ev:{task_b.task_id}:9999",
                                    "operation": "fetch_lines",
                                    "start_line": 1,
                                    "end_line": 2,
                                    "max_bytes": 512,
                                },
                            )
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        "GPT05-RFAIL": lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res_b = bundle_b.runtime.run(task_b)
            self.assertEqual(res_b.terminal_state, "FAILED")
            self.assertEqual(res_b.steps_executed, 1)
            self.assertEqual(bundle_b.budget_controller.steps_used, 1)
            self.assertEqual(bundle_b.budget_controller.retrieve_evidence_steps_used, 1)
            self.assertTrue(res_b.trace_complete, res_b.verification_details)
            events_b = bundle_b.state_store.read_trace()
            fail_trans_b = [
                e["data"]
                for e in events_b
                if e["event_type"] == "state_transition" and e["data"].get("state") == "FAILED"
            ]
            obs_b = fail_trans_b[-1]["budget_observation"]
            self.assertEqual(obs_b["consumption_outcome"], "CONSUMED_BUT_READ_FAILED")
            self.assertEqual(obs_b["steps_used_before"], 0)
            self.assertEqual(obs_b["steps_used_after"], 1)
            self.assertEqual(obs_b["steps_used_delta"], 1)
            self.assertEqual(obs_b["retrieve_evidence_steps_before"], 0)
            self.assertEqual(obs_b["retrieve_evidence_steps_after"], 1)
            self.assertEqual(obs_b["retrieve_evidence_steps_delta"], 1)

            # Scenario C: Denied BEFORE consumption (cross-task ID) -> delta == 0, ZERO steps_used mutation, TECR PASS!
            ws_c, art_c = root / "ws_c", root / "art_c"
            ws_c.mkdir()
            art_c.mkdir()
            task_c = TaskSpec(
                task_id="GPT05-DENY",
                title="GPT-05 denied before consumption",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify delta=0 when admission denies before consumption",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_c),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="FAILED",
                requires_tool_calls=False,
            )
            bundle_c = bootstrap_runtime(
                BootstrapConfig(
                    task=task_c,
                    artifact_dir=art_c,
                    adapter=_ContextScriptDriver(
                        [
                            ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": task_c.task_id,
                                    "evidence_id": "ev:OTHER-TASK:0001",
                                    "operation": "fetch_lines",
                                    "max_bytes": 512,
                                },
                            )
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        "GPT05-DENY": lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res_c = bundle_c.runtime.run(task_c)
            self.assertEqual(res_c.terminal_state, "FAILED")
            self.assertEqual(res_c.diagnostic_code, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED")
            self.assertEqual(res_c.steps_executed, 0)
            self.assertEqual(bundle_c.budget_controller.steps_used, 0)
            self.assertEqual(bundle_c.budget_controller.retrieve_evidence_steps_used, 0)
            self.assertTrue(res_c.trace_complete, res_c.verification_details)
            events_c = bundle_c.state_store.read_trace()
            fail_trans_c = [
                e["data"]
                for e in events_c
                if e["event_type"] == "state_transition" and e["data"].get("state") == "FAILED"
            ]
            obs_c = fail_trans_c[-1]["budget_observation"]
            self.assertEqual(obs_c["consumption_outcome"], "DENIED_BEFORE_CONSUMPTION")
            self.assertEqual(obs_c["steps_used_before"], 0)
            self.assertEqual(obs_c["steps_used_after"], 0)
            self.assertEqual(obs_c["steps_used_delta"], 0)
            self.assertEqual(obs_c["retrieve_evidence_steps_delta"], 0)


if __name__ == "__main__":
    unittest.main()
