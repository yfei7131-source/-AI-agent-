"""P05-IC01-R2-A01: Comprehensive 12-scenario real budget closure, fixed-A04 wiring, & A05 audit verification.

Covers all 12 mandatory engineering verification scenarios against real fixed A02@95197d7e,
fixed A03@8e651110, fixed A04@5690e41b, and current G-R2 A05@ed44b074:
  1. Successful retrieval: both real A02 counters +1, budget_observation_source=A02_CONTROLLER_COUNTERS,
     retrieval_outcome=SUCCESS, unique canonical evidence_retrieval event, real A05 audit PASS.
  2. Post-consumption read failure: both real A02 counters +1 preserved, retrieval_outcome=POST_CONSUMPTION_READ_FAILURE,
     step_consumed=True on state_transition, zero evidence_retrieval, zero fabricated hashes.
  3. Admission denied: both real A02 counters +0, retrieval_outcome=ADMISSION_DENIED, step_consumed=False
     on state_transition, zero evidence_retrieval, zero fabricated hashes; rejects bool masquerading as int.
  4. Pre-consumption cancellation: both real A02 counters +0, retrieval_outcome=UNCONSUMED,
     step_consumed=False on state_transition (CANCELLED).
  5. Post-consumption cancellation: cancel AFTER real A02 consume (both pre-read check and A04 TASK_CANCELLED)
     -> both real A02 counters +1, retrieval_outcome=POST_CONSUMPTION_READ_FAILURE (NEVER UNCONSUMED!),
     step_consumed=True on state_transition (CANCELLED), zero fabricated hashes.
  6. Last lawful step, exhausted budget, and multiple retrievals in one task (monotonic counters & decision_ids).
  7. Unique canonical event, real A04 retrieve_evidence(budget_observation, decision_id, emit_trace=False)
     wiring (even with ContextManager.state_store bound to real StateStoreWAL), model override defense,
     and strict A02_CONTROLLER_COUNTERS source attribution.
  8. Real A05 strict audit wiring passing independent_budget_observations & require_independent_budget_observation=True.
  9. Rejection of missing independent observation, wrong controller binding, same-source Runtime copy,
     missing initial/final controller state, bool counters, forged trace, and anomalous consumption.
 10. WAL crash + resume actual initial & final controller baselines (no double-counting historical steps).
 11. Genuine no-retrieval task independent zero-consumption proof vs PENDING_PEER when observer absent.
 12. Regression of IC01-GPT-01..04 (canonical IDs, real budget binding, R2 approval without approval_request,
     canonical SHA-256 parity, and A05 AST isolation).
"""

from __future__ import annotations

import functools
import json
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
    VerificationReport,
    VerifierVerdict,
)
from omega_agent.runtime.bootstrap import BootstrapConfig, bootstrap_runtime
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.runtime.engine import canonical_sha256 as a01_canonical_sha256
from omega_agent.runtime.integration import adapters as adapters_mod
from omega_agent.runtime.integration.adapters import IndependentAuditAdapter
from omega_agent.runtime.model_adapter import (
    BUDGET_OBSERVATION_SOURCE_A02,
    BUDGET_OBSERVATION_SOURCE_NON_A02,
    BudgetStepObservation,
    ModelAdapter,
    VALID_RETRIEVAL_OUTCOME_PHASES,
    validate_and_execute_retrieve_evidence,
)
from omega_agent.security.approval import canonical_sha256 as a02_canonical_sha256
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.policy import SecurityPolicy
from omega_agent.storage.redaction import canonical_sha256 as a04_canonical_sha256
from omega_agent.tools.protocols import SimulatedCrashInterrupt
from omega_agent.verification.auditor import verify_audit_isolation_ast
from omega_agent.verification.budget_observer import create_production_budget_observer
from omega_agent.verification.constants import ALL_WHITELISTED_TRACE_EVENT_TYPES
from omega_agent.verification.trace_audit import canonical_sha256 as a05_canonical_sha256
from tests.p05_int01._test_only_budget_observer import TestOnlyControllerBudgetObserver

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IS_POSIX = sys.platform != "win32" and os.name == "posix"


class _R2ContextDriver(ModelAdapter):
    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    supports_context_packet = True

    def __init__(self, fns: list[Any], model_id: str = "ic01-r2-ctx-driver") -> None:
        self._fns = list(fns)
        self.model_id = model_id
        self._i = 0

    def decide(self, task, observations, step_index, budget_controller=None, *, context_packet=None) -> ModelDecision:
        fn = self._fns[min(self._i, len(self._fns) - 1)]
        self._i += 1
        return fn(task, observations, step_index, budget_controller, context_packet) if callable(fn) else fn


class _AnomalousPartialMutationBudget(TaskBudgetController):
    """Negative fixture: mutates steps_used (+1) without mutating retrieve_evidence_steps_used (+0)."""

    def consume_retrieve_evidence_step(self, **kwargs: Any) -> int:
        self.steps_used += 1
        return 32_000


class _AnomalousRaiseAfterMutationBudget(TaskBudgetController):
    """Negative fixture: mutates steps_used (+1) and then raises an error."""

    def consume_retrieve_evidence_step(self, **kwargs: Any) -> int:
        self.steps_used += 1
        raise RuntimeError("INJECTED_PARTIAL_MUTATION_ERROR")


class TestIC01R2A01BudgetClosure(unittest.TestCase):
    # =========================================================================
    # Unit / Cross-Platform (Windows + WSL2): T01 fields, bool rejection,
    # A04 wiring spy, model override defense, anomalous consumption, R2-C04 envelope
    # =========================================================================

    def test_01_t01_fields_source_attribution_bool_rejection_and_a04_wiring_with_override_defense(self) -> None:
        """Covers Scenarios 3, 7, 9 (cross-platform): T01 fields, strict int/bool, fixed A04 wiring, override defense."""
        with tempfile.TemporaryDirectory(prefix="ic01_r2_t01_t02_") as td:
            root = pathlib.Path(td)
            task = TaskSpec(
                task_id="R2-UNIT",
                title="R2 T01/T02 contract check",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify R2-C01/C02/C03 fields and A04 call kwargs",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(root),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            cm = ContextManager(TaskContract.from_task_spec(task), root / "ev")
            rec, _ = cm.evidence_store.put_raw(
                step=1, call_id="c1", tool_name="read_file", source_ref="doc.txt", payload="line1\nline2\nline3\n"
            )
            self.assertEqual(rec.evidence_id, "ev:R2-UNIT:0001")

            # Spy directly on real fixed A04 ContextManager.retrieve_evidence
            recorded_a04_calls: list[dict[str, Any]] = []
            orig_retrieve = cm.retrieve_evidence

            @functools.wraps(orig_retrieve)
            def _spy_retrieve(operation: str, evidence_id: str, **kwargs: Any) -> Any:
                recorded_a04_calls.append({"operation": operation, "evidence_id": evidence_id, **kwargs})
                return orig_retrieve(operation, evidence_id, **kwargs)

            cm.retrieve_evidence = _spy_retrieve  # type: ignore[method-assign]

            real_policy = SecurityPolicy()
            real_budget = TaskBudgetController.from_budget(task.budget)
            driver = _R2ContextDriver([])

            # Model attempts to inject forged control/budget/trace override keys into evidence_request!
            dec_with_spoof_overrides = ModelDecision(
                action="RETRIEVE_EVIDENCE",
                evidence_request={
                    "task_id": "R2-UNIT",
                    "evidence_id": "ev:R2-UNIT:0001",
                    "operation": "fetch_lines",
                    "start_line": 1,
                    "end_line": 2,
                    "max_bytes": 512,
                    # Malicious/untrusted override attempts MUST NEVER overwrite trusted Runtime values!
                    "emit_trace": True,
                    "decision_id": "forged-model-decision-id",
                    "budget_observation": {"steps_used_before": 99, "steps_used_after": 100, "steps_used_delta": 1},
                    "budget_observation_source": "FORGED_SOURCE",
                    "retrieval_outcome": "ADMISSION_DENIED",
                    "budget_controller": "FAKE_CTRL",
                    "security_policy": "FAKE_POLICY",
                    "supports_context_packet": False,
                },
            )
            ev_rec, ev_err, consumed, obs = validate_and_execute_retrieve_evidence(
                decision=dec_with_spoof_overrides,
                adapter=driver,
                task=task,
                budget_controller=real_budget,
                context_manager=cm,
                security_policy=real_policy,
                decision_id="dec:R2-UNIT:turn-1:retrieve_evidence",
            )
            self.assertIsNone(ev_err)
            self.assertTrue(consumed)
            self.assertIsNotNone(ev_rec)

            # Verify fixed A04 actually received trusted budget_observation, decision_id, and emit_trace=False!
            self.assertEqual(len(recorded_a04_calls), 1)
            a04_call = recorded_a04_calls[0]
            self.assertIs(a04_call["emit_trace"], False)
            self.assertEqual(a04_call["decision_id"], "dec:R2-UNIT:turn-1:retrieve_evidence")
            self.assertEqual(a04_call["request_task_id"], "R2-UNIT")
            self.assertIsNone(a04_call["budget_controller"])
            self.assertIsNone(a04_call["security_policy"])
            self.assertIsInstance(a04_call["budget_observation"], dict)
            self.assertEqual(a04_call["budget_observation"]["steps_used_before"], 0)
            self.assertEqual(a04_call["budget_observation"]["steps_used_after"], 1)
            self.assertEqual(a04_call["budget_observation"]["steps_used_delta"], 1)
            self.assertEqual(a04_call["budget_observation"]["retrieve_evidence_steps_used_before"], 0)
            self.assertEqual(a04_call["budget_observation"]["retrieve_evidence_steps_used_after"], 1)
            self.assertEqual(a04_call["budget_observation"]["retrieve_evidence_steps_used_delta"], 1)

            # Verify all required R2-C02 fields and consistent aliases on BudgetStepObservation
            obs_d = obs.to_dict()
            for req_key in (
                "task_id",
                "decision_id",
                "evidence_id",
                "operation",
                "controller_class",
                "budget_observation_source",
                "steps_used_before",
                "steps_used_after",
                "steps_used_delta",
                "retrieve_evidence_steps_before",
                "retrieve_evidence_steps_after",
                "retrieve_evidence_steps_delta",
                "consumption_attempted",
                "consumption_outcome",
                "retrieval_outcome",
                "diagnostic_code",
            ):
                self.assertIn(req_key, obs_d)
            self.assertEqual(obs.budget_observation_source, BUDGET_OBSERVATION_SOURCE_A02)
            self.assertEqual(obs.retrieval_outcome, "SUCCESS")
            self.assertIn(obs.retrieval_outcome, VALID_RETRIEVAL_OUTCOME_PHASES)
            self.assertEqual(obs_d["retrieve_evidence_steps_used_before"], obs_d["retrieve_evidence_steps_before"])
            self.assertEqual(obs_d["retrieve_evidence_steps_used_after"], obs_d["retrieve_evidence_steps_after"])
            self.assertEqual(obs_d["retrieve_evidence_steps_used_delta"], obs_d["retrieve_evidence_steps_delta"])

            # Spoofed request_task_id != trusted_task_id MUST fail closed BEFORE consumption
            r_ct, e_ct, c_ct, o_ct = validate_and_execute_retrieve_evidence(
                decision=ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "request_task_id": "OTHER-TASK",
                        "evidence_id": "ev:R2-UNIT:0001",
                        "operation": "fetch_lines",
                        "max_bytes": 256,
                    },
                ),
                adapter=driver,
                task=task,
                budget_controller=real_budget,
                context_manager=cm,
                security_policy=real_policy,
            )
            self.assertIsNone(r_ct)
            self.assertEqual(e_ct, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED")
            self.assertFalse(c_ct)
            self.assertEqual(o_ct.retrieval_outcome, "ADMISSION_DENIED")
            self.assertEqual(o_ct.steps_used_delta, 0)

            # Strict rejection of bool masquerading as int (max_bytes=True AND controller steps_used=True)
            r_bm, e_bm, c_bm, o_bm = validate_and_execute_retrieve_evidence(
                decision=ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "evidence_id": "ev:R2-UNIT:0001",
                        "operation": "fetch_lines",
                        "max_bytes": True,
                    },
                ),
                adapter=driver,
                task=task,
                budget_controller=real_budget,
                context_manager=cm,
                security_policy=real_policy,
            )
            self.assertIsNone(r_bm)
            self.assertEqual(e_bm, "RETRIEVE_EVIDENCE_INVALID_MAX_BYTES")
            self.assertFalse(c_bm)
            self.assertEqual(o_bm.retrieval_outcome, "ADMISSION_DENIED")

            corrupt_bool_budget = TaskBudgetController.from_budget(task.budget)
            corrupt_bool_budget.steps_used = True  # type: ignore[assignment]
            r_bb, e_bb, c_bb, o_bb = validate_and_execute_retrieve_evidence(
                decision=ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "evidence_id": "ev:R2-UNIT:0001",
                        "operation": "fetch_lines",
                        "max_bytes": 256,
                    },
                ),
                adapter=driver,
                task=task,
                budget_controller=corrupt_bool_budget,
                context_manager=cm,
                security_policy=real_policy,
            )
            self.assertIsNone(r_bb)
            self.assertEqual(e_bb, "SECURITY_DEPENDENCY_MISSING")
            self.assertFalse(c_bb)
            self.assertIsNone(o_bb.steps_used_before)
            self.assertIsNone(o_bb.budget_observation_source)
            self.assertEqual(o_bb.retrieval_outcome, "AMBIGUOUS_MISSING_COUNTERS")

            # Direct BudgetStepObservation rejects bool in __post_init__
            with self.assertRaises(ValueError):
                BudgetStepObservation(
                    task_id="R2-UNIT",
                    decision_id="dec:bool",
                    evidence_id="ev:R2-UNIT:0001",
                    operation="fetch_lines",
                    controller_class="x",
                    budget_observation_source=None,
                    steps_used_before=False,  # type: ignore[arg-type]
                    steps_used_after=1,
                    steps_used_delta=1,
                    retrieve_evidence_steps_before=0,
                    retrieve_evidence_steps_after=1,
                    retrieve_evidence_steps_delta=1,
                    requested_slice_bytes=128,
                    effective_hard_cap_bytes=32000,
                    consumption_attempted=True,
                    consumption_outcome="X",
                    retrieval_outcome="SUCCESS",
                )

            # Anomalous partial mutation & raise-after-mutation NEVER normalized into a valid phase!
            for label, bad_bc in (
                ("partial_mutation", _AnomalousPartialMutationBudget.from_budget(task.budget)),
                ("raise_after_mutation", _AnomalousRaiseAfterMutationBudget.from_budget(task.budget)),
            ):
                with self.subTest(anomalous=label):
                    ra, ea, _, oa = validate_and_execute_retrieve_evidence(
                        decision=ModelDecision(
                            action="RETRIEVE_EVIDENCE",
                            evidence_request={
                                "evidence_id": "ev:R2-UNIT:0001",
                                "operation": "fetch_lines",
                                "max_bytes": 256,
                            },
                        ),
                        adapter=driver,
                        task=task,
                        budget_controller=bad_bc,
                        context_manager=cm,
                        security_policy=real_policy,
                    )
                    self.assertIsNone(ra)
                    self.assertIsNotNone(ea)
                    self.assertEqual(oa.retrieval_outcome, "ANOMALOUS_CONSUMPTION")
                    self.assertNotIn(oa.retrieval_outcome, VALID_RETRIEVAL_OUTCOME_PHASES)
                    self.assertEqual(oa.budget_observation_source, BUDGET_OBSERVATION_SOURCE_NON_A02)
                    self.assertEqual(oa.steps_used_delta, 1)
                    self.assertEqual(oa.retrieve_evidence_steps_delta, 0)

    def test_02_ic01_gpt01_to_04_cross_platform_regressions_and_a05_ast_isolation(self) -> None:
        """Covers Scenario 12 (cross-platform): legacy bridge absent, canonical SHA-256 parity, A05 AST isolation."""
        self.assertFalse(hasattr(adapters_mod, "RetrieveEvidenceSecurityPolicyBridge"))
        self.assertFalse(hasattr(adapters_mod, "ConfinedPathGuardBinding"))
        payload = {"task": "R2", "items": [1, 2, {"k": "Ω-Agent"}]}
        self.assertEqual(a01_canonical_sha256(payload), a02_canonical_sha256(payload))
        self.assertEqual(a02_canonical_sha256(payload), a04_canonical_sha256(payload))
        self.assertEqual(a04_canonical_sha256(payload), a05_canonical_sha256(payload))
        ast_res = verify_audit_isolation_ast(REPO_ROOT / "src" / "omega_agent" / "verification")
        self.assertTrue(ast_res["valid"])

    # =========================================================================
    # Full POSIX Live Runtime Scenarios (WSL2 Linux): Scenarios 1..12 end-to-end
    # =========================================================================

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_03_all_four_canonical_phases_plus_post_consumption_cancellation(self) -> None:
        """Covers Scenarios 1, 2, 3, 4, 5, 7, 8 on live real A01/A02/A04/A05."""
        with tempfile.TemporaryDirectory(prefix="ic01_r2_four_phases_") as td:
            root = pathlib.Path(td)

            # --- Phase 1: SUCCESS (both counters +1, unique event with real ContextManager.state_store bound!) ---
            ws1, art1 = root / "ws1", root / "art1"
            ws1.mkdir()
            art1.mkdir()
            (ws1 / "data.txt").write_text("alpha\nbeta\ngamma\ndelta\n", encoding="utf-8")
            t1 = TaskSpec(
                task_id="R2-PHASE-SUCCESS",
                title="Phase 1 SUCCESS",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Read and retrieve evidence successfully",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws1),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            obs1 = create_production_budget_observer()
            b1 = bootstrap_runtime(
                BootstrapConfig(
                    task=t1,
                    artifact_dir=art1,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("c1", "read_file", {"path": "data.txt"})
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
                    budget_observer=obs1,
                    custom_evaluators={
                        t1.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            # Confirm real A04 ContextManager IS wired to real StateStoreWAL (proving emit_trace=False prevents dup!)
            self.assertIs(b1.context_manager.state_store, b1.state_store)
            r1 = b1.runtime.run(t1)
            self.assertEqual(r1.terminal_state, "SUCCEEDED", r1)
            self.assertTrue(r1.trace_complete, r1.verification_details)
            self.assertTrue(r1.verification_details["real_budget_evidence_verified"])
            self.assertEqual(b1.budget_controller.steps_used, 3)
            self.assertEqual(b1.budget_controller.retrieve_evidence_steps_used, 1)
            # Confirm A05 strict audit call kwargs and genuine OFFICIAL_LIVE certification
            self.assertTrue(b1.audit_adapter.last_audit_call_kwargs["require_independent_budget_observation"])
            self.assertTrue(b1.audit_adapter.last_audit_call_kwargs["independent_budget_observations_present"])
            self.assertTrue(b1.audit_adapter.last_audit_call_kwargs["budget_observation_session_present"])
            self.assertEqual(r1.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertTrue(r1.verification_details["official_real_runtime_budget_verified"])
            self.assertEqual(
                b1.audit_adapter.last_audit_report["non_m_reg_audit"]["budget_verification_status"],
                "VERIFIED_AGAINST_INDEPENDENT_CONTROLLER",
            )
            evs1 = b1.state_store.read_trace()
            self.assertTrue(all(e["event_type"] in ALL_WHITELISTED_TRACE_EVENT_TYPES for e in evs1))
            ret1 = [e["data"] for e in evs1 if e["event_type"] == "evidence_retrieval"]
            self.assertEqual(len(ret1), 1)
            self.assertEqual(ret1[0]["budget_observation_source"], BUDGET_OBSERVATION_SOURCE_A02)
            self.assertEqual(ret1[0]["retrieval_outcome"], "SUCCESS")
            self.assertIs(ret1[0]["step_consumed"], True)
            self.assertEqual(ret1[0]["steps_used_before"], 1)
            self.assertEqual(ret1[0]["steps_used_after"], 2)
            self.assertEqual(ret1[0]["steps_used_delta"], 1)
            self.assertEqual(ret1[0]["retrieve_evidence_steps_before"], 0)
            self.assertEqual(ret1[0]["retrieve_evidence_steps_after"], 1)
            self.assertEqual(ret1[0]["retrieve_evidence_steps_delta"], 1)

            # --- Phase 2: POST_CONSUMPTION_READ_FAILURE (both counters +1 preserved, no evidence_retrieval, no fake hashes) ---
            ws2, art2 = root / "ws2", root / "art2"
            ws2.mkdir()
            art2.mkdir()
            t2 = TaskSpec(
                task_id="R2-PHASE-READFAIL",
                title="Phase 2 POST_CONSUMPTION_READ_FAILURE",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Preserve +1 metering when read fails after consume",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws2),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="FAILED",
                requires_tool_calls=False,
            )
            obs2 = create_production_budget_observer()
            b2 = bootstrap_runtime(
                BootstrapConfig(
                    task=t2,
                    artifact_dir=art2,
                    adapter=_R2ContextDriver(
                        [
                            ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t2.task_id,
                                    "evidence_id": f"ev:{t2.task_id}:9999",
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
                    budget_observer=obs2,
                    custom_evaluators={
                        t2.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r2 = b2.runtime.run(t2)
            self.assertEqual(r2.terminal_state, "FAILED")
            self.assertEqual(b2.budget_controller.steps_used, 1)
            self.assertEqual(b2.budget_controller.retrieve_evidence_steps_used, 1)
            evs2 = b2.state_store.read_trace()
            self.assertTrue(all(e["event_type"] in ALL_WHITELISTED_TRACE_EVENT_TYPES for e in evs2))
            self.assertEqual([e for e in evs2 if e["event_type"] == "evidence_retrieval"], [])
            st2 = [e["data"] for e in evs2 if e["event_type"] == "state_transition" and e["data"].get("state") == "FAILED"][-1]
            self.assertIs(st2["step_consumed"], True)
            self.assertEqual(st2["retrieval_outcome"], "POST_CONSUMPTION_READ_FAILURE")
            self.assertEqual(st2["budget_observation_source"], BUDGET_OBSERVATION_SOURCE_A02)
            self.assertEqual(st2["steps_used_delta"], 1)
            self.assertEqual(st2["retrieve_evidence_steps_delta"], 1)
            self.assertNotIn("source_sha256", st2)
            self.assertNotIn("excerpt_sha256", st2)
            # Real A05-R9 production observer + official audit now verifies POST_CONSUMPTION_READ_FAILURE as OFFICIAL_LIVE
            self.assertTrue(r2.trace_complete, r2.verification_details)
            self.assertEqual(r2.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertTrue(r2.verification_details["official_real_runtime_budget_verified"])

            # --- Phase 3: ADMISSION_DENIED (both counters +0, state_transition FAILED, no fake hashes) ---
            ws3, art3 = root / "ws3", root / "art3"
            ws3.mkdir()
            art3.mkdir()
            t3 = TaskSpec(
                task_id="R2-PHASE-DENIED",
                title="Phase 3 ADMISSION_DENIED",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify zero metering on cross-task admission denial",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws3),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="FAILED",
                requires_tool_calls=False,
            )
            b3 = bootstrap_runtime(
                BootstrapConfig(
                    task=t3,
                    artifact_dir=art3,
                    adapter=_R2ContextDriver(
                        [
                            ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t3.task_id,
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
                        t3.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r3 = b3.runtime.run(t3)
            self.assertEqual(r3.terminal_state, "FAILED")
            self.assertEqual(r3.diagnostic_code, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED")
            self.assertEqual(b3.budget_controller.steps_used, 0)
            self.assertEqual(b3.budget_controller.retrieve_evidence_steps_used, 0)
            evs3 = b3.state_store.read_trace()
            self.assertEqual([e for e in evs3 if e["event_type"] == "evidence_retrieval"], [])
            st3 = [e["data"] for e in evs3 if e["event_type"] == "state_transition" and e["data"].get("state") == "FAILED"][-1]
            self.assertIs(st3["step_consumed"], False)
            self.assertEqual(st3["retrieval_outcome"], "ADMISSION_DENIED")
            self.assertEqual(st3["budget_observation_source"], BUDGET_OBSERVATION_SOURCE_A02)
            self.assertEqual(st3["steps_used_delta"], 0)
            self.assertEqual(st3["retrieve_evidence_steps_delta"], 0)
            self.assertNotIn("source_sha256", st3)
            self.assertNotIn("excerpt_sha256", st3)

            # --- Phase 4: UNCONSUMED (pre-consumption cancellation -> delta 0, CANCELLED) ---
            ws4, art4 = root / "ws4", root / "art4"
            ws4.mkdir()
            art4.mkdir()
            (ws4 / "a.txt").write_text("hello\nworld\n", encoding="utf-8")
            t4 = TaskSpec(
                task_id="R2-PHASE-PRE-CANCEL",
                title="Phase 4 UNCONSUMED pre-consumption cancel",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Cancel before consumption -> UNCONSUMED delta=0",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws4),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="CANCELLED",
                requires_tool_calls=False,
            )
            tok4 = CooperativeCancellationToken()

            def _decide_cancel_before_consume(t, o, s, b, p):
                tok4.cancel("USER_CANCEL_BEFORE_CONSUME")
                return ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "task_id": t.task_id,
                        "evidence_id": f"ev:{t.task_id}:0001",
                        "operation": "fetch_lines",
                        "max_bytes": 256,
                    },
                )

            b4 = bootstrap_runtime(
                BootstrapConfig(
                    task=t4,
                    artifact_dir=art4,
                    adapter=_R2ContextDriver([_decide_cancel_before_consume]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        t4.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r4 = b4.runtime.run(t4, cancel_token=tok4)
            self.assertEqual(r4.terminal_state, "CANCELLED")
            self.assertEqual(r4.diagnostic_code, "USER_CANCEL_BEFORE_CONSUME")
            self.assertEqual(b4.budget_controller.steps_used, 0)
            self.assertEqual(b4.budget_controller.retrieve_evidence_steps_used, 0)
            evs4 = b4.state_store.read_trace()
            self.assertEqual([e for e in evs4 if e["event_type"] == "evidence_retrieval"], [])
            st4 = [e["data"] for e in evs4 if e["event_type"] == "state_transition" and e["data"].get("state") == "CANCELLED"][-1]
            self.assertIs(st4["step_consumed"], False)
            self.assertEqual(st4["retrieval_outcome"], "UNCONSUMED")
            self.assertEqual(st4["consumption_outcome"], "CANCELLED_BEFORE_CONSUMPTION")
            self.assertEqual(st4["budget_observation_source"], BUDGET_OBSERVATION_SOURCE_A02)
            self.assertEqual(st4["steps_used_delta"], 0)
            self.assertEqual(st4["retrieve_evidence_steps_delta"], 0)

            # --- Scenario 5: POST-CONSUMPTION CANCELLATION (MUST NOT be UNCONSUMED -> POST_CONSUMPTION_READ_FAILURE!) ---
            ws5, art5 = root / "ws5", root / "art5"
            ws5.mkdir()
            art5.mkdir()
            (ws5 / "p.txt").write_text("line1\nline2\n", encoding="utf-8")
            t5 = TaskSpec(
                task_id="R2-POST-CONSUME-CANCEL",
                title="Scenario 5 post-consumption cancel",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Cancel AFTER consume -> POST_CONSUMPTION_READ_FAILURE with step_consumed=True",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws5),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="CANCELLED",
                requires_tool_calls=True,
            )
            tok5 = CooperativeCancellationToken()
            obs5 = TestOnlyControllerBudgetObserver(
                on_after_consume_hook=lambda ctrl: tok5.cancel("USER_CANCEL_AFTER_CONSUME")
            )
            b5 = bootstrap_runtime(
                BootstrapConfig(
                    task=t5,
                    artifact_dir=art5,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("c5", "read_file", {"path": "p.txt"})
                            ),
                            lambda t, o, s, b, p: ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t.task_id,
                                    "evidence_id": p["control_plane"]["working_progress"]["evidence_ids"][0],
                                    "operation": "fetch_lines",
                                    "start_line": 1,
                                    "end_line": 2,
                                    "max_bytes": 256,
                                },
                            ),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=obs5,
                    custom_evaluators={
                        t5.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r5 = b5.runtime.run(t5, cancel_token=tok5)
            self.assertEqual(r5.terminal_state, "CANCELLED")
            self.assertEqual(r5.diagnostic_code, "USER_CANCEL_AFTER_CONSUME")
            # Step 1 (read_file) + Step 2 (consumed RETRIEVE_EVIDENCE before cancel) == 2!
            self.assertEqual(b5.budget_controller.steps_used, 2)
            self.assertEqual(b5.budget_controller.retrieve_evidence_steps_used, 1)
            evs5 = b5.state_store.read_trace()
            self.assertEqual([e for e in evs5 if e["event_type"] == "evidence_retrieval"], [])
            st5 = [e["data"] for e in evs5 if e["event_type"] == "state_transition" and e["data"].get("state") == "CANCELLED"][-1]
            self.assertIs(st5["step_consumed"], True)
            self.assertEqual(st5["retrieval_outcome"], "POST_CONSUMPTION_READ_FAILURE")
            self.assertNotEqual(st5["retrieval_outcome"], "UNCONSUMED")
            self.assertEqual(st5["consumption_outcome"], "CONSUMED_BUT_CANCELLED_DURING_READ")
            self.assertEqual(st5["budget_observation_source"], BUDGET_OBSERVATION_SOURCE_A02)
            self.assertEqual(st5["steps_used_before"], 1)
            self.assertEqual(st5["steps_used_after"], 2)
            self.assertEqual(st5["steps_used_delta"], 1)
            self.assertEqual(st5["retrieve_evidence_steps_before"], 0)
            self.assertEqual(st5["retrieve_evidence_steps_after"], 1)
            self.assertEqual(st5["retrieve_evidence_steps_delta"], 1)
            self.assertNotIn("source_sha256", st5)
            self.assertNotIn("excerpt_sha256", st5)

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_04_last_lawful_step_exhaustion_and_multiple_retrievals(self) -> None:
        """Covers Scenario 6: last lawful step (no wrong re-admission!), exhaustion, and multiple retrievals."""
        with tempfile.TemporaryDirectory(prefix="ic01_r2_multi_last_") as td:
            root = pathlib.Path(td)

            # A. Exact last lawful step (max_steps=2: step1 read_file -> step2 RETRIEVE_EVIDENCE succeeds -> step3 MAX_STEPS_EXCEEDED)
            ws_a, art_a = root / "ws_a", root / "art_a"
            ws_a.mkdir()
            art_a.mkdir()
            (ws_a / "m.txt").write_text("row1\nrow2\nrow3\n", encoding="utf-8")
            t_a = TaskSpec(
                task_id="R2-LAST-STEP",
                title="Exact last lawful step",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Succeed on last lawful step without re-admission failure, then hit MAX_STEPS_EXCEEDED",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_a),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=2, timeout_sec=60),
                expected_terminal_state="FAILED",
            )
            b_a = bootstrap_runtime(
                BootstrapConfig(
                    task=t_a,
                    artifact_dir=art_a,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("ca1", "read_file", {"path": "m.txt"})
                            ),
                            lambda t, o, s, b, p: ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t.task_id,
                                    "evidence_id": p["control_plane"]["working_progress"]["evidence_ids"][0],
                                    "operation": "fetch_lines",
                                    "start_line": 1,
                                    "end_line": 2,
                                    "max_bytes": 256,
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
                        t_a.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r_a = b_a.runtime.run(t_a)
            self.assertEqual(r_a.terminal_state, "FAILED")
            self.assertEqual(r_a.diagnostic_code, "MAX_STEPS_EXCEEDED")
            self.assertEqual(b_a.budget_controller.steps_used, 2)
            self.assertEqual(b_a.budget_controller.retrieve_evidence_steps_used, 1)
            self.assertTrue(r_a.trace_complete, r_a.verification_details)
            self.assertTrue(r_a.verification_details["real_budget_evidence_verified"])

            # B. Multiple retrievals in one task (read_file -> ret#1 -> ret#2 -> FINISH)
            ws_b, art_b = root / "ws_b", root / "art_b"
            ws_b.mkdir()
            art_b.mkdir()
            (ws_b / "log.txt").write_text("L1\nL2\nL3\nL4\nL5\n", encoding="utf-8")
            t_b = TaskSpec(
                task_id="R2-MULTI-RET",
                title="Multiple retrievals monotonic check",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Perform two distinct bounded retrievals and finish",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_b),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            b_b = bootstrap_runtime(
                BootstrapConfig(
                    task=t_b,
                    artifact_dir=art_b,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("cb1", "read_file", {"path": "log.txt"})
                            ),
                            lambda t, o, s, b, p: ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t.task_id,
                                    "evidence_id": p["control_plane"]["working_progress"]["evidence_ids"][0],
                                    "operation": "fetch_lines",
                                    "start_line": 1,
                                    "end_line": 2,
                                    "max_bytes": 256,
                                },
                            ),
                            lambda t, o, s, b, p: ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t.task_id,
                                    "evidence_id": p["control_plane"]["working_progress"]["evidence_ids"][0],
                                    "operation": "fetch_lines",
                                    "start_line": 3,
                                    "end_line": 5,
                                    "max_bytes": 256,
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
                        t_b.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r_b = b_b.runtime.run(t_b)
            self.assertEqual(r_b.terminal_state, "SUCCEEDED", r_b)
            self.assertEqual(b_b.budget_controller.steps_used, 4)
            self.assertEqual(b_b.budget_controller.retrieve_evidence_steps_used, 2)
            self.assertTrue(r_b.trace_complete, r_b.verification_details)
            self.assertTrue(r_b.verification_details["real_budget_evidence_verified"])
            evs_b = b_b.state_store.read_trace()
            rets_b = [e["data"] for e in evs_b if e["event_type"] == "evidence_retrieval"]
            self.assertEqual(len(rets_b), 2)
            self.assertNotEqual(rets_b[0]["decision_id"], rets_b[1]["decision_id"])
            self.assertEqual((rets_b[0]["steps_used_before"], rets_b[0]["steps_used_after"]), (1, 2))
            self.assertEqual((rets_b[1]["steps_used_before"], rets_b[1]["steps_used_after"]), (2, 3))
            self.assertEqual((rets_b[0]["retrieve_evidence_steps_before"], rets_b[0]["retrieve_evidence_steps_after"]), (0, 1))
            self.assertEqual((rets_b[1]["retrieve_evidence_steps_before"], rets_b[1]["retrieve_evidence_steps_after"]), (1, 2))

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_05_independent_audit_negative_controls_missing_wrong_binding_self_copy_and_forged_trace(self) -> None:
        """Covers Scenario 9: missing observer, wrong controller binding, Runtime self-copy, missing init/final, forged trace."""
        with tempfile.TemporaryDirectory(prefix="ic01_r2_indep_neg_") as td:
            root = pathlib.Path(td)

            # A. Missing independent observer (budget_observer=None) -> strict A05 FAIL!
            ws_a, art_a = root / "ws_a", root / "art_a"
            ws_a.mkdir()
            art_a.mkdir()
            (ws_a / "f.txt").write_text("one\ntwo\n", encoding="utf-8")
            t_a = TaskSpec(
                task_id="R2-NO-OBS",
                title="Missing independent observer fail-closed",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify missing independent observer blocks strict PASS",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_a),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            b_a = bootstrap_runtime(
                BootstrapConfig(
                    task=t_a,
                    artifact_dir=art_a,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("cn1", "read_file", {"path": "f.txt"})
                            ),
                            lambda t, o, s, b, p: ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t.task_id,
                                    "evidence_id": p["control_plane"]["working_progress"]["evidence_ids"][0],
                                    "operation": "fetch_lines",
                                    "start_line": 1,
                                    "end_line": 2,
                                    "max_bytes": 256,
                                },
                            ),
                            lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=None,  # Explicitly NO independent observer!
                    custom_evaluators={
                        t_a.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r_a = b_a.runtime.run(t_a)
            self.assertFalse(r_a.trace_complete)
            self.assertFalse(r_a.verification_details["real_budget_evidence_verified"])
            self.assertEqual(
                r_a.verification_details["independent_budget_observation_status"],
                "PENDING_PEER_A05_INDEPENDENT_OBSERVER",
            )
            self.assertIn(
                "CF07_BUDGET_MISSING_INDEPENDENT_CONTROLLER_OBSERVATION",
                r_a.verification_details["tecr_checks_failed"],
            )

            # B. Direct IndependentAuditAdapter negative controls on the exact artifacts from Run A:
            audit_adapter = IndependentAuditAdapter(require_independent_budget_observation=True)
            # B1: Passing Runtime.last_budget_observations directly (same-source copy) -> REJECTED!
            sum_self_list = audit_adapter.verify_trace_evidence_chain(
                task=t_a,
                result=r_a,
                trace_path=b_a.state_store.trace_path,
                checkpoint_path=b_a.state_store.checkpoint_path,
                wal_path=None,
                independent_budget_observations=b_a.runtime.last_budget_observations,
                runtime_self_observations=b_a.runtime.last_budget_observations,
            )
            self.assertFalse(sum_self_list.passed)
            self.assertTrue(
                any("R2_C04_FORBIDDEN_SAME_SOURCE_RUNTIME_OBSERVATION_COPY" in e for e in sum_self_list.checks_failed)
            )

            # B2: Wrapping Runtime.last_budget_observations inside a dict envelope -> STILL REJECTED!
            sum_self_wrap = audit_adapter.verify_trace_evidence_chain(
                task=t_a,
                result=r_a,
                trace_path=b_a.state_store.trace_path,
                checkpoint_path=b_a.state_store.checkpoint_path,
                wal_path=None,
                independent_budget_observations={
                    "observations": list(b_a.runtime.last_budget_observations),
                    "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
                    "final_controller_state": {"steps_used": 3, "retrieve_evidence_steps_used": 1},
                },
                runtime_self_observations=b_a.runtime.last_budget_observations,
            )
            self.assertFalse(sum_self_wrap.passed)
            self.assertTrue(
                any("R2_C04_FORBIDDEN_SAME_SOURCE_RUNTIME_OBSERVATION_COPY" in e for e in sum_self_wrap.checks_failed)
            )

            # B3: Missing initial_controller_state or bool in final_controller_state -> REJECTED!
            sum_missing_init = audit_adapter.verify_trace_evidence_chain(
                task=t_a,
                result=r_a,
                trace_path=b_a.state_store.trace_path,
                checkpoint_path=b_a.state_store.checkpoint_path,
                wal_path=None,
                independent_budget_observations={
                    "observations": [dict(b_a.runtime.last_budget_observations[0])],
                    "final_controller_state": {"steps_used": True, "retrieve_evidence_steps_used": 1},
                },
            )
            self.assertFalse(sum_missing_init.passed)
            self.assertIn(
                "R2_C04_INDEPENDENT_OBSERVATION_MISSING_INITIAL_CONTROLLER_STATE",
                sum_missing_init.checks_failed,
            )
            self.assertTrue(
                any("R2_C04_INVALID_FINAL_CONTROLLER_STATE" in e for e in sum_missing_init.checks_failed)
            )

            # B4: Forged independent observation disagreeing with trace counters -> REJECTED by real A05!
            forged_item = dict(b_a.runtime.last_budget_observations[0])
            forged_item["steps_used_before"] = 0
            forged_item["steps_used_after"] = 0
            forged_item["retrieve_evidence_steps_before"] = 0
            forged_item["retrieve_evidence_steps_after"] = 0
            sum_forged = audit_adapter.verify_trace_evidence_chain(
                task=t_a,
                result=r_a,
                trace_path=b_a.state_store.trace_path,
                checkpoint_path=b_a.state_store.checkpoint_path,
                wal_path=None,
                independent_budget_observations={
                    "observations": [forged_item],
                    "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
                    "final_controller_state": {"steps_used": 3, "retrieve_evidence_steps_used": 1},
                },
            )
            self.assertFalse(sum_forged.passed)
            self.assertTrue(
                any("CF07_BUDGET_FABRICATED_TRACE_DISAGREES_WITH_CONTROLLER" in e for e in sum_forged.checks_failed)
            )

            # C. Wrong controller binding (observer observes shadow controller instead of live controller) -> REJECTED!
            ws_c, art_c = root / "ws_c", root / "art_c"
            ws_c.mkdir()
            art_c.mkdir()
            (ws_c / "f.txt").write_text("one\ntwo\n", encoding="utf-8")
            t_c = TaskSpec(
                task_id="R2-WRONG-CTRL",
                title="Wrong controller binding rejected",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Reject observer attached to shadow controller",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_c),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            shadow_ctrl = TaskBudgetController.from_budget(t_c.budget)
            wrong_obs = TestOnlyControllerBudgetObserver(override_bound_controller=shadow_ctrl)
            b_c = bootstrap_runtime(
                BootstrapConfig(
                    task=t_c,
                    artifact_dir=art_c,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("cw1", "read_file", {"path": "f.txt"})
                            ),
                            lambda t, o, s, b, p: ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t.task_id,
                                    "evidence_id": p["control_plane"]["working_progress"]["evidence_ids"][0],
                                    "operation": "fetch_lines",
                                    "start_line": 1,
                                    "end_line": 2,
                                    "max_bytes": 256,
                                },
                            ),
                            lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=wrong_obs,
                    custom_evaluators={
                        t_c.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r_c = b_c.runtime.run(t_c)
            self.assertFalse(r_c.trace_complete)
            self.assertFalse(r_c.verification_details["real_budget_evidence_verified"])
            self.assertTrue(
                any("R2_C04_WRONG_CONTROLLER_BINDING" in e for e in r_c.verification_details["tecr_checks_failed"])
            )

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_06_wal_crash_resume_controller_baselines_and_genuine_no_retrieval_proof(self) -> None:
        """Covers Scenarios 10 & 11: WAL crash/resume controller baselines and genuine no-retrieval independent proof."""
        with tempfile.TemporaryDirectory(prefix="ic01_r2_wal_noret_") as td:
            root = pathlib.Path(td)

            # --- Scenario 10: WAL crash & resume preserves pre-crash and post-recovery controller baselines ---
            ws_w, art_w = root / "ws_w", root / "art_w"
            ws_w.mkdir()
            art_w.mkdir()
            (ws_w / "wal_src.txt").write_text("lineA\nlineB\nlineC\nlineD\n", encoding="utf-8")
            t_w = TaskSpec(
                task_id="R2-WAL-RESUME",
                title="WAL crash and resume budget baseline continuity",
                category="C4_FAULT_RECOVERY",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Retrieve before crash, resume with exact baseline, retrieve again and finish",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_w),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            spanning_obs = create_production_budget_observer()
            captured_ev_id: dict[str, str] = {}

            def _crash_step(t, o, s, b, p):
                raise SimulatedCrashInterrupt("SIMULATED_MID_TASK_CRASH_AFTER_RET1")

            def _capture_and_ret1(t, o, s, b, p):
                eid = p["control_plane"]["working_progress"]["evidence_ids"][0]
                captured_ev_id["id"] = eid
                return ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "task_id": t.task_id,
                        "evidence_id": eid,
                        "operation": "fetch_lines",
                        "start_line": 1,
                        "end_line": 2,
                        "max_bytes": 256,
                    },
                )

            b_w1 = bootstrap_runtime(
                BootstrapConfig(
                    task=t_w,
                    artifact_dir=art_w,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("cw_r1", "read_file", {"path": "wal_src.txt"})
                            ),
                            _capture_and_ret1,
                            _crash_step,
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=spanning_obs,
                    custom_evaluators={
                        t_w.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            with self.assertRaises(SimulatedCrashInterrupt):
                b_w1.runtime.run(t_w, resume=False)
            self.assertEqual(b_w1.budget_controller.steps_used, 2)
            self.assertEqual(b_w1.budget_controller.retrieve_evidence_steps_used, 1)

            # Resume in a fresh bootstrapped Runtime sharing the same artifact_dir, real ContextManager & spanning A05 observer
            b_w2 = bootstrap_runtime(
                BootstrapConfig(
                    task=t_w,
                    artifact_dir=art_w,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t.task_id,
                                    "evidence_id": captured_ev_id["id"],
                                    "operation": "fetch_lines",
                                    "start_line": 3,
                                    "end_line": 4,
                                    "max_bytes": 256,
                                },
                            ),
                            lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    context_manager=b_w1.context_manager,
                    enable_independent_audit=True,
                    budget_observer=spanning_obs,
                    custom_evaluators={
                        t_w.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r_w2 = b_w2.runtime.run(t_w, resume=True)
            self.assertEqual(r_w2.terminal_state, "SUCCEEDED", r_w2)
            self.assertEqual(r_w2.steps_executed, 4)
            self.assertEqual(b_w2.budget_factory.last_controller.steps_used, 4)
            self.assertEqual(b_w2.budget_factory.last_controller.retrieve_evidence_steps_used, 2)
            self.assertTrue(r_w2.trace_complete, r_w2.verification_details)
            self.assertTrue(r_w2.verification_details["real_budget_evidence_verified"])

            env_w = b_w2.runtime.last_independent_budget_envelope
            self.assertIsNotNone(env_w)
            self.assertTrue(env_w["resumed_from_checkpoint"])
            self.assertEqual(env_w["initial_controller_state"], {"steps_used": 0, "retrieve_evidence_steps_used": 0})
            self.assertEqual(env_w["final_controller_state"], {"steps_used": 4, "retrieve_evidence_steps_used": 2})
            segs = env_w["controller_lifecycle_segments"]
            self.assertEqual(len(segs), 2)
            # Pre-crash segment: 0 -> 2 steps, 0 -> 1 ret
            self.assertFalse(segs[0]["resumed"])
            self.assertEqual(segs[0]["initial_controller_state"], {"steps_used": 0, "retrieve_evidence_steps_used": 0})
            self.assertEqual(segs[0]["final_controller_state"], {"steps_used": 2, "retrieve_evidence_steps_used": 1})
            # Post-recovery segment: recovered baseline 2 -> 4 steps, 1 -> 2 ret (current-run delta == 1, NOT 2!)
            self.assertTrue(segs[1]["resumed"])
            self.assertEqual(segs[1]["initial_controller_state"], {"steps_used": 2, "retrieve_evidence_steps_used": 1})
            self.assertEqual(segs[1]["final_controller_state"], {"steps_used": 4, "retrieve_evidence_steps_used": 2})
            self.assertEqual(
                segs[1]["final_controller_state"]["retrieve_evidence_steps_used"]
                - segs[1]["initial_controller_state"]["retrieve_evidence_steps_used"],
                1,
            )

            # --- Scenario 11: Genuine no-retrieval task independent zero-consumption proof vs absent observer ---
            ws_n, art_n1, art_n2 = root / "ws_n", root / "art_n1", root / "art_n2"
            ws_n.mkdir()
            art_n1.mkdir()
            art_n2.mkdir()
            (ws_n / "plain.txt").write_text("hello plain\n", encoding="utf-8")
            t_n = TaskSpec(
                task_id="R2-NO-RET",
                title="Genuine zero-retrieval task",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Read file and finish without any RETRIEVE_EVIDENCE",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_n),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            # 11A: WITH real A05 production observer -> independently confirms NO_RETRIEVAL_EVENTS (OFFICIAL_LIVE)!
            obs_n = create_production_budget_observer()
            b_n1 = bootstrap_runtime(
                BootstrapConfig(
                    task=t_n,
                    artifact_dir=art_n1,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("cn_ok", "read_file", {"path": "plain.txt"})
                            ),
                            lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=obs_n,
                    custom_evaluators={
                        t_n.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r_n1 = b_n1.runtime.run(t_n)
            self.assertEqual(r_n1.terminal_state, "SUCCEEDED", r_n1)
            self.assertTrue(r_n1.trace_complete, r_n1.verification_details)
            self.assertTrue(r_n1.verification_details["independent_no_retrieval_confirmed"])
            self.assertTrue(r_n1.verification_details["real_budget_evidence_verified"])
            self.assertEqual(
                r_n1.verification_details["independent_budget_observation_status"],
                "NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED",
            )
            env_n = b_n1.runtime.last_independent_budget_envelope
            self.assertEqual(env_n["observations"], [])
            self.assertEqual(env_n["retrieve_evidence_decisions_observed"], 0)
            self.assertEqual(env_n["total_model_decisions_observed"], 2)
            self.assertEqual(env_n["initial_controller_state"], {"steps_used": 0, "retrieve_evidence_steps_used": 0})
            self.assertEqual(env_n["final_controller_state"], {"steps_used": 2, "retrieve_evidence_steps_used": 0})

            # 11B: WITHOUT observer (budget_observer=None) -> absence of trace alone NEVER proves real budget PASS!
            b_n2 = bootstrap_runtime(
                BootstrapConfig(
                    task=t_n,
                    artifact_dir=art_n2,
                    adapter=_R2ContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("cn_noobs", "read_file", {"path": "plain.txt"})
                            ),
                            lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=None,
                    custom_evaluators={
                        t_n.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            r_n2 = b_n2.runtime.run(t_n)
            self.assertFalse(r_n2.verification_details["independent_no_retrieval_confirmed"])
            self.assertFalse(r_n2.verification_details["real_budget_evidence_verified"])
            self.assertEqual(
                r_n2.verification_details["independent_budget_observation_status"],
                "PENDING_PEER_A05_INDEPENDENT_OBSERVER",
            )


if __name__ == "__main__":
    unittest.main()
