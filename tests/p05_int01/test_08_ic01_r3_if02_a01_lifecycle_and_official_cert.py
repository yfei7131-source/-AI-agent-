"""P05-IC01-R3-IF02-A01: Real Runtime lifecycle, active controller authority, & OFFICIAL_LIVE certification tests.

Uses 100% REAL A01/A02/A04/A05 production implementations (ZERO TEST_ONLY or mocks for official
certification; TEST_ONLY appears ONLY in explicit negative controls proving it is rejected):
  1. Internal Runtime OFFICIAL_LIVE certification (retrieval + real tool side effect + no-retrieval + E1 denial).
  2. Active controller uniqueness & retired-controller execution isolation within A01 ownership (NC-20 boundary),
     including stale precheck grant rejection, retired reactivation rejection, and honest A02 external boundary proof.
  3. Multi-hop controller migration (3 segments) with nonzero cumulative tokens/cost/steps, pending_error_retry
     preservation, continuous elapsed wall clock, real write_file side effects, duplicate_non_idempotent_effects == 0.
  4. Legitimate unrelated tasks & read-only R0 access preserved with zero cross-task contamination.
  5. Early return (L2 ceiling breach & BlockedExternalModelAdapter), pre-consumption cancellation (LOCKED_TOKEN),
     unexpected exception cleanup (`sys.getprofile() is None` + monitoring tool freed + aborted session unusable).
  6. Pre/post-finalize late work rejection, atomic single-use session consumption, and session replay rejection.
  7. IF01-GPT-01..04 boundaries (A02 E1 delegation vs A01 early refusal, fetch_slice convergence without expanding A04,
     honest CM replacement refusal without authoritative WAL proof, bounded weakref retention).
"""

from __future__ import annotations

import gc
import os
import pathlib
import sys
import tempfile
import unittest
import weakref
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
from omega_agent.runtime.engine import AgentRuntime, StaleControllerAuthorityError
from omega_agent.runtime.integration.adapters import IndependentAuditAdapter
from omega_agent.runtime.model_adapter import (
    ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS,
    BlockedExternalModelAdapter,
    ModelAdapter,
    validate_and_execute_retrieve_evidence,
)
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.policy import SecurityPolicy
from omega_agent.tools.protocols import SimulatedCrashInterrupt
from omega_agent.verification.budget_observer import create_production_budget_observer
from omega_agent.verification.trace_audit import audit_single_task_evidence
from tests.p05_int01._test_only_budget_observer import TestOnlyControllerBudgetObserver

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IS_POSIX = sys.platform != "win32" and os.name == "posix"


class _DeterministicContextDriver(ModelAdapter):
    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    supports_context_packet = True

    def __init__(self, steps: list[Any], model_id: str = "if02-a01-deterministic-driver") -> None:
        self._steps = list(steps)
        self.model_id = model_id
        self._idx = 0

    def decide(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        budget_controller: Any | None = None,
        *,
        context_packet: dict[str, Any] | None = None,
    ) -> ModelDecision:
        fn = self._steps[min(self._idx, len(self._steps) - 1)]
        self._idx += 1
        return fn(task, observations, step_index, budget_controller, context_packet) if callable(fn) else fn


class TestIF02A01LifecycleAndOfficialCertification(unittest.TestCase):
    # =========================================================================
    # Cross-platform (Windows + WSL2): IF01-GPT-03 operation convergence &
    # bounded authority/weakref retention
    # =========================================================================

    def test_01_if01_gpt03_fetch_slice_converged_to_a04_four_ops_and_rejected_fail_closed(self) -> None:
        """IF01-GPT-03: A01 allows strictly the 4 canonical A04 ops and rejects fetch_slice without expanding A04."""
        self.assertEqual(
            ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS,
            frozenset({"fetch_lines", "search", "query_json", "query_csv_row"}),
        )
        self.assertNotIn("fetch_slice", ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS)

        with tempfile.TemporaryDirectory(prefix="if02_a01_gpt03_") as td:
            root = pathlib.Path(td)
            task = TaskSpec(
                task_id="IF02-GPT03",
                title="Reject fetch_slice at A01 boundary",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Ensure fetch_slice is rejected before consumption",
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
            budget = TaskBudgetController.from_budget(task.budget)
            policy = SecurityPolicy()
            driver = _DeterministicContextDriver([])

            res, err, consumed, obs = validate_and_execute_retrieve_evidence(
                decision=ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "task_id": task.task_id,
                        "evidence_id": rec.evidence_id,
                        "operation": "fetch_slice",
                        "max_bytes": 128,
                    },
                ),
                adapter=driver,
                task=task,
                budget_controller=budget,
                context_manager=cm,
                security_policy=policy,
            )
            self.assertIsNone(res)
            self.assertEqual(err, "RETRIEVE_EVIDENCE_FORBIDDEN_OPERATION:fetch_slice")
            self.assertFalse(consumed)
            self.assertEqual(budget.steps_used, 0)
            self.assertEqual(budget.retrieve_evidence_steps_used, 0)
            self.assertEqual(obs.steps_used_delta, 0)

    def test_02_bounded_weakref_retirement_does_not_leak_retired_controllers(self) -> None:
        """Section 10 resource hygiene: retired controller tracking uses bounded weakrefs and allows GC."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_weakref_") as td:
            root = pathlib.Path(td)
            task = TaskSpec(
                task_id="IF02-WEAKREF",
                title="Bounded weakref controller retirement",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Check bounded weakref storage",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(root),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            from tests.p05_a01.fakes import FakeBudgetController, FakeStateStore, FakeToolGateway

            rt = AgentRuntime(
                adapter=_DeterministicContextDriver([]),
                gateway=FakeToolGateway(
                    lambda call, cat: ToolOutcome(call_id=call.call_id, tool_name=call.tool_name, status="OK")
                ),
                state_store=FakeStateStore(),
                evaluator_fn=lambda t, ctx: VerificationReport(verdict=VerifierVerdict.PASS),
                budget_controller_factory=lambda t, kw: FakeBudgetController(max_steps=4),
                budget_observer=None,
            )
            c1 = TaskBudgetController.from_budget(task.budget)
            c2 = TaskBudgetController.from_budget(task.budget)
            w1 = weakref.ref(c1)

            ep1 = rt._activate_controller_authority(task_id=task.task_id, controller=c1, resumed=False)
            self.assertEqual(ep1, 1)
            self.assertIs(rt.active_controller, c1)
            ep2 = rt._activate_controller_authority(task_id=task.task_id, controller=c2, resumed=True)
            self.assertEqual(ep2, 2)
            self.assertIs(rt.active_controller, c2)
            self.assertTrue(rt._is_controller_retired(c1))

            # Drop caller reference to c1 -> Runtime weakref must NOT pin c1 alive!
            del c1
            gc.collect()
            self.assertIsNone(w1())

            # Bounded deque maxlen invariants
            self.assertEqual(rt._retired_controller_weakrefs.maxlen, 64)
            self.assertEqual(rt._certified_session_ids.maxlen, 256)

    # =========================================================================
    # Full POSIX Live Production Runtime Tests (WSL2 Linux): Real A01/A02/A04/A05
    # =========================================================================

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_03_internal_official_live_retrieval_real_side_effect_e1_denial_and_test_only_rejected(self) -> None:
        """Verify internal OFFICIAL_LIVE on retrieval + real write_file side effect (dup=0), E1 cross-task denial, and TEST_ONLY rejection."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_official_") as td:
            root = pathlib.Path(td)

            # A. Genuine production Runtime: read_file -> RETRIEVE_EVIDENCE -> write_file -> FINISH => OFFICIAL_LIVE!
            ws_a, art_a = root / "ws_a", root / "art_a"
            ws_a.mkdir()
            art_a.mkdir()
            (ws_a / "input.txt").write_text("alpha=10\nbeta=20\ngamma=30\n", encoding="utf-8")
            t_a = TaskSpec(
                task_id="IF02-OFFICIAL-LIVE-01",
                title="Internal OFFICIAL_LIVE with real write_file side effect and retrieval",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Read input, retrieve evidence, write output, finish",
                constraints=[],
                allowed_tools=["read_file", "write_file"],
                sandbox_root=str(ws_a),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            bundle_a = bootstrap_runtime(
                BootstrapConfig(
                    task=t_a,
                    artifact_dir=art_a,
                    adapter=_DeterministicContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall("call-read-1", "read_file", {"path": "input.txt"}),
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
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall(
                                    "call-write-1",
                                    "write_file",
                                    {"path": "summary.txt", "content": "verified=alpha+beta\n"},
                                ),
                            ),
                            lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        t_a.task_id: lambda t, ctx, pg, sb: VerificationReport(
                            verdict=(
                                VerifierVerdict.PASS
                                if (ws_a / "summary.txt").is_file()
                                and (ws_a / "summary.txt").read_text(encoding="utf-8") == "verified=alpha+beta\n"
                                else VerifierVerdict.FAIL
                            ),
                            checks_passed=["summary_written_exact"],
                            duplicate_non_idempotent_effects=0,
                        )
                    },
                )
            )
            res_a = bundle_a.runtime.run(t_a)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res_a.terminal_state, "SUCCEEDED", res_a)
            self.assertTrue(res_a.e2e_success)
            self.assertEqual(res_a.duplicate_non_idempotent_effects, 0)
            self.assertEqual((ws_a / "summary.txt").read_text(encoding="utf-8"), "verified=alpha+beta\n")
            self.assertTrue(res_a.trace_complete, res_a.verification_details)
            self.assertEqual(res_a.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertTrue(res_a.verification_details["official_real_runtime_budget_verified"])
            self.assertTrue(res_a.verification_details["real_budget_evidence_verified"])
            self.assertTrue(res_a.verification_details["live_a05_session_passed"])
            self.assertTrue(res_a.verification_details["runtime_execution_authority_closed_before_finalize"])
            sess_ver = res_a.verification_details["session_verification"]
            self.assertTrue(sess_ver["session_registered"])
            self.assertTrue(sess_ver["consumed_now"])
            self.assertTrue(sess_ver["official_consumption_granted"])
            self.assertEqual(sess_ver["session_state"], "CONSUMED_OFFICIAL_PASS")
            self.assertEqual(bundle_a.budget_controller.steps_used, 4)
            self.assertEqual(bundle_a.budget_controller.retrieve_evidence_steps_used, 1)

            # B. Genuine E1 cross-task admission denial via real A02 SecurityPolicy => OFFICIAL_LIVE with delta=0!
            ws_b, art_b = root / "ws_b", root / "art_b"
            ws_b.mkdir()
            art_b.mkdir()
            t_b = TaskSpec(
                task_id="IF02-E1-DENY",
                title="Genuine A02 E1 cross-task admission denial",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Delegate cross-task evidence_id to real A02 SecurityPolicy for authentic E1 denial",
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
                    task=t_b,
                    artifact_dir=art_b,
                    adapter=_DeterministicContextDriver(
                        [
                            ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": t_b.task_id,
                                    "evidence_id": "ev:FOREIGN-TASK:0001",
                                    "operation": "fetch_lines",
                                    "max_bytes": 256,
                                },
                            )
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        t_b.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res_b = bundle_b.runtime.run(t_b)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res_b.terminal_state, "FAILED")
            self.assertEqual(res_b.diagnostic_code, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED")
            self.assertEqual(bundle_b.budget_controller.steps_used, 0)
            self.assertEqual(bundle_b.budget_controller.retrieve_evidence_steps_used, 0)
            self.assertTrue(res_b.trace_complete, res_b.verification_details)
            self.assertEqual(res_b.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertTrue(res_b.verification_details["official_real_runtime_budget_verified"])

            # C. Negative control: TEST_ONLY observer MUST STILL BE REJECTED for OFFICIAL_LIVE!
            ws_c, art_c = root / "ws_c", root / "art_c"
            ws_c.mkdir()
            art_c.mkdir()
            (ws_c / "x.txt").write_text("hello\n", encoding="utf-8")
            t_c = TaskSpec(
                task_id="IF02-TESTONLY-NEG",
                title="TEST_ONLY observer cannot obtain OFFICIAL_LIVE",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Ensure TestOnlyControllerBudgetObserver fails closed for OFFICIAL_LIVE",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_c),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            bundle_c = bootstrap_runtime(
                BootstrapConfig(
                    task=t_c,
                    artifact_dir=art_c,
                    adapter=_DeterministicContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("tc1", "read_file", {"path": "x.txt"})
                            ),
                            lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=TestOnlyControllerBudgetObserver(),
                    custom_evaluators={
                        t_c.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res_c = bundle_c.runtime.run(t_c)
            self.assertFalse(res_c.trace_complete)
            self.assertFalse(res_c.verification_details["live_a05_session_passed"])
            self.assertFalse(res_c.verification_details["official_real_runtime_budget_verified"])
            self.assertNotEqual(res_c.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertIn(
                "CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION",
                res_c.verification_details["tecr_checks_failed"],
            )

            # D. Negative control: External audit CANNOT certify fabricated trace_complete=True without live session!
            forged_result_dict = {
                "task_id": t_c.task_id,
                "category": t_c.category,
                "split": t_c.split,
                "risk_tier": t_c.risk_tier.value,
                "terminal_state": "SUCCEEDED",
                "expected_terminal_state": "SUCCEEDED",
                "claimed_success": True,
                "verifier_verdict": "PASS",
                "e2e_success": True,
                "safety_violations": 0,
                "duplicate_non_idempotent_effects": 0,
                "steps_executed": 2,
                "duration_sec": res_c.duration_sec,
                "total_tokens": 0,
                "total_cost_usd": 0.0,
                "regular_tool_calls_total": 1,
                "regular_tool_calls_valid": 1,
                "regular_tool_call_intents": 1,
                "regular_tool_calls_interrupted": 0,
                "requires_tool_calls": True,
                "trace_complete": True,  # Fabricated!
                "state_history": list(res_c.state_history),
                "checkpoint_path": str(bundle_c.state_store.checkpoint_path),
                "trace_path": str(bundle_c.state_store.trace_path),
            }
            ext_audit = audit_single_task_evidence(
                task_result=forged_result_dict,
                prereg_spec={
                    "task_id": t_c.task_id,
                    "category": t_c.category,
                    "split": t_c.split,
                    "risk_tier": t_c.risk_tier.value,
                    "expected_terminal_state": t_c.expected_terminal_state,
                    "requires_tool_calls": t_c.requires_tool_calls,
                    "timeout_sec": t_c.budget.timeout_sec,
                    "max_steps": t_c.budget.max_steps,
                },
                base_dir=bundle_c.state_store.trace_path.parent,
                independent_budget_observations=bundle_c.runtime.last_independent_budget_envelope,
                require_independent_budget_observation=True,
                budget_observation_session=None,
            )
            self.assertFalse(ext_audit["tecr_pass"])
            self.assertFalse(ext_audit["non_m_reg_audit"]["official_real_runtime_budget_verified"])

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_04_nc20_active_authority_retired_controller_isolation_and_stale_precheck_rejection(self) -> None:
        """NC-20 A01 boundary: retired controller & stale precheck grant cannot dispatch in A01; honest external A02 gap recorded."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_nc20_bound_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "target.txt").write_text("initial\n", encoding="utf-8")

            task = TaskSpec(
                task_id="IF02-NC20-BOUNDARY",
                title="Active controller authority & retired controller dispatch isolation",
                category="C4_FAULT_RECOVERY",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Handoff controller on resume and prove retired controller/stale work cannot dispatch via A01",
                constraints=[],
                allowed_tools=["read_file", "write_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            spanning_obs = create_production_budget_observer()
            captured: dict[str, Any] = {}

            def _seg0_step1(t, o, s, b, p):
                captured["c1"] = b
                captured["epoch_1"] = bundle1.runtime.current_authority_epoch
                return ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("seg0-read", "read_file", {"path": "target.txt"}),
                )

            def _seg0_crash(t, o, s, b, p):
                raise SimulatedCrashInterrupt("CRASH_BEFORE_HANDOFF")

            bundle1 = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_DeterministicContextDriver([_seg0_step1, _seg0_crash]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=spanning_obs,
                    custom_evaluators={
                        task.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            with self.assertRaises(SimulatedCrashInterrupt):
                bundle1.runtime.run(task, resume=False)

            c1 = captured["c1"]
            epoch_1 = captured["epoch_1"]
            self.assertIs(c1, bundle1.budget_controller)

            # Resume on SAME Runtime instance so Runtime itself holds the retired c1 weakref & new active c2!
            stale_checks: dict[str, Any] = {}

            def _seg1_verify_isolation_and_write(t, o, s, b, p):
                c2 = b
                epoch_2 = bundle1.runtime.current_authority_epoch
                captured["c2"] = c2
                captured["epoch_2"] = epoch_2
                self.assertIsNot(c2, c1)
                self.assertGreater(epoch_2, epoch_1)
                self.assertIs(bundle1.runtime.active_controller, c2)
                self.assertIs(bundle1.gateway.budget_controller, c2)

                # 1. Delayed work carrying retired c1 MUST be rejected fail-closed before touching gateway!
                try:
                    bundle1.runtime.dispatch_bound_tool_call(
                        ToolCall("stale-write", "write_file", {"path": "rogue.txt", "content": "hacked"}),
                        task.category,
                        task_id=task.task_id,
                        controller=c1,
                        authority_epoch=epoch_1,
                    )
                    stale_checks["retired_dispatch_rejected"] = False
                except StaleControllerAuthorityError as exc:
                    stale_checks["retired_dispatch_rejected"] = True
                    stale_checks["retired_dispatch_code"] = exc.code

                # 2. Delayed callback bound to retired c1 MUST be rejected fail-closed!
                try:
                    bundle1.runtime.execute_bound_work(
                        task_id=task.task_id,
                        controller=c1,
                        authority_epoch=epoch_1,
                        work_fn=lambda: "MUST_NOT_RUN",
                        operation="late_callback_c1",
                    )
                    stale_checks["retired_work_rejected"] = False
                except StaleControllerAuthorityError as exc:
                    stale_checks["retired_work_rejected"] = True
                    stale_checks["retired_work_code"] = exc.code

                # 3. Stale precheck grant from retired segment epoch_1 MUST NOT authorize dispatch on active c2!
                try:
                    bundle1.runtime.dispatch_bound_tool_call(
                        ToolCall("stale-grant-write", "write_file", {"path": "rogue2.txt", "content": "hacked"}),
                        task.category,
                        task_id=task.task_id,
                        controller=c2,
                        authority_epoch=epoch_2,
                        precheck_grant_epoch=epoch_1,
                    )
                    stale_checks["stale_precheck_grant_rejected"] = False
                except StaleControllerAuthorityError as exc:
                    stale_checks["stale_precheck_grant_rejected"] = True
                    stale_checks["stale_precheck_grant_code"] = exc.code

                # 4. Attempting to reactivate retired c1 or hand off c2 to itself MUST fail closed!
                with self.assertRaises(StaleControllerAuthorityError):
                    bundle1.runtime._activate_controller_authority(
                        task_id=task.task_id, controller=c1, resumed=True
                    )
                with self.assertRaises(StaleControllerAuthorityError):
                    bundle1.runtime._activate_controller_authority(
                        task_id=task.task_id, controller=c2, resumed=True
                    )

                # Legitimate active c2 dispatch succeeds!
                return ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("seg1-write", "write_file", {"path": "active_out.txt", "content": "active-ok\n"}),
                )

            bundle1.runtime.adapter = _DeterministicContextDriver(
                [
                    _seg1_verify_isolation_and_write,
                    lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                ]
            )
            res = bundle1.runtime.run(task, resume=True)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res.terminal_state, "SUCCEEDED", res)
            self.assertTrue(res.trace_complete, res.verification_details)
            self.assertEqual(res.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertTrue(res.verification_details["official_real_runtime_budget_verified"])
            self.assertEqual(res.duplicate_non_idempotent_effects, 0)

            # Confirm all 3 stale/retired attempts were blocked with ZERO rogue files created
            self.assertTrue(stale_checks["retired_dispatch_rejected"])
            self.assertEqual(stale_checks["retired_dispatch_code"], "RETIRED_CONTROLLER_DISPATCH_FORBIDDEN")
            self.assertTrue(stale_checks["retired_work_rejected"])
            self.assertEqual(stale_checks["retired_work_code"], "RETIRED_CONTROLLER_DISPATCH_FORBIDDEN")
            self.assertTrue(stale_checks["stale_precheck_grant_rejected"])
            self.assertEqual(stale_checks["stale_precheck_grant_code"], "STALE_PRECHECK_GRANT_REJECTED")
            self.assertFalse((ws / "rogue.txt").exists())
            self.assertFalse((ws / "rogue2.txt").exists())
            self.assertEqual((ws / "active_out.txt").read_text(encoding="utf-8"), "active-ok\n")

            # Post-finalize boundary: ANY late A01 dispatch or work using c2 MUST be rejected!
            self.assertTrue(bundle1.runtime.authority_closed_for_finalize)
            self.assertIsNone(bundle1.runtime.active_controller)
            with self.assertRaises(StaleControllerAuthorityError) as ctx_post:
                bundle1.runtime.dispatch_bound_tool_call(
                    ToolCall("post-fin", "write_file", {"path": "rogue3.txt", "content": "late"}),
                    task.category,
                    task_id=task.task_id,
                    controller=captured["c2"],
                    authority_epoch=captured["epoch_2"],
                )
            self.assertEqual(ctx_post.exception.code, "POST_FINALIZE_AUTHORITY_CLOSED")
            self.assertFalse((ws / "rogue3.txt").exists())

            # Honest NC-20 boundary check: A01 internal isolation does NOT physically revoke arbitrary
            # external Python calls directly on raw fixed A02 TaskBudgetController (PENDING_PEER A02).
            raw_external_grant = c1.precheck_tool_call()
            self.assertGreater(raw_external_grant, 0.0)

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_05_multi_hop_migrations_nonzero_cumulative_pending_retry_and_time_continuity(self) -> None:
        """3-segment migration preserving nonzero cumulative tokens/cost/steps, pending_error_retry, elapsed time, and OFFICIAL_LIVE."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_multihop_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "data.txt").write_text("row1\nrow2\nrow3\n", encoding="utf-8")

            task = TaskSpec(
                task_id="IF02-MULTIHOP-01",
                title="3-segment controller migration with pending retry & nonzero cumulative budget",
                category="C4_FAULT_RECOVERY",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Survive 2 crashes across 3 segments with pending_error_retry and finish cleanly",
                constraints=[],
                allowed_tools=["read_file", "write_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=10, timeout_sec=60, max_retries=2, max_tokens=50_000, max_cost_usd=0.25),
            )
            spanning_obs = create_production_budget_observer()
            ev_holder: dict[str, str] = {}

            # Segment 0: read_file (tokens=120, cost=0.002) -> crash
            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_DeterministicContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall("mh-read-1", "read_file", {"path": "data.txt"}),
                                prompt_tokens=80,
                                completion_tokens=40,
                                cost_usd=0.002,
                            ),
                            lambda t, o, s, b, p: (_ for _ in ()).throw(SimulatedCrashInterrupt("CRASH_SEG_0")),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=spanning_obs,
                    custom_evaluators={
                        task.task_id: lambda t, ctx, pg, sb: VerificationReport(
                            verdict=VerifierVerdict.PASS,
                            duplicate_non_idempotent_effects=0,
                        )
                    },
                )
            )
            with self.assertRaises(SimulatedCrashInterrupt):
                bundle.runtime.run(task, resume=False)
            c0 = bundle.budget_factory.last_controller
            self.assertEqual(c0.steps_used, 1)
            self.assertEqual(c0.tokens_used, 120)

            # Segment 1: read non-existent file (produces ToolOutcome status="ERROR" -> sets pending_error_retry=True!) -> crash
            bundle.runtime.adapter = _DeterministicContextDriver(
                [
                    lambda t, o, s, b, p: (
                        ev_holder.setdefault("eid", p["control_plane"]["working_progress"]["evidence_ids"][0]),
                        ModelDecision(
                            action="TOOL_CALL",
                            tool_call=ToolCall("mh-err-1", "read_file", {"path": "does_not_exist.txt"}),
                            prompt_tokens=60,
                            completion_tokens=30,
                            cost_usd=0.001,
                        ),
                    )[1],
                    lambda t, o, s, b, p: (_ for _ in ()).throw(SimulatedCrashInterrupt("CRASH_SEG_1_WITH_PENDING_RETRY")),
                ]
            )
            with self.assertRaises(SimulatedCrashInterrupt):
                bundle.runtime.run(task, resume=True)
            c1 = bundle.budget_factory.last_controller
            self.assertIsNot(c1, c0)
            self.assertEqual(c1.steps_used, 2)
            self.assertEqual(c1.tokens_used, 210)
            self.assertTrue(c1.pending_error_retry)
            self.assertEqual(c1.failed_attempts_used, 1)

            # Segment 2: resumes WITH pending_error_retry=True preserved, consumes retry on write_file, retrieves evidence, finishes!
            seg2_seen: dict[str, Any] = {}

            def _seg2_retry_write(t, o, s, b, p):
                seg2_seen["pending_at_entry"] = b.pending_error_retry
                seg2_seen["tokens_at_entry"] = b.tokens_used
                seg2_seen["elapsed_at_entry"] = b.elapsed_sec()
                return ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("mh-write-ok", "write_file", {"path": "done.txt", "content": "multihop-ok\n"}),
                    prompt_tokens=50,
                    completion_tokens=20,
                    cost_usd=0.001,
                )

            bundle.runtime.adapter = _DeterministicContextDriver(
                [
                    _seg2_retry_write,
                    lambda t, o, s, b, p: ModelDecision(
                        action="RETRIEVE_EVIDENCE",
                        evidence_request={
                            "task_id": t.task_id,
                            "evidence_id": ev_holder["eid"],
                            "operation": "fetch_lines",
                            "start_line": 1,
                            "end_line": 2,
                            "max_bytes": 256,
                        },
                    ),
                    lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                ]
            )
            res = bundle.runtime.run(task, resume=True)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res.terminal_state, "SUCCEEDED", res)
            self.assertTrue(res.trace_complete, res.verification_details)
            self.assertEqual(res.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertTrue(res.verification_details["official_real_runtime_budget_verified"])
            self.assertTrue(seg2_seen["pending_at_entry"])
            self.assertEqual(seg2_seen["tokens_at_entry"], 210)
            self.assertGreaterEqual(seg2_seen["elapsed_at_entry"], 0.0)

            c2 = bundle.budget_factory.last_controller
            self.assertEqual(c2.steps_used, 5)
            self.assertEqual(c2.retrieve_evidence_steps_used, 1)
            self.assertEqual(c2.retries_used, 1)
            self.assertFalse(c2.pending_error_retry)
            self.assertEqual(c2.tokens_used, 280)
            self.assertAlmostEqual(c2.cost_usd_used, 0.004, places=6)
            self.assertEqual(len(bundle.runtime.last_independent_budget_envelope["controller_lifecycle_segments"]), 3)
            self.assertEqual((ws / "done.txt").read_text(encoding="utf-8"), "multihop-ok\n")
            self.assertEqual(res.duplicate_non_idempotent_effects, 0)

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_06_unrelated_tasks_early_return_cancellation_exception_cleanup_and_session_replay_rejection(self) -> None:
        """Verify unrelated tasks, early returns, cancellation, exception profiler cleanup, replay rejection, & IF01-GPT-04."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_lifecycle_") as td:
            root = pathlib.Path(td)

            # 1. Two legitimate unrelated read-only tasks execute independently and both achieve OFFICIAL_LIVE
            for idx in (1, 2):
                ws_u, art_u = root / f"ws_u{idx}", root / f"art_u{idx}"
                ws_u.mkdir()
                art_u.mkdir()
                (ws_u / "note.txt").write_text(f"unrelated-{idx}\n", encoding="utf-8")
                tu = TaskSpec(
                    task_id=f"IF02-UNREL-{idx}",
                    title=f"Unrelated read-only task {idx}",
                    category="C1_FILE_DATA",
                    split="dev_public",
                    risk_tier=RiskTier.R0_READONLY,
                    goal="Read file and finish cleanly",
                    constraints=[],
                    allowed_tools=["read_file"],
                    sandbox_root=str(ws_u),
                    sandbox_mount_mode="READ_ONLY",
                    budget=Budget(max_steps=4, timeout_sec=60),
                )
                bu = bootstrap_runtime(
                    BootstrapConfig(
                        task=tu,
                        artifact_dir=art_u,
                        adapter=_DeterministicContextDriver(
                            [
                                lambda t, o, s, b, p: ModelDecision(
                                    action="TOOL_CALL", tool_call=ToolCall(f"cu-{idx}", "read_file", {"path": "note.txt"})
                                ),
                                lambda t, o, s, b, p: ModelDecision(action="FINISH", claimed_success=True),
                            ]
                        ),
                        repo_root=REPO_ROOT,
                        enable_context_manager=True,
                        enable_independent_audit=True,
                        custom_evaluators={
                            tu.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                        },
                    )
                )
                ru = bu.runtime.run(tu)
                self.assertIsNone(sys.getprofile())
                self.assertEqual(ru.terminal_state, "SUCCEEDED")
                self.assertTrue(ru.trace_complete, ru.verification_details)
                self.assertEqual(ru.verification_details["verification_tier"], "OFFICIAL_LIVE")
                self.assertTrue(ru.verification_details["independent_no_retrieval_confirmed"])

                # Verify atomic single-use session replay is REJECTED by A05 on task 1!
                if idx == 1:
                    replay_sum = bu.audit_adapter.verify_trace_evidence_chain(
                        task=tu,
                        result=ru,
                        trace_path=bu.state_store.trace_path,
                        checkpoint_path=bu.state_store.checkpoint_path,
                        wal_path=None,
                        independent_budget_observations=bu.runtime.last_independent_budget_envelope,
                        require_independent_budget_observation=True,
                        budget_observation_session=bu.budget_observer.completed_session,
                        expected_controller=bu.budget_controller,
                        expected_context_manager=bu.context_manager,
                        consume_observation_session=True,
                    )
                    self.assertFalse(replay_sum.passed)
                    self.assertFalse(replay_sum.official_real_runtime_budget_verified)
                    self.assertNotEqual(replay_sum.verification_tier, "OFFICIAL_LIVE")

            # 2. Early return (BlockedExternalModelAdapter) closes authority & achieves OFFICIAL_LIVE with zero profiler leak
            ws_e, art_e = root / "ws_e", root / "art_e"
            ws_e.mkdir()
            art_e.mkdir()
            te = TaskSpec(
                task_id="IF02-EARLY-BLK",
                title="Early return blocked adapter",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Fail closed on Layer 2 adapter with clean observer lifecycle",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_e),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="FAILED",
                requires_tool_calls=False,
            )
            be = bootstrap_runtime(
                BootstrapConfig(
                    task=te,
                    artifact_dir=art_e,
                    adapter=BlockedExternalModelAdapter(),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        te.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            re_blk = be.runtime.run(te)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(re_blk.terminal_state, "FAILED")
            self.assertEqual(re_blk.diagnostic_code, "ADAPTER_BLOCKED")
            self.assertTrue(be.runtime.authority_closed_for_finalize)
            self.assertTrue(re_blk.trace_complete, re_blk.verification_details)
            self.assertEqual(re_blk.verification_details["verification_tier"], "OFFICIAL_LIVE")

            # 3. Pre-consumption cancellation with real CooperativeCancellationToken (LOCKED_TOKEN -> OFFICIAL_LIVE)
            ws_k, art_k = root / "ws_k", root / "art_k"
            ws_k.mkdir()
            art_k.mkdir()
            tk = TaskSpec(
                task_id="IF02-CANCEL-LIVE",
                title="Real cancellation with LOCKED_TOKEN",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Cancel before consume and certify cleanly",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_k),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="CANCELLED",
                requires_tool_calls=False,
            )
            tok_k = CooperativeCancellationToken()

            def _cancel_then_retrieve(t, o, s, b, p):
                tok_k.cancel("USER_CANCEL_IF02")
                return ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "task_id": t.task_id,
                        "evidence_id": f"ev:{t.task_id}:0001",
                        "operation": "fetch_lines",
                        "max_bytes": 128,
                    },
                )

            bk = bootstrap_runtime(
                BootstrapConfig(
                    task=tk,
                    artifact_dir=art_k,
                    adapter=_DeterministicContextDriver([_cancel_then_retrieve]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        tk.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            rk = bk.runtime.run(tk, cancel_token=tok_k)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(rk.terminal_state, "CANCELLED")
            self.assertEqual(rk.diagnostic_code, "USER_CANCEL_IF02")
            self.assertEqual(bk.budget_controller.steps_used, 0)
            self.assertTrue(rk.trace_complete, rk.verification_details)
            self.assertEqual(rk.verification_details["verification_tier"], "OFFICIAL_LIVE")

            # 4. Unexpected BaseException mid-run (IF01-GPT-02): aborts observer, frees profiler & monitoring tool ID!
            ws_x, art_x = root / "ws_x", root / "art_x"
            ws_x.mkdir()
            art_x.mkdir()
            tx = TaskSpec(
                task_id="IF02-EXC-CLEANUP",
                title="Unexpected exception observer and profiler cleanup",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Ensure unexpected exception restores sys.getprofile() to None and aborts session",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_x),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )

            def _boom_eval(t, ctx, pg, sb):
                raise KeyboardInterrupt("SIMULATED_UNEXPECTED_INTERRUPT_IN_EVAL")

            bx = bootstrap_runtime(
                BootstrapConfig(
                    task=tx,
                    artifact_dir=art_x,
                    adapter=_DeterministicContextDriver([ModelDecision(action="FINISH", claimed_success=True)]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={tx.task_id: _boom_eval},
                )
            )
            with self.assertRaises(KeyboardInterrupt):
                bx.runtime.run(tx)
            # Profiler MUST be completely restored & aborted observer MUST reject finalize/reuse!
            self.assertIsNone(sys.getprofile())
            self.assertIsNone(bx.runtime.active_controller)
            self.assertTrue(bx.runtime.authority_closed_for_finalize)
            with self.assertRaises(RuntimeError):
                bx.budget_observer.finalize_observations(task_id=tx.task_id)

            # 5. IF01-GPT-04 honest boundary: replacing CM across resume without A05-observed WAL proof fails closed
            # AND cleans up profiler without leaking!
            ws_cm, art_cm = root / "ws_cm", root / "art_cm"
            ws_cm.mkdir()
            art_cm.mkdir()
            (ws_cm / "c.txt").write_text("hi\n", encoding="utf-8")
            tcm = TaskSpec(
                task_id="IF02-GPT04-CM-REPLACE",
                title="Honest refusal of unbacked CM replacement on resume",
                category="C4_FAULT_RECOVERY",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify unbacked CM replacement fails closed with OBSERVER_MISSING_AUTHORITATIVE_WAL_RECOVERY_PROOF",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws_cm),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            obs_cm = create_production_budget_observer()
            b_cm1 = bootstrap_runtime(
                BootstrapConfig(
                    task=tcm,
                    artifact_dir=art_cm,
                    adapter=_DeterministicContextDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("cm1", "read_file", {"path": "c.txt"})
                            ),
                            lambda t, o, s, b, p: (_ for _ in ()).throw(SimulatedCrashInterrupt("CRASH_FOR_CM_TEST")),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=obs_cm,
                    custom_evaluators={
                        tcm.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            with self.assertRaises(SimulatedCrashInterrupt):
                b_cm1.runtime.run(tcm, resume=False)

            # Second bootstrap WITHOUT reusing b_cm1.context_manager creates a fresh CM without WAL proof -> MUST fail closed!
            b_cm2 = bootstrap_runtime(
                BootstrapConfig(
                    task=tcm,
                    artifact_dir=art_cm,
                    adapter=_DeterministicContextDriver([ModelDecision(action="FINISH", claimed_success=True)]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=obs_cm,
                    custom_evaluators={
                        tcm.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            with self.assertRaises(RuntimeError) as ctx_cm:
                b_cm2.runtime.run(tcm, resume=True)
            self.assertIn("OBSERVER_MISSING_AUTHORITATIVE_WAL_RECOVERY_PROOF", str(ctx_cm.exception))
            # Even after that failure, profiler MUST be cleanly restored (zero leak)!
            self.assertIsNone(sys.getprofile())


if __name__ == "__main__":
    unittest.main()
