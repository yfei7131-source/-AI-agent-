"""P05-IC01-R1-A01 T04: Original cross-window defect counterexamples & G-R1 convergence status.

Preserves historical pre-fix defect characterizations AND records live behavior on G-R1
(fixed A02@95197d7e, fixed A03@8e651110, G-R1 A04@6e881b21, G-R1 A05@01edd8b8) without
hiding any open cross-window defect (e.g., IC01-GPT-04 on A04/A05 remains explicitly exposed).
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import tempfile
import unittest

from omega_agent import contracts as a01_contracts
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
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.runtime.engine import AgentRuntime, _canonical_sha256 as a01_canonical_sha256
from omega_agent.runtime.integration.adapters import BudgetControllerFactoryAdapter
from omega_agent.runtime.model_adapter import ModelAdapter, invoke_model_adapter
from omega_agent.security.approval import ApprovalAuthority, canonical_sha256 as a02_canonical_sha256
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.path_guard import ConfinedPathGuard
from omega_agent.security.policy import SecurityPolicy
from omega_agent.storage.redaction import canonical_sha256 as a04_canonical_sha256
from omega_agent.storage.state_store import StateStoreWAL
from omega_agent.tools.gateway import ToolGateway
from omega_agent.verification.cross_window_harness import (
    PeerCandidateBundle,
    verify_18_interface_bindings,
)
from omega_agent.verification.trace_audit import canonical_sha256 as a05_canonical_sha256

IS_POSIX = sys.platform != "win32" and os.name == "posix"


class _OneShotDriver(ModelAdapter):
    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    model_id = "defect-repro-driver"
    supports_context_packet = False

    def __init__(self, decisions: list[ModelDecision]) -> None:
        self._decisions = list(decisions)
        self._i = 0

    def decide(self, task, observations, step_index, budget_controller=None) -> ModelDecision:
        d = self._decisions[min(self._i, len(self._decisions) - 1)]
        self._i += 1
        return d


class _ContextOneShotDriver(ModelAdapter):
    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    model_id = "defect-repro-ctx-driver"
    supports_context_packet = True

    def __init__(self) -> None:
        self.packets: list[dict] = []

    def decide(self, task, observations, step_index, budget_controller=None, *, context_packet=None) -> ModelDecision:
        self.packets.append(context_packet)
        return ModelDecision(action="FINISH", claimed_success=True, model_id=self.model_id)


class TestCrossWindowDefectReproducers(unittest.TestCase):
    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL flock in WSL2 Linux")
    def test_int01_def_01_raw_agent_runtime_and_gateway_converged_single_tool_lifecycle(self) -> None:
        """INT01-DEF-01 (A01+A04 converged): Raw AgentRuntime + ToolGateway on same StateStoreWAL emits 1 intent + 1 audit + 1 outcome."""
        with tempfile.TemporaryDirectory(prefix="ic01_def01_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            task = TaskSpec(
                task_id="REPRO-DEF01",
                title="Verify single tool lifecycle on raw StateStoreWAL",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify no duplicate tool trace",
                constraints=[],
                allowed_tools=["list_files"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=30),
            )
            store = StateStoreWAL(art, task.task_id)
            budget = TaskBudgetController.from_budget(task.budget)
            gw = ToolGateway(
                sandbox_root=ws,
                allowed_tools=["list_files"],
                sandbox_mount_mode="READ_ONLY",
                state_store=store,
                path_guard=ConfinedPathGuard(ws),
                task_id=task.task_id,
                security_policy=SecurityPolicy(),
                budget_controller=budget,
                approval_authority=ApprovalAuthority(),
                strict_init=True,
            )
            rt = AgentRuntime(
                adapter=_OneShotDriver(
                    [
                        ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "list_files", {"path": "."})),
                        ModelDecision(action="FINISH", claimed_success=True),
                    ]
                ),
                gateway=gw,
                state_store=store,
                evaluator_fn=lambda t, ctx: VerificationReport(verdict=VerifierVerdict.PASS),
                budget_controller_factory=BudgetControllerFactoryAdapter(initial_controller=budget),
            )
            res = rt.run(task)
            self.assertEqual(res.terminal_state, "SUCCEEDED")
            events = store.read_trace()
            intents = [e for e in events if e.get("event_type") == "tool_call_intent"]
            audits = [e for e in events if e.get("event_type") == "tool_audit"]
            outcomes = [e for e in events if e.get("event_type") == "tool_outcome"]
            self.assertEqual(len(intents), 1)
            self.assertEqual(len(audits), 1)
            self.assertEqual(len(outcomes), 1)

    def test_int01_def_02_raw_context_manager_legacy_mismatch_counterexample_and_a01_direct_fix(self) -> None:
        """INT01-DEF-02: Preserve original legacy-kwarg TypeError counterexample AND prove A01 calls raw A04 ContextManager directly."""
        with tempfile.TemporaryDirectory(prefix="ic01_def02_") as td:
            root = pathlib.Path(td)
            task = TaskSpec(
                task_id="REPRO-DEF02",
                title="Repro legacy mismatch and verify direct A01 call",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify direct ContextManager binding",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(root),
                sandbox_mount_mode="READ_ONLY",
            )
            cm = ContextManager(TaskContract.from_task_spec(task), root / "ev")
            with self.assertRaises(TypeError):
                cm.build_context_packet(task=task, observations=[], step_index=0, hard_cap_bytes=32000)  # type: ignore[call-arg]

            driver = _ContextOneShotDriver()
            budget = TaskBudgetController.from_budget(task.budget)
            dec, meta = invoke_model_adapter(
                adapter=driver,
                task=task,
                observations=[],
                step_index=0,
                budget_controller=budget,
                context_manager=cm,
            )
            self.assertEqual(dec.action, "FINISH")
            self.assertTrue(meta["context_packet_used"])
            self.assertEqual(driver.packets[0]["effective_hard_cap_bytes"], 32_000)

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL flock in WSL2 Linux")
    def test_int01_def_03_raw_store_still_rejects_unregistered_event_while_a01_cancel_persists_cleanly(self) -> None:
        """INT01-DEF-03 (A01 source-fixed): Raw StateStoreWAL rejects 'cancellation_requested', while raw AgentRuntime cancel succeeds via state_transition."""
        with tempfile.TemporaryDirectory(prefix="ic01_def03_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            task = TaskSpec(
                task_id="REPRO-DEF03",
                title="Verify clean cancel persistence on raw StateStoreWAL",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify zero unregistered cancellation_requested event",
                constraints=[],
                allowed_tools=["list_files"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_ONLY",
                expected_terminal_state="CANCELLED",
                requires_tool_calls=False,
            )
            store = StateStoreWAL(art, task.task_id)
            with self.assertRaises(ValueError) as ctx:
                store.append_trace("cancellation_requested", {"reason": "OLD_UNREGISTERED"})
            self.assertIn("UNREGISTERED_TRACE_EVENT_TYPE", str(ctx.exception))

            budget = TaskBudgetController.from_budget(task.budget)
            gw = ToolGateway(
                sandbox_root=ws,
                allowed_tools=["list_files"],
                sandbox_mount_mode="READ_ONLY",
                state_store=store,
                path_guard=ConfinedPathGuard(ws),
                task_id=task.task_id,
                security_policy=SecurityPolicy(),
                budget_controller=budget,
                approval_authority=ApprovalAuthority(),
                strict_init=True,
            )
            rt = AgentRuntime(
                adapter=_OneShotDriver([ModelDecision(action="FINISH", claimed_success=True)]),
                gateway=gw,
                state_store=store,
                evaluator_fn=lambda t, ctx: VerificationReport(verdict=VerifierVerdict.PASS),
                budget_controller_factory=BudgetControllerFactoryAdapter(initial_controller=budget),
            )
            tok = CooperativeCancellationToken()
            tok.cancel("REPRO_CANCEL")
            res = rt.run(task, cancel_token=tok)
            self.assertEqual(res.terminal_state, "CANCELLED")
            self.assertEqual(res.diagnostic_code, "REPRO_CANCEL")
            events = store.read_trace()
            self.assertFalse(any(e.get("event_type") == "cancellation_requested" for e in events))

    def test_int01_def_04_fixed_a02_confined_path_guard_now_accepted_directly_by_a04_gateway(self) -> None:
        """INT01-DEF-04 (converged on G-R1 A02@95197d7e + A04@6e881b21): Raw ConfinedPathGuard accepted directly by ToolGateway."""
        with tempfile.TemporaryDirectory(prefix="repro_def04_") as td:
            root = pathlib.Path(td)
            store = StateStoreWAL(root / "art", "REPRO-DEF04")
            gw = ToolGateway(
                sandbox_root=root,
                allowed_tools=["read_file"],
                sandbox_mount_mode="READ_ONLY",
                state_store=store,
                path_guard=ConfinedPathGuard(root),
                task_id="REPRO-DEF04",
                security_policy=SecurityPolicy(),
                budget_controller=TaskBudgetController(max_steps=4, timeout_sec=30),
                approval_authority=ApprovalAuthority(),
                strict_init=True,
            )
            self.assertIsInstance(gw, ToolGateway)

    def test_int01_def_06_canonical_json_parity_replaces_historical_separator_drift(self) -> None:
        """INT01-DEF-06 (A01 source-fixed): Historical spaced-JSON drift counterexample vs A01==A02==A04==A05."""
        sample = {"path": "a.txt", "n": 1}
        historical_buggy_a01 = hashlib.sha256(
            json.dumps(sample, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        s_a01 = a01_canonical_sha256(sample)
        s_a02 = a02_canonical_sha256(sample)
        s_a04 = a04_canonical_sha256(sample)
        s_a05 = a05_canonical_sha256(sample)
        self.assertNotEqual(historical_buggy_a01, s_a02)
        self.assertEqual(s_a01, s_a02)
        self.assertEqual(s_a02, s_a04)
        self.assertEqual(s_a04, s_a05)

    def test_int01_def_08_g_r1_a05_harness_now_probes_authoritative_wal_methods(self) -> None:
        """INT01-DEF-08 (fixed on G-R1 A05@01edd8b8): Harness now checks record_wal_intent/record_wal_committed."""
        with tempfile.TemporaryDirectory(prefix="repro_def08_") as td:
            store = StateStoreWAL(pathlib.Path(td), "REPRO-DEF08")
            bundle = PeerCandidateBundle(
                interface_objects={
                    "A01.PublicTypesRegistry": a01_contracts,
                    "A04.StateStoreWALContract": store,
                }
            )
            diag = verify_18_interface_bindings(bundle)
            wal_entry = diag["interfaces"]["A04.StateStoreWALContract"]
            self.assertEqual(
                wal_entry["required_runtime_members"],
                ["claim_approval_atomic", "record_wal_intent", "record_wal_committed"],
            )
            self.assertEqual(wal_entry["missing_members"], [])

    def test_int01_def_09_fixed_a02_accepts_canonical_colon_id_and_rejects_legacy_rewritten_id(self) -> None:
        """INT01-DEF-09 / IC01-GPT-01 (fixed A02@95197d7e): Real A02 accepts canonical ev:TEST:0001 and rejects legacy ev_TEST_0001."""
        policy = SecurityPolicy()
        budget = TaskBudgetController(max_steps=4, timeout_sec=60)
        ok_dec = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="TEST",
            request_task_id="TEST",
            evidence_id="ev:TEST:0001",
            requested_slice_bytes=512,
            remaining_steps=3,
            budget_controller=budget,
        )
        self.assertEqual(ok_dec.decision, "ALLOW")

        # IC01-GPT-01 pre-fix counterexample: rewritten underscore ID is rejected by fixed A02!
        bad_dec = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="TEST",
            request_task_id="TEST",
            evidence_id="ev_TEST_0001",
            requested_slice_bytes=512,
            remaining_steps=3,
            budget_controller=budget,
        )
        self.assertEqual(bad_dec.decision, "DENY")
        self.assertEqual(bad_dec.reason_code, "RETRIEVE_EVIDENCE_INVALID_ID")

    def test_int01_def_10_fixed_a04_context_manager_now_passes_active_task_id_and_real_budget(self) -> None:
        """INT01-DEF-10 (converged on G-R1 A02@95197d7e + A04@6e881b21): Raw ContextManager passes active_task_id & budget_controller to real A02 SecurityPolicy."""
        with tempfile.TemporaryDirectory(prefix="repro_def10_") as td:
            root = pathlib.Path(td)
            task = TaskSpec(
                task_id="REPRO-DEF10",
                title="Verify converged ContextManager -> SecurityPolicy",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify converged direct call",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(root),
                sandbox_mount_mode="READ_ONLY",
            )
            cm = ContextManager(TaskContract.from_task_spec(task), root / "ev")
            rec, _ = cm.evidence_store.put_raw(
                step=1, call_id="c1", tool_name="read_file", source_ref="a.txt", payload="line1\nline2\n"
            )
            budget = TaskBudgetController.from_budget(task.budget)
            sl = cm.retrieve_evidence(
                "fetch_lines",
                rec.evidence_id,
                supports_context_packet=True,
                request_task_id=task.task_id,
                budget_controller=budget,
                security_policy=SecurityPolicy(),
                start_line=1,
                end_line=2,
            )
            self.assertEqual(sl.evidence_id, rec.evidence_id)
            self.assertEqual(budget.steps_used, 1)
            self.assertEqual(budget.retrieve_evidence_steps_used, 1)


if __name__ == "__main__":
    unittest.main()
