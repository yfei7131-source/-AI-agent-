"""T05 / P05-IC01-A01 T07: Original INT01 defect counterexamples preserved alongside A01 post-fix convergence proofs.

Governance record:
  - Peer defects in frozen A02/A04/A05 blobs (INT01-DEF-04, DEF-08, DEF-09, DEF-10) remain
    live-reproduced verbatim against untouched peer modules (PENDING_PEER).
  - A01 source-converged defects (INT01-DEF-01, DEF-02, DEF-03, DEF-06) retain their exact
    original pre-fix failure counterexample characterization AND prove that raw unbridged
    A01 AgentRuntime now converges directly onto real A02/A04/A05 modules without bridges.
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
from omega_agent.runtime.integration.adapters import (
    BudgetControllerFactoryAdapter,
    ConfinedPathGuardBinding,
)
from omega_agent.runtime.model_adapter import ModelAdapter, invoke_model_adapter
from omega_agent.security.approval import ApprovalAuthority, canonical_sha256 as a02_canonical_sha256
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.path_guard import ConfinedPathGuard
from omega_agent.security.policy import SecurityPolicy
from omega_agent.storage.redaction import canonical_sha256 as a04_canonical_sha256
from omega_agent.storage.state_store import StateStoreWAL
from omega_agent.tools.gateway import ToolGateway
from omega_agent.tools.protocols import SecurityDependencyMissingError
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
        """INT01-DEF-01 (A01 source-fixed): Raw AgentRuntime + ToolGateway on same StateStoreWAL now emits 1 intent + 1 audit + 1 outcome (previously 2+2)."""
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
                path_guard=ConfinedPathGuardBinding(ws),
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
                state_store=store,  # Raw StateStoreWAL directly wired (zero bridge!)
                evaluator_fn=lambda t, ctx: VerificationReport(verdict=VerifierVerdict.PASS),
                budget_controller_factory=BudgetControllerFactoryAdapter(initial_controller=budget),
            )
            res = rt.run(task)
            self.assertEqual(res.terminal_state, "SUCCEEDED")
            events = store.read_trace()
            intents = [e for e in events if e.get("event_type") == "tool_call_intent"]
            audits = [e for e in events if e.get("event_type") == "tool_audit"]
            outcomes = [e for e in events if e.get("event_type") == "tool_outcome"]
            # Post-fix: exactly 1 intent, 1 audit, 1 outcome produced solely by A04 ToolGateway
            self.assertEqual(len(intents), 1)
            self.assertEqual(len(audits), 1)
            self.assertEqual(len(outcomes), 1)
            self.assertEqual(res.regular_tool_calls_total, 1)
            self.assertEqual(res.regular_tool_call_intents, 1)

    def test_int01_def_02_raw_context_manager_legacy_mismatch_counterexample_and_a01_direct_fix(self) -> None:
        """INT01-DEF-02: Preserve original legacy-kwarg TypeError counterexample AND prove A01 now calls raw A04 ContextManager directly."""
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
            # Original pre-IC01 A01 call shape still raises TypeError on raw A04 ContextManager:
            with self.assertRaises(TypeError):
                cm.build_context_packet(task=task, observations=[], step_index=0, hard_cap_bytes=32000)  # type: ignore[call-arg]

            # Post-IC01 A01 invoke_model_adapter directly binds to raw A04 ContextManager without any adapter:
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
        """INT01-DEF-03 (A01 source-fixed): Raw StateStoreWAL still rejects 'cancellation_requested', while raw AgentRuntime cancel succeeds cleanly via state_transition."""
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
            # Original counterexample invariant: raw StateStoreWAL strictly rejects unregistered event type
            with self.assertRaises(ValueError) as ctx:
                store.append_trace("cancellation_requested", {"reason": "OLD_UNREGISTERED"})
            self.assertIn("UNREGISTERED_TRACE_EVENT_TYPE", str(ctx.exception))

            budget = TaskBudgetController.from_budget(task.budget)
            gw = ToolGateway(
                sandbox_root=ws,
                allowed_tools=["list_files"],
                sandbox_mount_mode="READ_ONLY",
                state_store=store,
                path_guard=ConfinedPathGuardBinding(ws),
                task_id=task.task_id,
                security_policy=SecurityPolicy(),
                budget_controller=budget,
                approval_authority=ApprovalAuthority(),
                strict_init=True,
            )
            rt = AgentRuntime(
                adapter=_OneShotDriver([ModelDecision(action="FINISH", claimed_success=True)]),
                gateway=gw,
                state_store=store,  # Raw StateStoreWAL directly wired (zero bridge!)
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
            cancel_trans = [
                e["data"]
                for e in events
                if e.get("event_type") == "state_transition" and e.get("data", {}).get("state") == "CANCELLED"
            ]
            self.assertEqual(len(cancel_trans), 1)
            self.assertEqual(cancel_trans[0]["cancellation_reason"], "REPRO_CANCEL")
            self.assertIn("phase", cancel_trans[0])

    def test_repro_int01_def_04_raw_confined_path_guard_instance_rejected_by_a04_gateway(self) -> None:
        """INT01-DEF-04 (PENDING_PEER A02+A04): Raw ConfinedPathGuard instance uses read_bytes/write_text vs *_confined_*."""
        with tempfile.TemporaryDirectory(prefix="repro_def04_") as td:
            root = pathlib.Path(td)
            store = StateStoreWAL(root / "art", "REPRO-DEF04")
            with self.assertRaises(SecurityDependencyMissingError):
                ToolGateway(
                    sandbox_root=root,
                    allowed_tools=["read_file"],
                    sandbox_mount_mode="READ_ONLY",
                    state_store=store,
                    path_guard=ConfinedPathGuard(root),  # type: ignore[arg-type]
                    task_id="REPRO-DEF04",
                    security_policy=SecurityPolicy(),
                    budget_controller=TaskBudgetController(max_steps=4, timeout_sec=30),
                    approval_authority=ApprovalAuthority(),
                    strict_init=True,
                )

    def test_int01_def_06_canonical_json_parity_replaces_historical_separator_drift(self) -> None:
        """INT01-DEF-06 (A01 source-fixed): Preserve historical spaced-JSON drift counterexample AND prove A01==A02==A04==A05."""
        sample = {"path": "a.txt", "n": 1}
        historical_buggy_a01 = hashlib.sha256(
            json.dumps(sample, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        s_a01 = a01_canonical_sha256(sample)
        s_a02 = a02_canonical_sha256(sample)
        s_a04 = a04_canonical_sha256(sample)
        s_a05 = a05_canonical_sha256(sample)
        # Historical pre-IC01 algorithm drifted from A02/A04/A05:
        self.assertNotEqual(historical_buggy_a01, s_a02)
        # Post-IC01 A01 matches A02/A04/A05 bit-for-bit:
        self.assertEqual(s_a01, s_a02)
        self.assertEqual(s_a02, s_a04)
        self.assertEqual(s_a04, s_a05)

    def test_repro_int01_def_08_pre_remediation_a05_harness_wal_probe_mismatch_diagnostic_only(self) -> None:
        """INT01-DEF-08 (PENDING_PEER A05@5f4a0899 diagnostic ONLY): Old harness probes misnamed WAL methods."""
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
            self.assertEqual(wal_entry["execution_status"], "EXECUTED_FAIL")
            self.assertEqual(
                wal_entry["missing_members"],
                ["record_side_effect_intent", "record_side_effect_committed"],
            )

    def test_repro_int01_def_09_a02_evidence_id_regex_rejects_a04_colon_namespace_format(self) -> None:
        """INT01-DEF-09 (PENDING_PEER A02+A04): A04 TaskEvidenceStore produces 'ev:<task_id>:0001' rejected by A02 regex."""
        policy = SecurityPolicy()
        dec = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-CTX-01",
            request_task_id="T-CTX-01",
            evidence_id="ev:T-CTX-01:0001",
            requested_slice_bytes=512,
            remaining_steps=3,
        )
        self.assertEqual(dec.decision, "DENY")
        self.assertEqual(dec.reason_code, "RETRIEVE_EVIDENCE_INVALID_ID")

    def test_repro_int01_def_10_a04_context_manager_omits_active_task_id_calling_a02_policy(self) -> None:
        """INT01-DEF-10 (PENDING_PEER A04+A02): Raw A04 ContextManager.retrieve_evidence omits active_task_id kwarg."""
        with tempfile.TemporaryDirectory(prefix="repro_def10_") as td:
            root = pathlib.Path(td)
            task = TaskSpec(
                task_id="REPRO-DEF10",
                title="Repro missing active_task_id",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Repro",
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
            with self.assertRaises(TypeError) as ctx:
                cm.retrieve_evidence(
                    "fetch_lines",
                    rec.evidence_id,
                    supports_context_packet=True,
                    request_task_id=task.task_id,
                    budget_controller=budget,
                    security_policy=SecurityPolicy(),
                    start_line=1,
                    end_line=2,
                )
            self.assertIn("active_task_id", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
