"""T05: Minimal reproducible proofs of real cross-window defects found in the 83 frozen candidate blobs.

Per P05-INT01-A01 governance rules, the 83 imported candidate blobs are NEVER modified.
This module proves every recorded cross-window defect with a live minimal counterexample
so central GPT review and responsible peer windows receive exact reproducible evidence.
"""

from __future__ import annotations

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
from omega_agent.runtime.model_adapter import ModelAdapter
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


class TestCrossWindowDefectReproducers(unittest.TestCase):
    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL flock in WSL2 Linux")
    def test_repro_int01_def_01_raw_double_tool_trace_emission(self) -> None:
        """INT01-DEF-01 (A01+A04): Raw AgentRuntime + ToolGateway on same StateStoreWAL emits duplicate tool events."""
        with tempfile.TemporaryDirectory(prefix="repro_def01_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            task = TaskSpec(
                task_id="REPRO-DEF01",
                title="Repro duplicate tool trace",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Repro",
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
                state_store=store,
                evaluator_fn=lambda t, ctx: VerificationReport(verdict=VerifierVerdict.PASS),
                budget_controller_factory=BudgetControllerFactoryAdapter(initial_controller=budget),
            )
            rt.run(task)
            events = store.read_trace()
            intents = [e for e in events if e.get("event_type") == "tool_call_intent"]
            outcomes = [e for e in events if e.get("event_type") == "tool_outcome"]
            # Proves raw unbridged connection produces 2 intents + 2 outcomes for 1 tool call
            self.assertEqual(len(intents), 2)
            self.assertEqual(len(outcomes), 2)

    def test_repro_int01_def_02_context_manager_build_packet_signature_mismatch(self) -> None:
        """INT01-DEF-02 (A01+A04): Raw A04 ContextManager.build_context_packet rejects A01 kwargs."""
        with tempfile.TemporaryDirectory(prefix="repro_def02_") as td:
            root = pathlib.Path(td)
            task = TaskSpec(
                task_id="REPRO-DEF02",
                title="Repro ContextManager signature",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Repro",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(root),
                sandbox_mount_mode="READ_ONLY",
            )
            cm = ContextManager(TaskContract.from_task_spec(task), root / "ev")
            with self.assertRaises(TypeError):
                cm.build_context_packet(task=task, observations=[], step_index=0, hard_cap_bytes=32000)  # type: ignore[call-arg]

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL flock in WSL2 Linux")
    def test_repro_int01_def_03_unregistered_cancellation_requested_event_crashes_raw_store(self) -> None:
        """INT01-DEF-03 (A01+A04+A05): Raw AgentRuntime cancellation emits unregistered 'cancellation_requested'."""
        with tempfile.TemporaryDirectory(prefix="repro_def03_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            task = TaskSpec(
                task_id="REPRO-DEF03",
                title="Repro cancel event crash",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Repro",
                constraints=[],
                allowed_tools=["list_files"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_ONLY",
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
                adapter=_OneShotDriver([ModelDecision(action="FINISH", claimed_success=True)]),
                gateway=gw,
                state_store=store,
                evaluator_fn=lambda t, ctx: VerificationReport(verdict=VerifierVerdict.PASS),
                budget_controller_factory=BudgetControllerFactoryAdapter(initial_controller=budget),
            )
            tok = CooperativeCancellationToken()
            tok.cancel("REPRO_CANCEL")
            with self.assertRaises(ValueError) as ctx:
                rt.run(task, cancel_token=tok)
            self.assertIn("UNREGISTERED_TRACE_EVENT_TYPE", str(ctx.exception))
            self.assertIn("cancellation_requested", str(ctx.exception))

    def test_repro_int01_def_04_raw_confined_path_guard_instance_rejected_by_a04_gateway(self) -> None:
        """INT01-DEF-04 (A02+A04): Raw ConfinedPathGuard instance uses read_bytes/write_text vs *_confined_*."""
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

    def test_repro_int01_def_06_canonical_json_separator_drift_a01_vs_a02_a04_a05(self) -> None:
        """INT01-DEF-06 (A01): A01 _canonical_sha256 uses default spaces while A02/A04/A05 use compact (',', ':')."""
        sample = {"path": "a.txt", "n": 1}
        s_a01 = a01_canonical_sha256(sample)
        s_a02 = a02_canonical_sha256(sample)
        s_a04 = a04_canonical_sha256(sample)
        s_a05 = a05_canonical_sha256(sample)
        self.assertEqual(s_a02, s_a04)
        self.assertEqual(s_a04, s_a05)
        self.assertNotEqual(s_a01, s_a04)

    def test_repro_int01_def_08_pre_remediation_a05_harness_wal_probe_mismatch_diagnostic_only(self) -> None:
        """INT01-DEF-08 (A05@5f4a0899 diagnostic ONLY): Old harness probes misnamed WAL methods."""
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
        """INT01-DEF-09 (A02+A04): A04 TaskEvidenceStore produces 'ev:<task_id>:0001' rejected by A02 regex."""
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
        """INT01-DEF-10 (A04+A02): Raw A04 ContextManager.retrieve_evidence omits active_task_id kwarg."""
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
