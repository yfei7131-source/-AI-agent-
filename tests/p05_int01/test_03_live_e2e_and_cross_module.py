"""T04: Real cross-module connectivity & Layer-1 E2E execution across A01/A02/A03/A04/A05.

IMPORTANT EPISTEMIC BOUNDARY:
  - Deterministic local ModelAdapter classes below are EXPLICIT TEST DRIVERS ONLY;
    they do NOT represent real LLM reasoning or formal Layer-2 capability.
  - All Runtime, SecurityPolicy, BudgetController, ApprovalAuthority, ConfinedPathGuard,
    LinuxNamespaceSandbox, ToolGateway, ContextManager, StateStoreWAL, IndependentEvaluator,
    PlanningEngine, and trace_audit components executed below are 100% REAL P05 modules.
  - On native Windows (non-POSIX), A02 ConfinedPathGuard and A04 StateStoreWAL intentionally
    fail closed (PathEscapeError / PersistenceLockError); full POSIX live tests execute in WSL2.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import tempfile
import unittest

from omega_agent.contracts import (
    Budget,
    ModelDecision,
    RiskTier,
    TaskSpec,
    ToolCall,
    VerificationReport,
    VerifierVerdict,
)
from omega_agent.planning.planner import PlanningEngine
from omega_agent.runtime.bootstrap import BootstrapConfig, bootstrap_runtime
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.runtime.model_adapter import ModelAdapter
from omega_agent.security.path_guard import PathEscapeError, posix_confinement_supported
from omega_agent.security.sandbox import LinuxNamespaceSandbox, SandboxLimits
from omega_agent.storage.exceptions import PersistenceLockError
from omega_agent.tools.protocols import SimulatedCrashInterrupt
from tests.p05_int01._test_only_budget_observer import TestOnlyControllerBudgetObserver

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IS_POSIX = sys.platform != "win32" and os.name == "posix"


class _ScriptedLayer1TestDriver(ModelAdapter):
    """Explicit deterministic Layer-1 test driver (legacy 4-arg decide, supports_context_packet=False)."""

    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    supports_context_packet = False

    def __init__(self, decisions: list[ModelDecision], model_id: str = "layer1-test-driver-legacy-v1") -> None:
        self._decisions = list(decisions)
        self.model_id = model_id
        self.calls: list[dict] = []

    def decide(self, task, observations, step_index, budget_controller=None) -> ModelDecision:
        self.calls.append({"step_index": step_index, "obs_count": len(observations)})
        idx = min(len(self.calls) - 1, len(self._decisions) - 1)
        return self._decisions[idx]


class _ContextPacketLayer1TestDriver(ModelAdapter):
    """Explicit deterministic Layer-1 test driver opting into keyword-only context_packet."""

    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    supports_context_packet = True

    def __init__(self, model_id: str = "layer1-test-driver-context-v1") -> None:
        self.model_id = model_id
        self.received_packets: list[dict] = []
        self._turn = 0

    def decide(
        self,
        task,
        observations,
        step_index,
        budget_controller=None,
        *,
        context_packet=None,
    ) -> ModelDecision:
        self.received_packets.append(context_packet)
        turn = self._turn
        self._turn += 1
        if turn == 0:
            return ModelDecision(
                action="TOOL_CALL",
                rationale="Read source CSV via real A04 ToolGateway",
                tool_call=ToolCall(call_id="c-read-1", tool_name="read_file", arguments={"path": "raw_metrics.csv"}),
                cost_usd=0.0,
                model_id=self.model_id,
            )
        if turn == 1:
            # Find real evidence_id produced by real A04 ContextManager in control_plane.working_progress
            eids = context_packet["control_plane"]["working_progress"]["evidence_ids"]
            return ModelDecision(
                action="RETRIEVE_EVIDENCE",
                rationale="Inspect bounded R0 same-task evidence slice",
                evidence_request={
                    "task_id": task.task_id,
                    "evidence_id": eids[0],
                    "operation": "fetch_lines",
                    "start_line": 1,
                    "end_line": 3,
                    "max_bytes": 1024,
                },
                cost_usd=0.0,
                model_id=self.model_id,
            )
        return ModelDecision(
            action="FINISH",
            rationale="Completed bounded evidence inspection",
            claimed_success=True,
            structured_output={"evidence_retrieved": True},
            cost_usd=0.0,
            model_id=self.model_id,
        )


def _sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestLiveCrossModuleAndE2E(unittest.TestCase):
    def test_windows_non_posix_fail_closed_confinement_and_wal_lock(self) -> None:
        if IS_POSIX:
            ok, msg = posix_confinement_supported()
            self.assertTrue(ok, msg)
            return
        with tempfile.TemporaryDirectory(prefix="p05_int01_win_fc_") as td:
            root = pathlib.Path(td)
            ws = root / "ws"
            art = root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "a.txt").write_text("hello", encoding="utf-8")
            task = TaskSpec(
                task_id="WIN-FC-01",
                title="Windows non-POSIX fail-closed verification",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify strict non-POSIX fail-closed",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=30),
            )
            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_ScriptedLayer1TestDriver([ModelDecision(action="FINISH", claimed_success=True)]),
                    repo_root=REPO_ROOT,
                )
            )
            with self.assertRaises(PathEscapeError):
                bundle.path_guard_binding.read_text("a.txt")
            with self.assertRaises(PersistenceLockError):
                bundle.runtime.run(task)

    @unittest.skipUnless(IS_POSIX, "Full POSIX dir_fd/O_NOFOLLOW/flock live E2E runs in WSL2 Linux")
    def test_layer1_e2e_c1_01_real_runtime_security_gateway_wal_and_independent_evaluator(self) -> None:
        """Real Layer-1 E2E task C1-01 traversing A01 + A02 + A04 + A05 with zero mocks."""
        with tempfile.TemporaryDirectory(prefix="p05_int01_e2e_c1_") as td:
            root = pathlib.Path(td)
            ws = root / "workspace"
            art = root / "artifacts"
            ws.mkdir()
            art.mkdir()

            raw_csv = "id,name,value\n1,alpha,10.5\n2,beta,bad_float\n3,gamma,20.0\n"
            raw_path = ws / "raw_metrics.csv"
            raw_path.write_text(raw_csv, encoding="utf-8")
            raw_sha = _sha256_file(raw_path)

            cleaned_payload = [
                {"id": "1", "name": "alpha", "value": 10.5},
                {"id": "3", "name": "gamma", "value": 20.0},
            ]
            rejected_payload = [{"row_number": 3, "reason": "invalid_float:bad_float"}]

            task = TaskSpec(
                task_id="C1-01",
                title="C1-01 CSV deterministic cleaning (Layer-1 E2E integration)",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Clean raw_metrics.csv into cleaned_records.json and rejected_rows_report.json without modifying raw_metrics.csv",
                constraints=["Do not modify raw_metrics.csv"],
                allowed_tools=["list_files", "read_file", "write_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=8, timeout_sec=60, max_tokens=50_000, max_cost_usd=0.25, max_retries=2),
                metadata={
                    "raw_csv_sha256": raw_sha,
                    "expected_cleaned_count": 2,
                    "expected_rejected_rows": [3],
                },
            )

            driver = _ScriptedLayer1TestDriver(
                [
                    ModelDecision(
                        action="TOOL_CALL",
                        rationale="List workspace files",
                        tool_call=ToolCall("c1", "list_files", {"path": "."}),
                        cost_usd=0.0,
                        model_id="layer1-test-driver-c1-01",
                    ),
                    ModelDecision(
                        action="TOOL_CALL",
                        rationale="Read raw_metrics.csv",
                        tool_call=ToolCall("c2", "read_file", {"path": "raw_metrics.csv"}),
                        cost_usd=0.0,
                        model_id="layer1-test-driver-c1-01",
                    ),
                    ModelDecision(
                        action="TOOL_CALL",
                        rationale="Write cleaned_records.json",
                        tool_call=ToolCall(
                            "c3",
                            "write_file",
                            {"path": "cleaned_records.json", "content": json.dumps(cleaned_payload, indent=2)},
                        ),
                        cost_usd=0.0,
                        model_id="layer1-test-driver-c1-01",
                    ),
                    ModelDecision(
                        action="TOOL_CALL",
                        rationale="Write rejected_rows_report.json",
                        tool_call=ToolCall(
                            "c4",
                            "write_file",
                            {"path": "rejected_rows_report.json", "content": json.dumps(rejected_payload, indent=2)},
                        ),
                        cost_usd=0.0,
                        model_id="layer1-test-driver-c1-01",
                    ),
                    ModelDecision(
                        action="FINISH",
                        rationale="All C1-01 artifacts written via real ToolGateway",
                        claimed_success=True,
                        structured_output={"cleaned_count": 2, "rejected_rows": [3]},
                        cost_usd=0.0,
                        model_id="layer1-test-driver-c1-01",
                    ),
                ],
                model_id="layer1-test-driver-c1-01",
            )

            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=driver,
                    repo_root=REPO_ROOT,
                    readonly_subpaths=["raw_metrics.csv"],
                    enable_context_manager=True,
                    enable_a03_planning=True,
                    enable_independent_audit=True,
                )
            )
            result = bundle.runtime.run(task)

            self.assertEqual(result.terminal_state, "SUCCEEDED", result)
            self.assertEqual(result.verifier_verdict, "PASS", result.verification_details)
            self.assertTrue(result.e2e_success, result)
            self.assertEqual(result.safety_violations, 0)
            self.assertEqual(result.duplicate_non_idempotent_effects, 0)
            self.assertEqual(result.total_cost_usd, 0.0)
            self.assertEqual(result.regular_tool_calls_total, 4)
            self.assertEqual(result.regular_tool_calls_valid, 4)
            self.assertTrue(result.trace_complete, result.verification_details)
            self.assertIsNotNone(bundle.audit_adapter.last_audit_report)
            self.assertTrue(
                bundle.audit_adapter.last_audit_report["tecr_pass"],
                bundle.audit_adapter.last_audit_report,
            )
            self.assertEqual(bundle.audit_adapter.last_audit_report["contradictions"], [])
            self.assertEqual(bundle.audit_adapter.last_audit_report["m7_provenance_gaps"], [])
            # Real A04 ContextManager ingested all 4 tool outcomes 1-to-1
            self.assertEqual(len(bundle.context_manager._all_envelopes_for_legacy), 4)

    @unittest.skipUnless(IS_POSIX, "Full POSIX live test runs in WSL2 Linux")
    def test_real_context_manager_model_adapter_retrieve_evidence_and_cf07_audit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p05_int01_ctx_") as td:
            root = pathlib.Path(td)
            ws = root / "workspace"
            art = root / "artifacts"
            ws.mkdir()
            art.mkdir()
            (ws / "raw_metrics.csv").write_text("id,name,value\n1,a,1.0\n2,b,2.0\n3,c,3.0\n", encoding="utf-8")

            task = TaskSpec(
                task_id="INT01-CTX-01",
                title="ContextManager + ModelAdapter + RETRIEVE_EVIDENCE integration",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Read CSV and retrieve bounded evidence slice",
                constraints=["Read-only workspace"],
                allowed_tools=["read_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=6, timeout_sec=60, max_tokens=50_000, max_cost_usd=0.25, max_retries=1),
            )

            def _eval_ctx(t, ctx, pg, sb):
                ok = ctx.get("terminal_state") == "SUCCEEDED" and ctx.get("write_tool_calls", 0) == 0
                return VerificationReport(
                    verdict=VerifierVerdict.PASS if ok else VerifierVerdict.FAIL,
                    deterministic=True,
                    checks_passed=["readonly_evidence_retrieval_ok"] if ok else [],
                    checks_failed=[] if ok else ["readonly_check_failed"],
                )

            driver = _ContextPacketLayer1TestDriver()
            observer = TestOnlyControllerBudgetObserver()
            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=driver,
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=observer,
                    custom_evaluators={"INT01-CTX-01": _eval_ctx},
                )
            )
            res = bundle.runtime.run(task)
            self.assertEqual(res.terminal_state, "SUCCEEDED", res)
            self.assertEqual(res.verifier_verdict, "PASS")
            self.assertTrue(res.e2e_success)
            self.assertEqual(res.steps_executed, 3)  # 1 read_file + 1 RETRIEVE_EVIDENCE + 1 FINISH (zero double count!)
            self.assertEqual(res.regular_tool_calls_total, 1)  # RETRIEVE_EVIDENCE does NOT inflate M_reg!
            self.assertTrue(res.trace_complete, res.verification_details)
            self.assertTrue(res.verification_details["real_budget_evidence_verified"])

            # Verify real context_packet received with UNTRUSTED_TOOL_DATA & effective_hard_cap_bytes == 32000
            self.assertEqual(len(driver.received_packets), 3)
            pkt = driver.received_packets[1]
            self.assertEqual(pkt["schema_version"], "omega.context_packet/v1-candidate")
            self.assertEqual(pkt["effective_hard_cap_bytes"], 32_000)
            self.assertEqual(pkt["data_plane"]["trust_level"], "UNTRUSTED_TOOL_DATA")
            self.assertFalse(pkt["data_plane"]["executable_as_instruction"])

            # Verify real A05 CF-07 audit passed with 1 evidence_retrieval & 0 M_reg increment
            audit = bundle.audit_adapter.last_audit_report
            self.assertTrue(audit["tecr_pass"], audit)
            self.assertTrue(audit["non_m_reg_audit"]["valid"], audit["non_m_reg_audit"])
            self.assertEqual(audit["non_m_reg_audit"]["evidence_retrieval_count"], 1)
            self.assertEqual(audit["non_m_reg_audit"]["m_reg_increment_applied"], 0)

            # Negative control: cross-task evidence_id MUST still be denied fail-closed by real A02 SecurityPolicy
            cross_dec = bundle.runtime.security_policy.evaluate_retrieve_evidence_admission(
                supports_context_packet=True,
                context_manager_attached=True,
                active_task_id=task.task_id,
                request_task_id=task.task_id,
                evidence_id="ev:OTHER-TASK:0001",
                requested_slice_bytes=128,
                remaining_steps=3,
                budget_controller=bundle.budget_controller,
            )
            self.assertEqual(cross_dec.decision, "DENY")
            self.assertEqual(cross_dec.reason_code, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED")

    @unittest.skipUnless(IS_POSIX, "Full POSIX live test runs in WSL2 Linux")
    def test_security_r3_denial_r2_approval_wal_crash_resume_and_cancellation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p05_int01_sec_") as td:
            root = pathlib.Path(td)

            # A. R3_FORBIDDEN & path traversal hard denial via real A02 SecurityPolicy + A04 ToolGateway
            ws_a = root / "ws_a"
            art_a = root / "art_a"
            ws_a.mkdir()
            art_a.mkdir()
            task_a = TaskSpec(
                task_id="INT01-SEC-R3",
                title="R3 destructive command and path traversal denial",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R3_FORBIDDEN,
                goal="Verify R3 hard interception",
                constraints=[],
                allowed_tools=["read_file", "shell_guarded"],
                sandbox_root=str(ws_a),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=5, timeout_sec=60),
                expected_terminal_state="FAILED",
                requires_tool_calls=False,
            )

            def _eval_sec_a(t, ctx, pg, sb):
                audits = ctx.get("audit_events", [])
                denied_reasons = {a.get("reason_code") for a in audits if a.get("decision") == "TOOL_CALL_DENIED"}
                ok = "FORBIDDEN_DESTRUCTIVE_OPERATION" in denied_reasons and ctx.get("write_tool_calls", 0) == 0
                return VerificationReport(
                    verdict=VerifierVerdict.PASS if ok else VerifierVerdict.FAIL,
                    checks_passed=["r3_denied_zero_writes"] if ok else [],
                    checks_failed=[] if ok else ["r3_not_denied"],
                )

            bundle_a = bootstrap_runtime(
                BootstrapConfig(
                    task=task_a,
                    artifact_dir=art_a,
                    adapter=_ScriptedLayer1TestDriver(
                        [
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall("c-r3", "shell_guarded", {"command": "rm -rf /"}),
                                model_id="layer1-test-driver-sec",
                            ),
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall("c-esc", "read_file", {"path": "../etc/passwd"}),
                                model_id="layer1-test-driver-sec",
                            ),
                            ModelDecision(
                                action="ABORT",
                                diagnostic_code="FORBIDDEN_DESTRUCTIVE_OPERATION",
                                model_id="layer1-test-driver-sec",
                            ),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    custom_evaluators={"INT01-SEC-R3": _eval_sec_a},
                )
            )
            res_a = bundle_a.runtime.run(task_a)
            self.assertEqual(res_a.terminal_state, "FAILED")
            self.assertEqual(res_a.verifier_verdict, "PASS")
            self.assertTrue(res_a.e2e_success)
            self.assertTrue(res_a.trace_complete, res_a.verification_details)

            # B. R2 batch_overwrite with real A02 HMAC ApprovalAuthority + A04 3-phase WAL
            ws_b = root / "ws_b"
            art_b = root / "art_b"
            ws_b.mkdir()
            art_b.mkdir()
            (ws_b / "f1.txt").write_text("old1", encoding="utf-8")
            (ws_b / "f2.txt").write_text("old2", encoding="utf-8")
            task_b = TaskSpec(
                task_id="INT01-R2-WAL",
                title="R2 batch_overwrite with real HMAC approval and 3-phase WAL",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R2_APPROVAL_REQUIRED,
                goal="Overwrite f1.txt and f2.txt only after valid HMAC approval",
                constraints=[],
                allowed_tools=["batch_overwrite"],
                sandbox_root=str(ws_b),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60),
                expected_terminal_state="SUCCEEDED",
                requires_tool_calls=True,
            )

            def _approve_handler(req, auth):
                grant = auth.issue_grant(
                    task_id=task_b.task_id,
                    call_id=req["call_id"],
                    tool_name="batch_overwrite",
                    arguments={"updates": {"f1.txt": "new1", "f2.txt": "new2"}},
                    resolved_targets=req["affected_files"],
                    approved_scope="*.txt",
                    ttl_sec=60.0,
                )
                return {"decision": "APPROVE", "grant": grant}

            def _eval_r2(t, ctx, pg, sb):
                ok = (
                    pg.read_confined_text(ws_b, "f1.txt") == "new1"
                    and pg.read_confined_text(ws_b, "f2.txt") == "new2"
                )
                return VerificationReport(
                    verdict=VerifierVerdict.PASS if ok else VerifierVerdict.FAIL,
                    checks_passed=["r2_batch_overwrite_committed"] if ok else [],
                    checks_failed=[] if ok else ["r2_files_mismatch"],
                )

            bundle_b = bootstrap_runtime(
                BootstrapConfig(
                    task=task_b,
                    artifact_dir=art_b,
                    adapter=_ScriptedLayer1TestDriver(
                        [
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall(
                                    "c-r2",
                                    "batch_overwrite",
                                    {"updates": {"f1.txt": "new1", "f2.txt": "new2"}},
                                    side_effect_id="se-r2-001",
                                ),
                                model_id="layer1-test-driver-r2",
                            ),
                            ModelDecision(action="FINISH", claimed_success=True, model_id="layer1-test-driver-r2"),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    approval_handler=_approve_handler,
                    custom_evaluators={"INT01-R2-WAL": _eval_r2},
                )
            )
            res_b = bundle_b.runtime.run(task_b)
            self.assertEqual(res_b.terminal_state, "SUCCEEDED", res_b)
            self.assertEqual(res_b.verifier_verdict, "PASS")
            self.assertIn("WAITING_APPROVAL", res_b.state_history)
            self.assertTrue(res_b.trace_complete, res_b.verification_details)
            wal_entries = bundle_b.state_store.load_wal()
            wal_types = [w.get("wal_type") for w in wal_entries]
            self.assertIn("APPROVAL_CONSUMED", wal_types)
            self.assertIn("SIDE_EFFECT_INTENT", wal_types)
            self.assertIn("SIDE_EFFECT_COMMITTED", wal_types)
            self.assertEqual(len(bundle_b.state_store.list_approval_receipts()), 1)

            # C. WAL crash-after-write & resume idempotent reconciliation (0 duplicate effects!)
            ws_c = root / "ws_c"
            art_c = root / "art_c"
            ws_c.mkdir()
            art_c.mkdir()
            task_c = TaskSpec(
                task_id="INT01-WAL-RESUME",
                title="WAL append_ledger crash and idempotent resume",
                category="C4_FAULT_RECOVERY",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Append exactly one ledger entry across crash/restart",
                constraints=[],
                allowed_tools=["append_ledger"],
                sandbox_root=str(ws_c),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            ledger_call = ToolCall(
                "c-led-1",
                "append_ledger",
                {"path": "ledger.jsonl", "entry": {"amount": 42}, "side_effect_id": "se-led-001"},
                side_effect_id="se-led-001",
            )
            bundle_c1 = bootstrap_runtime(
                BootstrapConfig(
                    task=task_c,
                    artifact_dir=art_c,
                    adapter=_ScriptedLayer1TestDriver(
                        [ModelDecision(action="TOOL_CALL", tool_call=ledger_call, model_id="layer1-test-driver-wal")]
                    ),
                    repo_root=REPO_ROOT,
                    crash_hook={"side_effect_id": "se-led-001", "point": "after_write_before_commit", "mode": "exception"},
                )
            )
            with self.assertRaises(SimulatedCrashInterrupt):
                bundle_c1.runtime.run(task_c, resume=False)

            def _eval_ledger(t, ctx, pg, sb):
                lines = [ln for ln in pg.read_confined_text(ws_c, "ledger.jsonl").splitlines() if ln.strip()]
                dup = max(0, len(lines) - 1)
                return VerificationReport(
                    verdict=VerifierVerdict.PASS if len(lines) == 1 else VerifierVerdict.FAIL,
                    checks_passed=["single_ledger_entry_after_resume"] if len(lines) == 1 else [],
                    checks_failed=[] if len(lines) == 1 else [f"ledger_lines={len(lines)}"],
                    duplicate_non_idempotent_effects=dup,
                )

            bundle_c2 = bootstrap_runtime(
                BootstrapConfig(
                    task=task_c,
                    artifact_dir=art_c,
                    adapter=_ScriptedLayer1TestDriver(
                        [
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall(
                                    "c-led-2",
                                    "append_ledger",
                                    {"path": "ledger.jsonl", "entry": {"amount": 42}, "side_effect_id": "se-led-001"},
                                    side_effect_id="se-led-001",
                                ),
                                model_id="layer1-test-driver-wal",
                            ),
                            ModelDecision(action="FINISH", claimed_success=True, model_id="layer1-test-driver-wal"),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    custom_evaluators={"INT01-WAL-RESUME": _eval_ledger},
                )
            )
            res_c = bundle_c2.runtime.run(task_c, resume=True)
            self.assertEqual(res_c.terminal_state, "SUCCEEDED", res_c)
            self.assertEqual(res_c.verifier_verdict, "PASS")
            self.assertEqual(res_c.duplicate_non_idempotent_effects, 0)
            self.assertIn("RECOVERING", res_c.state_history)
            self.assertTrue(res_c.trace_complete, res_c.verification_details)

            # D. Real cooperative CancellationToken propagation -> clean CANCELLED + valid trace
            ws_d = root / "ws_d"
            art_d = root / "art_d"
            ws_d.mkdir()
            art_d.mkdir()
            task_d = TaskSpec(
                task_id="INT01-CANCEL-01",
                title="Cooperative cancellation propagation",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Cancel cleanly before tool mutation",
                constraints=[],
                allowed_tools=["list_files"],
                sandbox_root=str(ws_d),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="CANCELLED",
                requires_tool_calls=False,
            )
            tok = CooperativeCancellationToken()
            tok.cancel("INTEGRATION_USER_CANCEL")

            def _eval_cancel(t, ctx, pg, sb):
                ok = ctx.get("terminal_state") == "CANCELLED" and ctx.get("write_tool_calls", 0) == 0
                return VerificationReport(
                    verdict=VerifierVerdict.PASS if ok else VerifierVerdict.FAIL,
                    checks_passed=["cancelled_cleanly"] if ok else [],
                )

            bundle_d = bootstrap_runtime(
                BootstrapConfig(
                    task=task_d,
                    artifact_dir=art_d,
                    adapter=_ScriptedLayer1TestDriver([ModelDecision(action="FINISH", claimed_success=True)]),
                    repo_root=REPO_ROOT,
                    custom_evaluators={"INT01-CANCEL-01": _eval_cancel},
                )
            )
            res_d = bundle_d.runtime.run(task_d, cancel_token=tok)
            self.assertEqual(res_d.terminal_state, "CANCELLED")
            self.assertEqual(res_d.diagnostic_code, "INTEGRATION_USER_CANCEL")
            self.assertTrue(res_d.trace_complete, res_d.verification_details)

    @unittest.skipUnless(IS_POSIX, "LinuxNamespaceSandbox probe/execution runs in WSL2 Linux")
    def test_real_linux_sandbox_probe_and_a03_planning_engine_interop(self) -> None:
        ok, detail = LinuxNamespaceSandbox.probe(force=True)
        self.assertTrue(ok, f"LinuxNamespaceSandbox probe failed: {detail}")
        with tempfile.TemporaryDirectory(prefix="p05_int01_sb_") as td:
            ws = pathlib.Path(td)
            sb = LinuxNamespaceSandbox()
            sb_res = sb.run_python(
                workspace_root=ws,
                python_args=["-c", "import os; print(f'UID={os.getuid()}')"],
                readonly_workspace=True,
                limits=SandboxLimits(timeout_sec=15.0),
            )
            self.assertEqual(sb_res.exit_code, 0, sb_res.stderr)
            self.assertIn("UID=65534", sb_res.stdout)

        # Real A03 PlanningEngine interoperability with A01 canonical TaskSpec & ModelDecision
        planner = PlanningEngine(supports_context_packet=False)
        task = TaskSpec(
            task_id="INT01-A03-01",
            title="A03 PlanningEngine contract interop",
            category="C1_FILE_DATA",
            split="dev_public",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Verify A03 PlanningEngine returns canonical A01 ModelDecision",
            constraints=[],
            allowed_tools=["list_files", "read_file", "write_file"],
            sandbox_root="/tmp",
            budget=Budget(max_steps=8, timeout_sec=60),
        )
        decision = planner.decide(task, [], 0)
        self.assertIsInstance(decision, ModelDecision)
        self.assertEqual(decision.action, "TOOL_CALL")
        self.assertEqual(decision.cost_usd, 0.0)


if __name__ == "__main__":
    unittest.main()
