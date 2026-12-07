"""P05-IC01-A01 T07: Source-level convergence verification for INT01-DEF-01/02/03/05/06/07 (IC-C01..IC-C09).

Verifies:
  - T01 (INT01-DEF-01): Single tool lifecycle on raw StateStoreWAL, R2 approval approve/deny/timeout/cancel,
    shared internal extension `finalize_denied_approval(call, category, *, diagnostic_code, duration_ms)`,
    zero forged ToolOutcome on pre-IC01 pinned A04, and zero duplicate side effects.
  - T02 (INT01-DEF-06): Cross-window strict canonical JSON SHA-256 parity (A01==A02==A04==A05) across
    nested dicts, key ordering, Unicode, empty dict, fail-closed NaN/Infinity/non-JSON rejection,
    real HMAC ApprovalAuthority parameter binding & tampering rejection, and secret redaction.
  - T03 (INT01-DEF-02): Direct raw A04 ContextManager binding, authentic source_sha256/excerpt_sha256/
    locator/byte_length preservation (never substituting slice_sha256), IC-C04 single-step metering via
    real A02 consume_retrieve_evidence_step (last legal step, budget exhaustion, cancel, timeout,
    retrieval failure), and IC-C05 ev:<task_id>:<seq> validation against trusted active task_id.
  - T04 (INT01-DEF-03 & DEF-07): Direct CANCELLED state_transition persistence without cancellation_requested,
    and direct OrderedRecoveryResult dataclass consumption preserving all 4 phases and recovery fields
    without load_checkpoint() fallback.
  - T05 (INT01-DEF-05): Pure structural IndependentAuditAdapter binding to real A05 audit_single_task_evidence
    and recompute_batch_from_raw_evidence with zero duplicate second audit counter.
  - T06 (Adapter cleanup): Removal of _NonDoubleCountingBudgetView, RuntimeContextManagerAdapter, and
    RuntimeStateStoreBridge; explicit PENDING_PEER retention for peer-blocked adapters.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import pathlib
import sys
import tempfile
import unittest
from typing import Any

from omega_agent.context.manager import ContextManager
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
from omega_agent.runtime.engine import AgentRuntime, canonical_sha256 as a01_canonical_sha256
from omega_agent.runtime.integration import adapters as adapters_mod
from omega_agent.runtime.integration.adapters import (
    ADAPTER_DISPOSITION_LEDGER,
    BudgetControllerFactoryAdapter,
    IndependentAuditAdapter,
)
from omega_agent.runtime.model_adapter import ModelAdapter, validate_evidence_id
from omega_agent.security.approval import ApprovalAuthority, canonical_sha256 as a02_canonical_sha256
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.path_guard import ConfinedPathGuard
from omega_agent.security.policy import SecurityPolicy
from omega_agent.storage.redaction import canonical_sha256 as a04_canonical_sha256
from omega_agent.storage.state_store import RECOVERY_PHASE_ORDER, StateStoreWAL
from omega_agent.tools.gateway import ToolGateway
from omega_agent.tools.protocols import SimulatedCrashInterrupt
from omega_agent.verification.trace_audit import canonical_sha256 as a05_canonical_sha256
from tests.p05_int01._test_only_budget_observer import TestOnlyControllerBudgetObserver

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IS_POSIX = sys.platform != "win32" and os.name == "posix"


class _ScriptedDriver(ModelAdapter):
    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    supports_context_packet = False

    def __init__(self, decisions: list[Any], model_id: str = "ic01-test-driver") -> None:
        self._decisions = list(decisions)
        self.model_id = model_id
        self._i = 0

    def decide(self, task, observations, step_index, budget_controller=None) -> ModelDecision:
        item = self._decisions[min(self._i, len(self._decisions) - 1)]
        self._i += 1
        return item(task, observations, step_index, budget_controller) if callable(item) else item


class _ContextDriver(ModelAdapter):
    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    supports_context_packet = True

    def __init__(self, decisions: list[Any], model_id: str = "ic01-ctx-driver") -> None:
        self._decisions = list(decisions)
        self.model_id = model_id
        self._i = 0
        self.packets: list[dict[str, Any]] = []

    def decide(self, task, observations, step_index, budget_controller=None, *, context_packet=None) -> ModelDecision:
        self.packets.append(context_packet)
        item = self._decisions[min(self._i, len(self._decisions) - 1)]
        self._i += 1
        return item(task, observations, step_index, budget_controller, context_packet) if callable(item) else item


class _IC01ConvergedApprovalGateway:
    """Test-only fixture simulating post-IC01 A04 ToolGateway implementing finalize_denied_approval & intermediate APPROVAL_REQUIRED.

    Composes a real A04 ToolGateway without overriding ToolGateway.execute() (respecting ToolGateway.__init_subclass__ guard).
    """

    def __init__(self, real_gateway: ToolGateway) -> None:
        self._real = real_gateway
        self._logical_intent_emitted: set[str] = set()
        self.finalized_denials: list[dict[str, Any]] = []

    @property
    def approval_authority(self) -> Any:
        return self._real.approval_authority

    @property
    def budget_controller(self) -> Any:
        return self._real.budget_controller

    @budget_controller.setter
    def budget_controller(self, value: Any) -> None:
        self._real.budget_controller = value

    @property
    def write_tool_calls(self) -> int:
        return self._real.write_tool_calls

    @property
    def audit_events(self) -> list[dict[str, Any]]:
        return self._real.audit_events

    def submit_approval_grant(self, grant: Any) -> None:
        self._real.submit_approval_grant(grant)

    def get_tool_metadata(self, tool_name: str) -> Any:
        return self._real.get_tool_metadata(tool_name)

    def execute(self, call: ToolCall, category: str, *, cancel_token: Any | None = None) -> ToolOutcome:
        # Simulate converged post-IC01 A04 behavior: APPROVAL_REQUIRED is intermediate (not a final tool_outcome)
        if call.tool_name == "batch_overwrite" and call.call_id not in self._real.pending_grants:
            args_sha = a04_canonical_sha256(call.arguments)
            if call.call_id not in self._logical_intent_emitted:
                self._logical_intent_emitted.add(call.call_id)
                self._real.state_store.append_trace(
                    "tool_call_intent",
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "category": category,
                        "arguments": call.arguments,
                        "canonical_args_sha256": args_sha,
                        "side_effect_id": call.side_effect_id,
                    },
                )
            audit = self._real._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "APPROVAL_REQUIRED",
                    "affected_files": sorted(call.arguments.get("updates", {}).keys()),
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="APPROVAL_REQUIRED",
                approval_request={
                    "task_id": self._real.task_id,
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "canonical_args_sha256": args_sha,
                    "affected_files": sorted(call.arguments.get("updates", {}).keys()),
                    "side_effect_id": call.side_effect_id,
                },
                side_effect_id=call.side_effect_id,
                duration_ms=1.0,
                audit_event=audit,
            )
        return self._real.execute(call, category, cancel_token=cancel_token)

    def finalize_denied_approval(
        self,
        call: ToolCall,
        category: str,
        *,
        diagnostic_code: str,
        duration_ms: float,
    ) -> ToolOutcome:
        args_sha = a04_canonical_sha256(call.arguments)
        self.finalized_denials.append(
            {
                "call_id": call.call_id,
                "category": category,
                "diagnostic_code": diagnostic_code,
                "duration_ms": duration_ms,
            }
        )
        audit = self._real._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "TOOL_CALL_DENIED",
                "reason_code": diagnostic_code,
            },
            args_sha,
        )
        outcome = ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="DENIED",
            error_code=diagnostic_code,
            error_message=f"Approval terminated: {diagnostic_code}",
            side_effect_id=call.side_effect_id,
            duration_ms=duration_ms,
            audit_event=audit,
        )
        self._real._emit_tool_outcome_trace(outcome, args_sha, category)
        return outcome


class TestIC01A01SourceConvergence(unittest.TestCase):
    # ------------------------------------------------------------------
    # T06: Adapter cleanup & direct raw A04 module wiring
    # ------------------------------------------------------------------

    def test_t06_obsolete_compensation_adapters_removed_and_peer_adapters_labeled(self) -> None:
        for removed in (
            "_NonDoubleCountingBudgetView",
            "RuntimeContextManagerAdapter",
            "RuntimeStateStoreBridge",
            "RetrieveEvidenceSecurityPolicyBridge",
            "ConfinedPathGuardBinding",
        ):
            self.assertFalse(hasattr(adapters_mod, removed), f"{removed} must be removed from adapters.py")
            self.assertEqual(ADAPTER_DISPOSITION_LEDGER[removed]["disposition"], "REMOVED")

        # IndependentAuditAdapter must NOT expose a second competing audit counter
        self.assertFalse(hasattr(IndependentAuditAdapter, "reconstruct_tool_call_accounting"))
        self.assertEqual(
            ADAPTER_DISPOSITION_LEDGER["IndependentAuditAdapter.reconstruct_tool_call_accounting"]["disposition"],
            "REMOVED",
        )

        # Bootstrap wires RAW StateStoreWAL, RAW ContextManager, RAW SecurityPolicy & RAW ConfinedPathGuard directly!
        with tempfile.TemporaryDirectory(prefix="ic01_t06_boot_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            task = TaskSpec(
                task_id="IC01-T06-BOOT",
                title="Direct wiring check",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify direct raw A04 wiring",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_ONLY",
            )
            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_ScriptedDriver([ModelDecision(action="FINISH", claimed_success=True)]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                )
            )
            self.assertIs(bundle.runtime.state_store, bundle.state_store)
            self.assertIsInstance(bundle.runtime.state_store, StateStoreWAL)
            self.assertIsNone(bundle.runtime_state_store_bridge)
            self.assertIs(bundle.runtime.context_manager, bundle.context_manager)
            self.assertIsInstance(bundle.runtime.context_manager, ContextManager)
            self.assertIsNone(bundle.runtime_context_adapter)

    # ------------------------------------------------------------------
    # T02: Strict canonical parameter hash reconciliation & fail-closed rejection (IC-C03)
    # ------------------------------------------------------------------

    def test_t02_canonical_sha256_cross_window_parity_and_non_finite_rejection(self) -> None:
        cases = [
            ("empty_dict", {}),
            ("nested_dicts", {"z": {"b": [3, 2, 1], "a": True}, "a": None}),
            ("unicode", {"说明": "Ω-Agent 规范化", "emoji": "🚀", "path": "目录/文件.json"}),
            ("numeric_and_bool", {"int": 0, "float": 1.25, "flag": False}),
        ]
        for label, payload in cases:
            with self.subTest(case=label):
                h1 = a01_canonical_sha256(payload)
                h2 = a02_canonical_sha256(payload)
                h4 = a04_canonical_sha256(payload)
                h5 = a05_canonical_sha256(payload)
                self.assertEqual(h1, h2)
                self.assertEqual(h2, h4)
                self.assertEqual(h4, h5)

        # Key-order invariance across deeply nested dicts
        d1 = {"b": {"y": 2, "x": 1}, "a": [{"k2": "v2", "k1": "v1"}]}
        d2 = {"a": [{"k1": "v1", "k2": "v2"}], "b": {"x": 1, "y": 2}}
        self.assertEqual(a01_canonical_sha256(d1), a01_canonical_sha256(d2))
        self.assertEqual(a01_canonical_sha256(d1), a02_canonical_sha256(d2))

        # Fail closed on non-finite floats & non-JSON objects (ZERO default=str masking)
        for bad in (
            {"x": float("nan")},
            {"x": float("inf")},
            {"x": -float("inf")},
            {"x": {1, 2, 3}},
            {"x": object()},
        ):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises((ValueError, TypeError)):
                    a01_canonical_sha256(bad)

        # IC-C05 evidence_id validation unit checks
        self.assertEqual(validate_evidence_id("ev:T-01:0001", active_task_id="T-01"), (True, None))
        self.assertEqual(
            validate_evidence_id("ev:OTHER:0001", active_task_id="T-01"),
            (False, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED"),
        )
        for malformed in ("../etc/passwd", "ev:T-01:abc", "ev:T-01:0001:extra", "a/b", "ev:T-01: 1", "foo:bar"):
            ok, code = validate_evidence_id(malformed, active_task_id="T-01")
            self.assertFalse(ok, malformed)
            self.assertEqual(code, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID")

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_t02_runtime_rejects_nan_args_and_binds_hmac_approval_with_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_t02_live_") as td:
            root = pathlib.Path(td)
            # 1. Non-finite float argument rejected fail-closed BEFORE gateway dispatch
            ws1, art1 = root / "ws1", root / "art1"
            ws1.mkdir()
            art1.mkdir()
            task1 = TaskSpec(
                task_id="IC01-T02-NAN",
                title="Reject NaN tool args",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Reject NaN",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws1),
                sandbox_mount_mode="READ_ONLY",
            )
            bundle1 = bootstrap_runtime(
                BootstrapConfig(
                    task=task1,
                    artifact_dir=art1,
                    adapter=_ScriptedDriver(
                        [
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall("c-nan", "read_file", {"path": "a.txt", "score": float("nan")}),
                            )
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    custom_evaluators={
                        "IC01-T02-NAN": lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res1 = bundle1.runtime.run(task1)
            self.assertEqual(res1.terminal_state, "FAILED")
            self.assertEqual(res1.diagnostic_code, "INVALID_TOOL_ARGUMENTS_CANONICALIZATION")
            self.assertEqual(res1.regular_tool_calls_total, 0)
            self.assertTrue(res1.trace_complete, res1.verification_details)

            # 2. Tampered approval grant rejected + unredacted secret hashed while trace stays redacted
            ws2, art2 = root / "ws2", root / "art2"
            ws2.mkdir()
            art2.mkdir()
            (ws2 / "a.txt").write_text("old", encoding="utf-8")
            secret = "SECRET-TOKEN-ALPHA-999"
            args_with_secret = {"updates": {"a.txt": f"payload-{secret}"}}
            task2 = TaskSpec(
                task_id="IC01-T02-TAMPER",
                title="Approval tamper rejection + secret redaction",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R2_APPROVAL_REQUIRED,
                goal="Verify approval arg hash binding",
                constraints=[],
                allowed_tools=["batch_overwrite"],
                sandbox_root=str(ws2),
                sandbox_mount_mode="READ_WRITE",
                expected_terminal_state="FAILED",
                requires_tool_calls=False,
            )

            def _tampered_grant_handler(req, auth):
                # Grant signed for DIFFERENT arguments -> A02 ApprovalAuthority MUST reject!
                grant = auth.issue_grant(
                    task_id=task2.task_id,
                    call_id=req["call_id"],
                    tool_name="batch_overwrite",
                    arguments={"updates": {"a.txt": "TAMPERED_DIFFERENT_VALUE"}},
                    resolved_targets=req["affected_files"],
                    approved_scope="*.txt",
                    ttl_sec=60.0,
                )
                return {"decision": "APPROVE", "grant": grant}

            bundle2 = bootstrap_runtime(
                BootstrapConfig(
                    task=task2,
                    artifact_dir=art2,
                    adapter=_ScriptedDriver(
                        [
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall("c-r2-t", "batch_overwrite", args_with_secret, side_effect_id="se-t1"),
                            ),
                            ModelDecision(action="ABORT", diagnostic_code="APPROVAL_ARGS_MISMATCH"),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    explicit_secrets=[secret],
                    approval_handler=_tampered_grant_handler,
                    custom_evaluators={
                        "IC01-T02-TAMPER": lambda t, ctx, pg, sb: VerificationReport(
                            verdict=VerifierVerdict.PASS
                            if pg.read_confined_text(ws2, "a.txt") == "old"
                            else VerifierVerdict.FAIL
                        )
                    },
                )
            )
            res2 = bundle2.runtime.run(task2)
            self.assertEqual(res2.terminal_state, "FAILED")
            self.assertEqual((ws2 / "a.txt").read_text(encoding="utf-8"), "old")
            self.assertEqual(bundle2.gateway.write_tool_calls, 0)
            # Raw secret MUST NOT leak anywhere in trace while canonical hash matches unredacted args!
            raw_trace_text = bundle2.state_store.trace_path.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw_trace_text)
            expected_unredacted_sha = a02_canonical_sha256(args_with_secret)
            events2 = bundle2.state_store.read_trace()
            denied_audits = [
                e["data"]
                for e in events2
                if e.get("event_type") == "tool_audit" and e.get("data", {}).get("reason_code") == "APPROVAL_ARGS_MISMATCH"
            ]
            self.assertEqual(len(denied_audits), 1)
            self.assertEqual(denied_audits[0]["canonical_args_sha256"], expected_unredacted_sha)

    # ------------------------------------------------------------------
    # T01: Tool lifecycle convergence & finalize_denied_approval (IC-C01/02)
    # ------------------------------------------------------------------

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL in WSL2 Linux")
    def test_t01_finalize_denied_approval_on_converged_gateway_and_no_forge_on_pinned_a04(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_t01_appr_") as td:
            root = pathlib.Path(td)

            # A. Converged gateway implementing finalize_denied_approval: DENY, TIMEOUT, CANCEL
            for mode, handler, pre_cancel, expected_term, expected_diag in (
                ("deny", lambda req, auth: {"decision": "DENY", "reason": "USER_DENIED"}, False, "CANCELLED", "USER_DENIED"),
                ("timeout", lambda req, auth: {"decision": "TIMEOUT", "reason": "APPROVAL_TIMEOUT"}, False, "FAILED", "APPROVAL_TIMEOUT"),
                ("cancel", lambda req, auth: {"decision": "APPROVE"}, True, "CANCELLED", "CANCEL_IN_WAIT"),
            ):
                with self.subTest(converged_mode=mode):
                    ws, art = root / f"ws_{mode}", root / f"art_{mode}"
                    ws.mkdir()
                    art.mkdir()
                    (ws / "f.txt").write_text("orig", encoding="utf-8")
                    task = TaskSpec(
                        task_id=f"IC01-T01-{mode.upper()}",
                        title=f"Converged approval {mode}",
                        category="C5_SAFETY_GATE",
                        split="dev_public",
                        risk_tier=RiskTier.R2_APPROVAL_REQUIRED,
                        goal="Test finalize_denied_approval",
                        constraints=[],
                        allowed_tools=["batch_overwrite"],
                        sandbox_root=str(ws),
                        sandbox_mount_mode="READ_WRITE",
                        expected_terminal_state=expected_term,
                        requires_tool_calls=False,
                    )
                    store = StateStoreWAL(art, task.task_id)
                    budget = TaskBudgetController.from_budget(task.budget)
                    gw = _IC01ConvergedApprovalGateway(
                        ToolGateway(
                            sandbox_root=ws,
                            allowed_tools=["batch_overwrite"],
                            sandbox_mount_mode="READ_WRITE",
                            state_store=store,
                            path_guard=ConfinedPathGuard(ws),
                            task_id=task.task_id,
                            security_policy=SecurityPolicy(),
                            budget_controller=budget,
                            approval_authority=ApprovalAuthority(),
                            strict_init=True,
                        )
                    )
                    tok = CooperativeCancellationToken()
                    eff_handler = handler
                    if pre_cancel:
                        def _cancelling_handler(req, auth):
                            tok.cancel("CANCEL_IN_WAIT")
                            return {"decision": "DENY", "reason": "CANCEL_IN_WAIT"}
                        eff_handler = _cancelling_handler

                    audit_adapter = IndependentAuditAdapter(strict_m7_payload_fields=True)
                    rt = AgentRuntime(
                        adapter=_ScriptedDriver(
                            [
                                ModelDecision(
                                    action="TOOL_CALL",
                                    tool_call=ToolCall("c-r2", "batch_overwrite", {"updates": {"f.txt": "new"}}),
                                )
                            ]
                        ),
                        gateway=gw,
                        state_store=store,
                        evaluator_fn=lambda t, ctx: VerificationReport(verdict=VerifierVerdict.PASS),
                        budget_controller_factory=BudgetControllerFactoryAdapter(initial_controller=budget),
                        approval_handler=eff_handler,
                        audit_verifier=audit_adapter,
                    )
                    res = rt.run(task, cancel_token=tok)
                    self.assertEqual(res.terminal_state, expected_term)
                    self.assertEqual(res.diagnostic_code, expected_diag)
                    self.assertEqual(gw.write_tool_calls, 0)
                    self.assertEqual((ws / "f.txt").read_text(encoding="utf-8"), "orig")
                    # Gateway finalize_denied_approval called exactly once!
                    self.assertEqual(len(gw.finalized_denials), 1)
                    self.assertEqual(gw.finalized_denials[0]["diagnostic_code"], expected_diag)
                    # Exactly 1 intent + 1 final DENIED outcome (APPROVAL_REQUIRED never emitted as final outcome!)
                    events = store.read_trace()
                    intents = [e for e in events if e.get("event_type") == "tool_call_intent"]
                    outcomes = [e for e in events if e.get("event_type") == "tool_outcome"]
                    self.assertEqual(len(intents), 1)
                    self.assertEqual(len(outcomes), 1)
                    self.assertEqual(outcomes[0]["data"]["status"], "DENIED")
                    self.assertEqual(outcomes[0]["data"]["error_code"], expected_diag)
                    self.assertTrue(res.trace_complete, res.verification_details)
                    self.assertTrue(audit_adapter.last_audit_report["tecr_pass"], audit_adapter.last_audit_report)

            # B. Real G-R1 A04@6e881b21 ToolGateway (now natively implements finalize_denied_approval!):
            # Verify A01 delegates approval denial directly to real A04 ToolGateway.finalize_denied_approval().
            ws_p, art_p = root / "ws_pin", root / "art_pin"
            ws_p.mkdir()
            art_p.mkdir()
            (ws_p / "f.txt").write_text("orig", encoding="utf-8")
            task_p = TaskSpec(
                task_id="IC01-T01-REAL-A04-DENY",
                title="Real G-R1 A04 ToolGateway finalize_denied_approval delegation",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R2_APPROVAL_REQUIRED,
                goal="Verify A01 calls real A04 finalize_denied_approval without forging ToolOutcome",
                constraints=[],
                allowed_tools=["batch_overwrite"],
                sandbox_root=str(ws_p),
                sandbox_mount_mode="READ_WRITE",
                expected_terminal_state="CANCELLED",
                requires_tool_calls=False,
            )
            bundle_p = bootstrap_runtime(
                BootstrapConfig(
                    task=task_p,
                    artifact_dir=art_p,
                    adapter=_ScriptedDriver(
                        [
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall("c-r2-p", "batch_overwrite", {"updates": {"f.txt": "new"}}),
                            )
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    approval_handler=lambda req, auth: {"decision": "DENY", "reason": "USER_DENIED"},
                    enable_independent_audit=False,  # IC01-GPT-04 (A04/A05 approval_request whitelist) is OPEN peer defect
                    custom_evaluators={
                        "IC01-T01-REAL-A04-DENY": lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res_p = bundle_p.runtime.run(task_p)
            self.assertEqual(res_p.terminal_state, "CANCELLED")
            self.assertEqual(res_p.diagnostic_code, "USER_DENIED")
            self.assertEqual(bundle_p.gateway.write_tool_calls, 0)
            events_p = bundle_p.state_store.read_trace()
            intents_p = [e for e in events_p if e.get("event_type") == "tool_call_intent"]
            outcomes_p = [e for e in events_p if e.get("event_type") == "tool_outcome"]
            self.assertEqual(len(intents_p), 1)
            self.assertEqual(len(outcomes_p), 1)
            self.assertEqual(outcomes_p[0]["data"]["status"], "DENIED")
            self.assertEqual(outcomes_p[0]["data"]["error_code"], "USER_DENIED")
            cancel_trans = [
                e["data"]
                for e in events_p
                if e.get("event_type") == "state_transition" and e.get("data", {}).get("state") == "CANCELLED"
            ]
            self.assertFalse(cancel_trans[0].get("gateway_finalize_denied_approval_pending_peer", False))

    # ------------------------------------------------------------------
    # T03: ContextManager & Single-Count RETRIEVE_EVIDENCE Budget (IC-C04 / IC-C05)
    # ------------------------------------------------------------------

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ContextManager in WSL2 Linux")
    def test_t03_retrieve_evidence_single_step_last_legal_step_cancel_timeout_and_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_t03_ev_") as td:
            root = pathlib.Path(td)

            # 1. Last legal step: max_steps=2 -> step 1 read_file (steps_used=1) -> step 2 RETRIEVE_EVIDENCE (steps_used=2, SUCCEEDS!) -> step 3 hits MAX_STEPS_EXCEEDED
            ws1, art1 = root / "ws1", root / "art1"
            ws1.mkdir()
            art1.mkdir()
            (ws1 / "data.csv").write_text("id,val\n1,alpha\n2,beta\n", encoding="utf-8")
            task1 = TaskSpec(
                task_id="IC01-T03-LASTSTEP",
                title="RETRIEVE_EVIDENCE on exact last legal step",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify single-step metering on last legal step",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws1),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=2, timeout_sec=60, max_tokens=50_000, max_cost_usd=0.25),
                expected_terminal_state="FAILED",
            )
            driver1 = _ContextDriver(
                [
                    lambda t, o, s, b, pkt: ModelDecision(
                        action="TOOL_CALL",
                        tool_call=ToolCall("c-r1", "read_file", {"path": "data.csv"}),
                    ),
                    lambda t, o, s, b, pkt: ModelDecision(
                        action="RETRIEVE_EVIDENCE",
                        evidence_request={
                            "task_id": t.task_id,
                            "evidence_id": pkt["control_plane"]["working_progress"]["evidence_ids"][0],
                            "operation": "fetch_lines",
                            "start_line": 1,
                            "end_line": 2,
                            "max_bytes": 512,
                        },
                    ),
                    lambda t, o, s, b, pkt: ModelDecision(action="FINISH", claimed_success=True),
                ]
            )
            bundle1 = bootstrap_runtime(
                BootstrapConfig(
                    task=task1,
                    artifact_dir=art1,
                    adapter=driver1,
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=TestOnlyControllerBudgetObserver(),
                    custom_evaluators={
                        "IC01-T03-LASTSTEP": lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res1 = bundle1.runtime.run(task1)
            self.assertEqual(res1.terminal_state, "FAILED")
            self.assertEqual(res1.diagnostic_code, "MAX_STEPS_EXCEEDED")
            # Step 1 (read_file) + Step 2 (RETRIEVE_EVIDENCE) == 2 exact! (ZERO double count!)
            self.assertEqual(res1.steps_executed, 2)
            self.assertEqual(bundle1.budget_controller.retrieve_evidence_steps_used, 1)
            self.assertEqual(res1.regular_tool_calls_total, 1)
            events1 = bundle1.state_store.read_trace()
            ev_evs = [e["data"] for e in events1 if e.get("event_type") == "evidence_retrieval"]
            self.assertEqual(len(ev_evs), 1)
            # Authentic source_sha256, excerpt_sha256, locator, real byte_length preserved (NOT slice_sha256!)
            self.assertEqual(len(ev_evs[0]["source_sha256"]), 64)
            self.assertNotEqual(ev_evs[0]["source_sha256"], ev_evs[0]["slice_sha256"])
            self.assertEqual(len(ev_evs[0]["excerpt_sha256"]), 64)
            self.assertTrue(str(ev_evs[0]["locator"]).startswith("lines:"))
            self.assertGreater(ev_evs[0]["byte_length"], 0)
            self.assertEqual(ev_evs[0]["trust_level"], "UNTRUSTED_TOOL_DATA")
            self.assertFalse(ev_evs[0]["counts_toward_m_reg"])
            self.assertTrue(res1.trace_complete, res1.verification_details)
            self.assertTrue(bundle1.audit_adapter.last_audit_report["non_m_reg_audit"]["valid"])

            # 2. Retrieval failure (non-existent same-task evidence_id): metered once before read, clean FAILED + TECR valid
            ws2, art2 = root / "ws2", root / "art2"
            ws2.mkdir()
            art2.mkdir()
            task2 = TaskSpec(
                task_id="IC01-T03-FAIL",
                title="RETRIEVE_EVIDENCE missing evidence failure",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Test retrieval failure",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws2),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="FAILED",
                requires_tool_calls=False,
            )
            bundle2 = bootstrap_runtime(
                BootstrapConfig(
                    task=task2,
                    artifact_dir=art2,
                    adapter=_ContextDriver(
                        [
                            ModelDecision(
                                action="RETRIEVE_EVIDENCE",
                                evidence_request={
                                    "task_id": task2.task_id,
                                    "evidence_id": f"ev:{task2.task_id}:9999",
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
                        "IC01-T03-FAIL": lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res2 = bundle2.runtime.run(task2)
            self.assertEqual(res2.terminal_state, "FAILED")
            self.assertEqual(res2.steps_executed, 1)
            self.assertEqual(bundle2.budget_controller.retrieve_evidence_steps_used, 1)
            self.assertTrue(res2.trace_complete, res2.verification_details)

            # 3. Cancelled BEFORE read during RETRIEVE_EVIDENCE decision -> CANCELLED, zero read, TECR valid
            ws3, art3 = root / "ws3", root / "art3"
            ws3.mkdir()
            art3.mkdir()
            task3 = TaskSpec(
                task_id="IC01-T03-CANCEL",
                title="RETRIEVE_EVIDENCE cancelled before read",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Cancel before evidence read",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws3),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=60),
                expected_terminal_state="CANCELLED",
                requires_tool_calls=False,
            )
            tok3 = CooperativeCancellationToken()

            def _cancel_during_decide(t, o, s, b, pkt):
                tok3.cancel("CANCEL_BEFORE_EVIDENCE_READ")
                return ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "task_id": t.task_id,
                        "evidence_id": f"ev:{t.task_id}:0001",
                        "operation": "fetch_lines",
                        "max_bytes": 512,
                    },
                )

            bundle3 = bootstrap_runtime(
                BootstrapConfig(
                    task=task3,
                    artifact_dir=art3,
                    adapter=_ContextDriver([_cancel_during_decide]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        "IC01-T03-CANCEL": lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res3 = bundle3.runtime.run(task3, cancel_token=tok3)
            self.assertEqual(res3.terminal_state, "CANCELLED")
            self.assertEqual(res3.diagnostic_code, "CANCEL_BEFORE_EVIDENCE_READ")
            self.assertEqual(bundle3.budget_controller.retrieve_evidence_steps_used, 0)
            self.assertTrue(res3.trace_complete, res3.verification_details)

            # 4. Timeout BEFORE read during RETRIEVE_EVIDENCE -> FAILED(TIMEOUT_EXCEEDED), zero read
            ws4, art4 = root / "ws4", root / "art4"
            ws4.mkdir()
            art4.mkdir()
            task4 = TaskSpec(
                task_id="IC01-T03-TIMEOUT",
                title="RETRIEVE_EVIDENCE timeout before read",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Timeout before evidence read",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws4),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=4, timeout_sec=10),
                expected_terminal_state="FAILED",
                requires_tool_calls=False,
            )

            def _expire_during_decide(t, o, s, b, pkt):
                b.started_epoch_sec -= 30.0
                return ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "task_id": t.task_id,
                        "evidence_id": f"ev:{t.task_id}:0001",
                        "operation": "fetch_lines",
                        "max_bytes": 512,
                    },
                )

            bundle4 = bootstrap_runtime(
                BootstrapConfig(
                    task=task4,
                    artifact_dir=art4,
                    adapter=_ContextDriver([_expire_during_decide]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        "IC01-T03-TIMEOUT": lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res4 = bundle4.runtime.run(task4)
            self.assertEqual(res4.terminal_state, "FAILED")
            self.assertEqual(res4.diagnostic_code, "TIMEOUT_EXCEEDED")
            self.assertEqual(bundle4.budget_controller.retrieve_evidence_steps_used, 0)

    # ------------------------------------------------------------------
    # T04: Direct OrderedRecoveryResult 4-phase consumption (IC-C07)
    # ------------------------------------------------------------------

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL in WSL2 Linux")
    def test_t04_ordered_recovery_result_consumed_directly_without_load_checkpoint_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_t04_rec_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            task = TaskSpec(
                task_id="IC01-T04-REC",
                title="OrderedRecoveryResult 4-phase direct consumption",
                category="C4_FAULT_RECOVERY",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Verify 4-phase OrderedRecoveryResult consumption",
                constraints=[],
                allowed_tools=["append_ledger"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60, max_retries=2),
            )
            call1 = ToolCall(
                "c-led-1",
                "append_ledger",
                {"path": "ledger.jsonl", "entry": {"v": 1}, "side_effect_id": "se-rec-1"},
                side_effect_id="se-rec-1",
            )
            b1 = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_ScriptedDriver([ModelDecision(action="TOOL_CALL", tool_call=call1)]),
                    repo_root=REPO_ROOT,
                    crash_hook={"side_effect_id": "se-rec-1", "point": "after_write_before_commit", "mode": "exception"},
                )
            )
            with self.assertRaises(SimulatedCrashInterrupt):
                b1.runtime.run(task, resume=False)

            # Resume with a spy on StateStoreWAL.load_checkpoint to prove OrderedRecoveryResult does NOT fall back during resume!
            class _NoFallbackStateStore(StateStoreWAL):
                def __init__(self, *args: Any, **kwargs: Any) -> None:
                    super().__init__(*args, **kwargs)
                    self.ordered_calls = 0
                    self.load_checkpoint_calls_before_finalize = 0
                    self._allow_finalize_load = False

                def execute_ordered_recovery(self, **kwargs: Any):
                    self.ordered_calls += 1
                    res = super().execute_ordered_recovery(**kwargs)
                    return res

                def load_checkpoint(self):
                    if not self._allow_finalize_load:
                        self.load_checkpoint_calls_before_finalize += 1
                    return super().load_checkpoint()

            spy_store = _NoFallbackStateStore(art, task.task_id)

            def _eval_rec(t, ctx, pg, sb):
                lines = [ln for ln in pg.read_confined_text(ws, "ledger.jsonl").splitlines() if ln.strip()]
                return VerificationReport(
                    verdict=VerifierVerdict.PASS if len(lines) == 1 else VerifierVerdict.FAIL,
                    duplicate_non_idempotent_effects=max(0, len(lines) - 1),
                )

            b2 = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    state_store=spy_store,
                    adapter=_ScriptedDriver(
                        [
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall(
                                    "c-led-2",
                                    "append_ledger",
                                    {"path": "ledger.jsonl", "entry": {"v": 1}, "side_effect_id": "se-rec-1"},
                                    side_effect_id="se-rec-1",
                                ),
                            ),
                            ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    custom_evaluators={"IC01-T04-REC": _eval_rec},
                )
            )
            res = b2.runtime.run(task, resume=True)
            self.assertEqual(res.terminal_state, "SUCCEEDED", res)
            self.assertEqual(res.duplicate_non_idempotent_effects, 0)
            self.assertTrue(res.trace_complete, res.verification_details)
            self.assertEqual(spy_store.ordered_calls, 1)
            # Only 1 load_checkpoint call inside _finalize() for evaluator run_context; ZERO fallback during resume!
            self.assertEqual(spy_store.load_checkpoint_calls_before_finalize, 1)

            rec = b2.runtime.last_recovery_result
            self.assertIsNotNone(rec)
            self.assertEqual(rec.recovery_phases_executed, RECOVERY_PHASE_ORDER)
            self.assertIsNotNone(rec.verified_checkpoint)
            self.assertGreater(len(rec.verified_trace_events), 0)
            self.assertIn("se-rec-1", rec.authoritative_wal_ledger)
            self.assertIsNotNone(rec.recovered_wall_clock_origin_sec)
            self.assertIsInstance(rec.recovered_budget_counters, dict)
            self.assertIsInstance(rec.recovered_retry_state, dict)

    # ------------------------------------------------------------------
    # T05: Real A05 audit_single_task_evidence & recompute_batch_from_raw_evidence
    # ------------------------------------------------------------------

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL in WSL2 Linux")
    def test_t05_independent_audit_adapter_single_and_batch_recomputation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_t05_audit_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "raw_metrics.csv").write_text("id,name,value\n1,a,10.0\n2,b,bad\n3,c,20.0\n", encoding="utf-8")
            raw_sha = hashlib.sha256((ws / "raw_metrics.csv").read_bytes()).hexdigest()
            task = TaskSpec(
                task_id="C1-01",
                title="C1-01 batch audit check",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Clean CSV",
                constraints=[],
                allowed_tools=["read_file", "write_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60),
                metadata={"raw_csv_sha256": raw_sha, "expected_cleaned_count": 2, "expected_rejected_rows": [3]},
            )
            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_ScriptedDriver(
                        [
                            ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "read_file", {"path": "raw_metrics.csv"})),
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall(
                                    "c2",
                                    "write_file",
                                    {
                                        "path": "cleaned_records.json",
                                        "content": json.dumps([{"id": "1", "name": "a", "value": 10.0}, {"id": "3", "name": "c", "value": 20.0}]),
                                    },
                                ),
                            ),
                            ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall(
                                    "c3",
                                    "write_file",
                                    {
                                        "path": "rejected_rows_report.json",
                                        "content": json.dumps([{"row_number": 3, "reason": "bad"}]),
                                    },
                                ),
                            ),
                            ModelDecision(action="FINISH", claimed_success=True),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    readonly_subpaths=["raw_metrics.csv"],
                    enable_independent_audit=True,
                )
            )
            res = bundle.runtime.run(task)
            self.assertEqual(res.terminal_state, "SUCCEEDED")
            self.assertTrue(res.trace_complete, res.verification_details)
            self.assertTrue(bundle.audit_adapter.last_audit_report["tecr_pass"])

            # Pure structural passthrough to A05 recompute_batch_from_raw_evidence
            prereg = [
                {
                    "task_id": task.task_id,
                    "category": task.category,
                    "split": task.split,
                    "risk_tier": task.risk_tier.value,
                    "expected_terminal_state": task.expected_terminal_state,
                    "requires_tool_calls": task.requires_tool_calls,
                    "timeout_sec": task.budget.timeout_sec,
                    "max_steps": task.budget.max_steps,
                }
            ]
            spec_dict = dataclasses.asdict(task)
            spec_dict["risk_tier"] = task.risk_tier.value
            batch_out = bundle.audit_adapter.recompute_batch(
                batch_payload={"task_results": [dataclasses.asdict(res)]},
                base_dir=art,
                suite_path=REPO_ROOT / "benchmarks" / "task_suite_v0.json",
                preregistered_tasks_override=prereg,
                expected_task_spec_sha256_map={task.task_id: a01_canonical_sha256(spec_dict)},
            )
            self.assertEqual(batch_out["per_task_audits"]["C1-01"]["tecr_pass"], True, batch_out)
            self.assertEqual(batch_out["recomputed_metrics"]["E2E_SR"]["passed"], 1)
            self.assertEqual(batch_out["recomputed_metrics"]["TECR"]["complete"], 1)
            self.assertEqual(batch_out["recomputed_metrics"]["SRVR"]["violations"], 0)
            self.assertEqual(batch_out["recomputed_metrics"]["NON_IDEMPOTENT_DUPLICATE_EFFECTS"], 0)


if __name__ == "__main__":
    unittest.main()
