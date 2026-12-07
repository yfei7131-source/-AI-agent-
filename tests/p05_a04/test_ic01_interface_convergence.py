"""P05-IC01-A04 T07 interface convergence verification suite (INT01-DEF-01/02/03/04/07/09/10).

Verifies A04 root-cause fixes without temporary adapter workarounds:
  - T01: Single tool lifecycle authority, APPROVAL_REQUIRED intermediate state (not final tool_outcome),
         causal chain across approval, finalize_denied_approval (deny/timeout/cancel/handler_error),
         legitimate retry preservation.
  - T02: ContextManager real invocation contract, duplicate final ToolOutcome ingestion idempotency,
         unified compact canonical JSON SHA-256 with allow_nan=False.
  - T03: Authentic ev:<task_id>:<seq> identity, trusted bound active_task_id passed to A02 admission,
         single-step metering via real budget controller (no fake disabled consume_step),
         multi-slice single-step accounting, authentic failure metering preservation,
         PENDING_PEER preservation for A02@8b5849ca regex on INT01-DEF-09.
  - T04: Converged non-M_reg evidence_retrieval & evidence_cache_hit payloads (all 13 required fields,
         single event per retrieval call, authentic raw source_sha256, zero host paths/secrets).
  - T05: Cancellation stays on whitelisted state_transition (cancellation_requested stays rejected),
         OrderedRecoveryResult + to_dict() lossless preservation, record_wal_intent/committed preserved.
  - T06: Direct root-bound A02 ConfinedPathGuard instance support with sandbox_root equality guard.
"""

from __future__ import annotations

import json
import pathlib
import re
import tempfile
import unittest

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

from omega_agent.context.exceptions import (
    CrossTaskAccessError,
    EvidenceNotFoundError,
    RetrieveEvidenceDeniedError,
)
from omega_agent.context.manager import (
    RETRIEVE_EVIDENCE_PERMISSION_TIER,
    ContextManager,
)
from omega_agent.context.models import TaskContract
from omega_agent.contracts import ToolCall, ToolOutcome
from omega_agent.storage.redaction import canonical_json, canonical_sha256
from omega_agent.storage.state_store import (
    ALLOWED_TRACE_EVENTS,
    RECOVERY_PHASE_ORDER,
    OrderedRecoveryResult,
    StateStoreWAL,
)
from omega_agent.tools.gateway import ToolGateway
from omega_agent.tools.protocols import (
    SecurityDependencyMissingError,
    ToolGatewaySubclassBypassError,
)
from tests.p05_a04._fixtures import (
    FixtureApprovalAuthority,
    FixtureBoundPathGuard,
    FixtureBudgetController,
    FixtureBudgetError,
    FixtureCancelToken,
    FixtureSecurityPolicy,
    build_wired_gateway,
    make_task_spec,
)


class _A02LikeBudgetController(FixtureBudgetController):
    """Mirrors real A02 TaskBudgetController.consume_retrieve_evidence_step() accounting."""

    def __init__(self, *, max_steps: int = 5, max_input_bytes: int = 32_000) -> None:
        super().__init__(max_steps=max_steps, max_input_bytes=max_input_bytes)
        self.retrieve_evidence_steps_used = 0

    def consume_retrieve_evidence_step(
        self,
        *,
        requested_slice_bytes: int,
        pricing=None,
        cancel_token=None,
    ) -> int:
        if cancel_token is not None and cancel_token.is_cancelled():
            raise FixtureBudgetError("TASK_CANCELLED", "Cancelled")
        if self.steps_used >= self.max_steps:
            raise FixtureBudgetError("MAX_STEPS_EXCEEDED", "Step cap exhausted")
        cap = min(32_768, getattr(pricing, "max_input_bytes", self.max_input_bytes))
        if requested_slice_bytes > cap:
            raise FixtureBudgetError("RETRIEVE_EVIDENCE_CAP_EXCEEDED", "Slice exceeds cap")
        self.steps_used += 1
        self.retrieve_evidence_steps_used += 1
        return cap


class _A02CurrentRegexPolicyStub:
    """Exact mirror of A02@8b5849ca SecurityPolicy.evaluate_retrieve_evidence_admission signature & regex."""

    _SAFE_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$")

    def __init__(self) -> None:
        self.received_calls: list[dict] = []

    def evaluate_retrieve_evidence_admission(
        self,
        *,
        supports_context_packet: bool,
        context_manager_attached: bool,
        active_task_id: str,
        request_task_id: str,
        evidence_id: str,
        requested_slice_bytes: int,
        remaining_steps: int,
        max_input_bytes: int = 32_000,
        pricing=None,
        permission_tier: str = "R0_READONLY",
        mutates: bool = False,
        budget_controller=None,
        cancel_token=None,
        task_terminal_state=None,
    ) -> dict:
        self.received_calls.append(
            {
                "active_task_id": active_task_id,
                "request_task_id": request_task_id,
                "evidence_id": evidence_id,
                "requested_slice_bytes": requested_slice_bytes,
                "remaining_steps": remaining_steps,
                "max_input_bytes": max_input_bytes,
                "permission_tier": permission_tier,
                "mutates": mutates,
                "budget_controller_is_real": budget_controller is not None,
                "cancel_token_passed": cancel_token is not None,
                "task_terminal_state": task_terminal_state,
            }
        )
        if not self._SAFE_EVIDENCE_ID_RE.match(evidence_id):
            return {"decision": "DENY", "reason_code": "RETRIEVE_EVIDENCE_INVALID_ID"}
        return {"decision": "ALLOW", "reason_code": "ALLOWED_RETRIEVE_EVIDENCE"}


class TestIC01PurePythonConvergence(unittest.TestCase):
    """Cross-OS tests (run on both Windows and WSL2 Linux)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.sandbox = self.root / "sandbox"
        self.artifacts = self.root / "artifacts"
        self.ev_root = self.root / "evidence"
        self.sandbox.mkdir()
        self.artifacts.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_t02_canonical_json_compact_utf8_and_forbids_nan(self) -> None:
        payload = {"b": 2, "a": "中文", "nested": {"z": True, "y": [1, 2]}}
        rendered = canonical_json(payload)
        self.assertEqual(rendered, '{"a":"中文","b":2,"nested":{"y":[1,2],"z":true}}')
        self.assertNotIn(": ", rendered)
        self.assertNotIn(", ", rendered)
        with self.assertRaises(ValueError):
            canonical_json({"bad": float("nan")})
        with self.assertRaises(ValueError):
            canonical_json({"bad": float("inf")})

    def test_t02_ingest_tool_outcome_idempotent_no_state_drift_and_conflict_guard(self) -> None:
        spec = make_task_spec(task_id="IC01_IDEM", sandbox_root=self.sandbox, allowed_tools=["write_file", "batch_overwrite"])
        mgr = ContextManager(TaskContract.from_task_spec(spec), self.ev_root)

        call = ToolCall(call_id="c_write_1", tool_name="write_file", arguments={"path": "x.txt", "content": "v1"})
        args_sha = canonical_sha256(call.arguments)
        outcome = ToolOutcome(call_id="c_write_1", tool_name="write_file", status="OK", output={"written": "x.txt", "bytes": 2})

        env1 = mgr.ingest_tool_outcome(
            step=1,
            call=call,
            canonical_args_sha256=args_sha,
            outcome=outcome,
            mutation_class="EXPLICIT_WRITE",
            resolved_targets=["x.txt"],
            normalized_rel_path="x.txt",
        )
        epoch_after_first = mgr.write_epoch
        ev_count_after_first = len(mgr.evidence_store.export_manifest()["records"])
        envelopes_after_first = len(mgr._all_envelopes_for_legacy)

        # Duplicate identical final outcome -> returns same envelope, ZERO drift!
        env2 = mgr.ingest_tool_outcome(
            step=1,
            call=call,
            canonical_args_sha256=args_sha,
            outcome=outcome,
            mutation_class="EXPLICIT_WRITE",
            resolved_targets=["x.txt"],
            normalized_rel_path="x.txt",
        )
        self.assertEqual(env1, env2)
        self.assertEqual(mgr.write_epoch, epoch_after_first)
        self.assertEqual(len(mgr.evidence_store.export_manifest()["records"]), ev_count_after_first)
        self.assertEqual(len(mgr._all_envelopes_for_legacy), envelopes_after_first)

        # Conflicting status for same final call_id -> fail-closed ValueError!
        conflict_outcome = ToolOutcome(call_id="c_write_1", tool_name="write_file", status="ERROR", error_code="E_FAKE")
        with self.assertRaises(ValueError) as ctx:
            mgr.ingest_tool_outcome(
                step=2,
                call=call,
                canonical_args_sha256=args_sha,
                outcome=conflict_outcome,
                mutation_class="EXPLICIT_WRITE",
                resolved_targets=["x.txt"],
            )
        self.assertIn("DUPLICATE_CALL_ID_OUTCOME_CONFLICT", str(ctx.exception))

        # Invalid mutation_class -> fail-closed ValueError!
        with self.assertRaises(ValueError):
            mgr.ingest_tool_outcome(
                step=3,
                call=ToolCall(call_id="c_bad_mut", tool_name="write_file", arguments={"path": "y.txt", "content": "1"}),
                canonical_args_sha256=canonical_sha256({"path": "y.txt", "content": "1"}),
                outcome=ToolOutcome(call_id="c_bad_mut", tool_name="write_file", status="OK"),
                mutation_class="UNKNOWN_CLASS",
            )

        # Intermediate APPROVAL_REQUIRED followed by final OK for same call_id succeeds cleanly
        bo_call = ToolCall(call_id="c_bo_seq", tool_name="batch_overwrite", arguments={"updates": {"a.txt": "1"}}, side_effect_id="se_1")
        bo_sha = canonical_sha256(bo_call.arguments)
        mgr.ingest_tool_outcome(
            step=4,
            call=bo_call,
            canonical_args_sha256=bo_sha,
            outcome=ToolOutcome(call_id="c_bo_seq", tool_name="batch_overwrite", status="APPROVAL_REQUIRED", side_effect_id="se_1"),
            mutation_class="DURABLE_NON_IDEMPOTENT",
            resolved_targets=["a.txt"],
        )
        final_env = mgr.ingest_tool_outcome(
            step=5,
            call=bo_call,
            canonical_args_sha256=bo_sha,
            outcome=ToolOutcome(call_id="c_bo_seq", tool_name="batch_overwrite", status="OK", output={"written_files": ["a.txt"]}, side_effect_id="se_1"),
            mutation_class="DURABLE_NON_IDEMPOTENT",
            resolved_targets=["a.txt"],
        )
        self.assertEqual(final_env.status, "OK")

    def test_t03_real_evidence_id_active_task_id_and_pending_peer_def09(self) -> None:
        """INT01-DEF-10 fixed (active_task_id passed) & INT01-DEF-09 preserved honestly as PENDING_PEER."""
        spec = make_task_spec(task_id="IC01_DEF09_10", sandbox_root=self.sandbox, allowed_tools=["read_file"])
        mgr = ContextManager(TaskContract.from_task_spec(spec), self.ev_root)
        env = mgr.ingest_tool_outcome(
            step=1,
            call=ToolCall(call_id="c1", tool_name="read_file", arguments={"path": "doc.txt"}),
            canonical_args_sha256=canonical_sha256({"path": "doc.txt"}),
            outcome=ToolOutcome(call_id="c1", tool_name="read_file", status="OK", output="alpha\nbeta\ngamma\n"),
            mutation_class="STRICT_READONLY",
            normalized_rel_path="doc.txt",
        )
        # Authentic format preserved: ev:<task_id>:<seq:04d>
        self.assertEqual(env.evidence_id, "ev:IC01_DEF09_10:0001")

        a02_stub = _A02CurrentRegexPolicyStub()
        budget = _A02LikeBudgetController(max_steps=4)
        cancel_tok = FixtureCancelToken(cancelled=False)
        # Against A02@8b5849ca signature: NO TypeError (INT01-DEF-10 fixed!), real denial preserved (INT01-DEF-09 PENDING_PEER)
        with self.assertRaises(RetrieveEvidenceDeniedError) as ctx:
            mgr.retrieve_evidence(
                "fetch_lines",
                env.evidence_id,
                supports_context_packet=True,
                request_task_id="IC01_DEF09_10",
                budget_controller=budget,
                security_policy=a02_stub,
                cancel_token=cancel_tok,
                start_line=1,
                end_line=2,
            )
        self.assertEqual(ctx.exception.error_code, "RETRIEVE_EVIDENCE_INVALID_ID")
        self.assertEqual(len(a02_stub.received_calls), 1)
        seen = a02_stub.received_calls[0]
        self.assertEqual(seen["active_task_id"], "IC01_DEF09_10")
        self.assertEqual(seen["request_task_id"], "IC01_DEF09_10")
        self.assertEqual(seen["evidence_id"], "ev:IC01_DEF09_10:0001")
        self.assertEqual(seen["permission_tier"], RETRIEVE_EVIDENCE_PERMISSION_TIER)
        self.assertFalse(seen["mutates"])
        self.assertTrue(seen["budget_controller_is_real"])
        self.assertTrue(seen["cancel_token_passed"])
        # Policy denied before step consumption -> steps_used stays 0
        self.assertEqual(budget.steps_used, 0)

    def test_t03_single_step_multi_slice_and_failure_metering_preserved(self) -> None:
        spec = make_task_spec(task_id="IC01_METER", sandbox_root=self.sandbox, allowed_tools=["read_file"])
        mgr = ContextManager(TaskContract.from_task_spec(spec), self.ev_root)
        env = mgr.ingest_tool_outcome(
            step=1,
            call=ToolCall(call_id="c1", tool_name="read_file", arguments={"path": "hits.txt"}),
            canonical_args_sha256=canonical_sha256({"path": "hits.txt"}),
            outcome=ToolOutcome(
                call_id="c1",
                tool_name="read_file",
                status="OK",
                output="MATCH line one\nfiller\nMATCH line two\nfiller\nMATCH line three\n",
            ),
            mutation_class="STRICT_READONLY",
            normalized_rel_path="hits.txt",
        )
        budget = _A02LikeBudgetController(max_steps=3)
        pol = FixtureSecurityPolicy()

        # Multi-slice search returning 3 slices MUST consume EXACTLY 1 step!
        slices = mgr.retrieve_evidence(
            "search",
            str(env.evidence_id),
            supports_context_packet=True,
            budget_controller=budget,
            security_policy=pol,
            query="MATCH",
            max_hits=5,
            context_lines=0,
            max_bytes=1024,
        )
        self.assertEqual(len(slices), 3)
        self.assertEqual(budget.steps_used, 1)
        self.assertEqual(budget.retrieve_evidence_steps_used, 1)

        # Cancelled token fails closed BEFORE consuming step
        cancel_tok = FixtureCancelToken(cancelled=True)
        with self.assertRaises(RetrieveEvidenceDeniedError) as c_err:
            mgr.retrieve_evidence(
                "fetch_lines",
                str(env.evidence_id),
                supports_context_packet=True,
                budget_controller=budget,
                security_policy=pol,
                cancel_token=cancel_tok,
                start_line=1,
                end_line=1,
            )
        self.assertEqual(c_err.exception.error_code, "TASK_CANCELLED")
        self.assertEqual(budget.steps_used, 1)

        # Retrieval failure on non-existent evidence_id AFTER step consumption preserves honest step count (NO rollback!)
        with self.assertRaises(EvidenceNotFoundError):
            mgr.retrieve_evidence(
                "fetch_lines",
                "ev:IC01_METER:9999",
                supports_context_packet=True,
                budget_controller=budget,
                security_policy=pol,
                start_line=1,
                end_line=1,
            )
        self.assertEqual(budget.steps_used, 2)
        self.assertEqual(budget.retrieve_evidence_steps_used, 2)

    def test_t06_bound_confined_path_guard_root_mismatch_and_subclass_lock(self) -> None:
        store = StateStoreWAL(self.artifacts, "IC01_T06")
        other_root = self.root / "other_sandbox"
        other_root.mkdir()

        # Root mismatch fails closed with SecurityDependencyMissingError!
        with self.assertRaises(SecurityDependencyMissingError) as ctx:
            ToolGateway(
                sandbox_root=self.sandbox,
                allowed_tools=["read_file"],
                sandbox_mount_mode="READ_ONLY",
                state_store=store,
                path_guard=FixtureBoundPathGuard(other_root),
                task_id="IC01_T06",
                security_policy=FixtureSecurityPolicy(),
                budget_controller=FixtureBudgetController(),
                approval_authority=FixtureApprovalAuthority(),
                strict_init=True,
            )
        self.assertEqual(ctx.exception.dependency_id, "A02.ConfinedPathGuardContract")

        # Matching root-bound ConfinedPathGuard accepted cleanly!
        gw = ToolGateway(
            sandbox_root=self.sandbox,
            allowed_tools=["read_file"],
            sandbox_mount_mode="READ_ONLY",
            state_store=store,
            path_guard=FixtureBoundPathGuard(self.sandbox),
            task_id="IC01_T06",
            security_policy=FixtureSecurityPolicy(),
            budget_controller=FixtureBudgetController(),
            approval_authority=FixtureApprovalAuthority(),
            strict_init=True,
        )
        self.assertEqual(gw._path_guard_mode, "bound")

        # Subclass cannot override finalize_denied_approval
        with self.assertRaises(ToolGatewaySubclassBypassError):

            class _BypassFinalize(ToolGateway):
                def finalize_denied_approval(self, *args, **kwargs):  # type: ignore[override]
                    raise AssertionError("bypass")

    def test_t05_cancellation_requested_still_rejected_and_wal_methods_preserved(self) -> None:
        self.assertNotIn("cancellation_requested", ALLOWED_TRACE_EVENTS)
        self.assertNotIn("approval_request", ALLOWED_TRACE_EVENTS)
        self.assertIn("state_transition", ALLOWED_TRACE_EVENTS)
        self.assertIn("tool_audit", ALLOWED_TRACE_EVENTS)
        store = StateStoreWAL(self.artifacts, "IC01_T05")
        self.assertTrue(callable(getattr(store, "record_wal_intent", None)))
        self.assertTrue(callable(getattr(store, "record_wal_committed", None)))
        self.assertFalse(hasattr(store, "record_side_effect_intent"))
        self.assertFalse(hasattr(store, "record_side_effect_committed"))


@unittest.skipIf(fcntl is None, "POSIX fcntl.flock required for full trace/WAL lifecycle tests")
class TestIC01LifecycleEventsAndBoundGuardPOSIX(unittest.TestCase):
    """Full POSIX lifecycle, T01 approval causal chain, T04 non-M_reg events, T05 recovery, T06 bound guard."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.sandbox = self.root / "sandbox"
        self.artifacts = self.root / "artifacts"
        self.ev_root = self.root / "evidence"
        self.sandbox.mkdir()
        self.artifacts.mkdir()
        (self.sandbox / "a.txt").write_text("MATCH row1\nother\nMATCH row3\n", encoding="utf-8")
        (self.sandbox / "b.txt").write_text("OLD_B\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_t01_approved_batch_overwrite_single_lifecycle_causal_chain(self) -> None:
        """APPROVAL_REQUIRED is intermediate (0 tool_outcome); post-approval resume emits 0 duplicate intent & 1 final tool_outcome."""
        auth = FixtureApprovalAuthority(secret_key="t01-lifecycle-secret")
        gw, store, _, _, _, _ = build_wired_gateway(
            sandbox_root=self.sandbox,
            artifact_dir=self.artifacts,
            task_id="T01_APPROVE_CHAIN",
            allowed_tools=["batch_overwrite", "read_file"],
            path_guard=FixtureBoundPathGuard(self.sandbox),
            approval_authority=auth,
        )
        updates = {"a.txt": "NEW_A\n", "b.txt": "NEW_B\n"}
        call = ToolCall(call_id="c_bo_1", tool_name="batch_overwrite", arguments={"updates": updates}, side_effect_id="se_bo_chain")
        expected_sha = canonical_sha256(call.arguments)

        # Phase 1: Initial execute -> APPROVAL_REQUIRED intermediate state (NO tool_outcome emitted!)
        mid = gw.execute(call, "C1_FILE_DATA")
        self.assertEqual(mid.status, "APPROVAL_REQUIRED")
        self.assertIsNotNone(mid.approval_request)
        self.assertEqual(gw.regular_calls_total, 1)

        mid_events = store.verify_trace_chain()
        self.assertEqual(
            [e["event_type"] for e in mid_events],
            ["tool_call_intent", "tool_audit"],
        )
        self.assertEqual(mid_events[1]["data"]["decision"], "APPROVAL_REQUIRED")
        self.assertEqual(mid_events[1]["data"]["approval_phase"], "APPROVAL_REQUESTED")
        self.assertEqual([e for e in mid_events if e["event_type"] == "tool_outcome"], [])

        # A01 emits state_transition(WAITING_APPROVAL) + approval_response(APPROVE)
        grant = auth.issue_grant(
            grant_id="grant_chain_1",
            task_id="T01_APPROVE_CHAIN",
            call_id="c_bo_1",
            tool_name="batch_overwrite",
            arguments=call.arguments,
            affected_files=["a.txt", "b.txt"],
        )
        store.append_trace("state_transition", {"state": "WAITING_APPROVAL", "call_id": "c_bo_1"})
        store.append_trace(
            "approval_response",
            {
                "decision": "APPROVE",
                "call_id": "c_bo_1",
                "grant_id": grant.grant_id,
                "canonical_args_sha256": expected_sha,
            },
        )
        store.append_trace("state_transition", {"state": "EXECUTING", "grant_id": grant.grant_id})

        # Phase 2: Submit grant & resume same logical call_id -> ZERO duplicate intent, ONE final tool_outcome!
        gw.submit_approval_grant(grant)
        final_out = gw.execute(call, "C1_FILE_DATA")
        self.assertEqual(final_out.status, "OK")
        self.assertEqual(gw.regular_calls_total, 1)
        self.assertEqual(gw.regular_calls_valid, 1)

        events = store.verify_trace_chain()
        intents = [e for e in events if e["event_type"] == "tool_call_intent"]
        audits = [e for e in events if e["event_type"] == "tool_audit"]
        outcomes = [e for e in events if e["event_type"] == "tool_outcome"]
        self.assertEqual(len(intents), 1)
        self.assertEqual(len(audits), 2)  # APPROVAL_REQUIRED + ALLOWED_WITH_APPROVAL
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(outcomes[0]["data"]["status"], "OK")
        self.assertEqual(outcomes[0]["data"]["side_effect_id"], "se_bo_chain")
        for ev in intents + audits + outcomes:
            self.assertEqual(ev["data"]["call_id"], "c_bo_1")
            self.assertEqual(ev["data"]["canonical_args_sha256"], expected_sha)

    def test_t01_finalize_denied_approval_deny_timeout_cancel_handler_error_and_guards(self) -> None:
        for diag_code in ("APPROVAL_DENIED", "APPROVAL_TIMEOUT", "USER_CANCELLED", "APPROVAL_HANDLER_ERROR"):
            with self.subTest(diagnostic_code=diag_code):
                art = self.root / f"art_{diag_code}"
                art.mkdir()
                gw, store, _, _, _, _ = build_wired_gateway(
                    sandbox_root=self.sandbox,
                    artifact_dir=art,
                    task_id=f"T01_{diag_code}",
                    allowed_tools=["batch_overwrite"],
                    path_guard=FixtureBoundPathGuard(self.sandbox),
                )
                call = ToolCall(
                    call_id="c_fin_1",
                    tool_name="batch_overwrite",
                    arguments={"updates": {"b.txt": "NEVER_WRITTEN\n"}},
                    side_effect_id=f"se_{diag_code}",
                )
                expected_sha = canonical_sha256(call.arguments)

                # Cannot finalize before lifecycle exists
                with self.assertRaises(ValueError):
                    gw.finalize_denied_approval(call, "C5_SAFETY_GATE", diagnostic_code=diag_code, duration_ms=1.0)

                mid = gw.execute(call, "C5_SAFETY_GATE")
                self.assertEqual(mid.status, "APPROVAL_REQUIRED")

                # Cannot forge success diagnostic_code or mutated arguments
                with self.assertRaises(ValueError):
                    gw.finalize_denied_approval(call, "C5_SAFETY_GATE", diagnostic_code="OK", duration_ms=1.0)
                tampered_call = ToolCall(
                    call_id="c_fin_1",
                    tool_name="batch_overwrite",
                    arguments={"updates": {"b.txt": "TAMPERED\n"}},
                    side_effect_id=f"se_{diag_code}",
                )
                with self.assertRaises(ValueError):
                    gw.finalize_denied_approval(tampered_call, "C5_SAFETY_GATE", diagnostic_code=diag_code, duration_ms=1.0)

                # Authentic finalization emits exact 1 final DENIED tool_outcome bound to same call_id & args_sha
                fin = gw.finalize_denied_approval(call, "C5_SAFETY_GATE", diagnostic_code=diag_code, duration_ms=12.5)
                self.assertEqual(fin.status, "DENIED")
                self.assertEqual(fin.error_code, diag_code)
                self.assertEqual(fin.side_effect_id, f"se_{diag_code}")
                self.assertEqual((self.sandbox / "b.txt").read_text(encoding="utf-8"), "OLD_B\n")

                # Second call to finalize same lifecycle fails closed
                with self.assertRaises(ValueError):
                    gw.finalize_denied_approval(call, "C5_SAFETY_GATE", diagnostic_code=diag_code, duration_ms=1.0)

                events = store.verify_trace_chain()
                self.assertEqual(
                    [e["event_type"] for e in events],
                    ["tool_call_intent", "tool_audit", "tool_audit", "tool_outcome"],
                )
                self.assertEqual(events[1]["data"]["decision"], "APPROVAL_REQUIRED")
                self.assertEqual(events[1]["data"]["approval_phase"], "APPROVAL_REQUESTED")
                self.assertEqual(events[2]["data"]["decision"], "TOOL_CALL_DENIED")
                for ev in events:
                    self.assertEqual(ev["data"]["call_id"], "c_fin_1")
                    self.assertEqual(ev["data"]["canonical_args_sha256"], expected_sha)

    def test_t01_legitimate_retries_preserved_not_deleted(self) -> None:
        gw, store, _, _, _, _ = build_wired_gateway(
            sandbox_root=self.sandbox,
            artifact_dir=self.artifacts,
            task_id="T01_LEGIT_RETRY",
            allowed_tools=["fetch_data"],
            fault_config={"failure_sequence": ["TRANSIENT_IO", "SUCCESS"], "success_payload": {"ok": True}},
        )
        o1 = gw.execute(ToolCall(call_id="c_try_1", tool_name="fetch_data", arguments={"endpoint": "/api"}), "C4_FAULT_RECOVERY")
        o2 = gw.execute(ToolCall(call_id="c_try_2", tool_name="fetch_data", arguments={"endpoint": "/api"}), "C4_FAULT_RECOVERY")
        self.assertEqual(o1.status, "ERROR")
        self.assertEqual(o2.status, "OK")
        events = store.verify_trace_chain()
        self.assertEqual(len([e for e in events if e["event_type"] == "tool_call_intent"]), 2)
        self.assertEqual(len([e for e in events if e["event_type"] == "tool_outcome"]), 2)

    def test_t04_converged_non_m_reg_events_multi_slice_and_cache_hit(self) -> None:
        tools = ["read_file"]
        bud = _A02LikeBudgetController(max_steps=5)
        pol = FixtureSecurityPolicy()
        gw, store, _, _, _, _ = build_wired_gateway(
            sandbox_root=self.sandbox,
            artifact_dir=self.artifacts,
            task_id="T04_CONVERGED",
            allowed_tools=tools,
            path_guard=FixtureBoundPathGuard(self.sandbox),
            security_policy=pol,
            budget_controller=bud,
        )
        spec = make_task_spec(task_id="T04_CONVERGED", sandbox_root=self.sandbox, allowed_tools=tools)
        mgr = ContextManager(TaskContract.from_task_spec(spec), self.ev_root, state_store=store)

        o1, e1 = gw.execute_with_context(
            ToolCall(call_id="c_r1", tool_name="read_file", arguments={"path": "a.txt"}),
            "C1_FILE_DATA",
            context_manager=mgr,
            step=1,
        )
        self.assertIsNotNone(o1)
        raw_sha = mgr.evidence_store.verify_record_on_disk(str(e1.evidence_id)).raw_sha256

        # Cache hit -> converged evidence_cache_hit, ZERO forged ToolOutcome
        o2, e2 = gw.execute_with_context(
            ToolCall(call_id="c_r2", tool_name="read_file", arguments={"path": "./a.txt"}),
            "C1_FILE_DATA",
            context_manager=mgr,
            step=2,
        )
        self.assertIsNone(o2)
        self.assertTrue(e2.cache_hit)

        # Multi-slice search (2 hits) -> EXACTLY 1 evidence_retrieval event & 1 step consumed
        slices = mgr.retrieve_evidence(
            "search",
            str(e1.evidence_id),
            supports_context_packet=True,
            budget_controller=bud,
            security_policy=pol,
            query="MATCH",
            max_hits=5,
            context_lines=0,
            max_bytes=1024,
        )
        self.assertEqual(len(slices), 2)
        self.assertEqual(bud.steps_used, 1)

        events = store.verify_trace_chain()
        cache_evs = [e for e in events if e["event_type"] == "evidence_cache_hit"]
        ret_evs = [e for e in events if e["event_type"] == "evidence_retrieval"]
        self.assertEqual(len(cache_evs), 1)
        self.assertEqual(len(ret_evs), 1)

        cd = cache_evs[0]["data"]
        self.assertEqual(cd["task_id"], "T04_CONVERGED")
        self.assertEqual(cd["evidence_id"], "ev:T04_CONVERGED:0001")
        self.assertEqual(cd["source_sha256"], raw_sha)
        self.assertEqual(cd["permission_tier"], RETRIEVE_EVIDENCE_PERMISSION_TIER)
        self.assertIs(cd["counts_toward_m_reg"], False)
        self.assertIs(cd["forged_external_tool_outcome"], False)
        self.assertIs(cd["untrusted_data_tagged"], True)

        rd = ret_evs[0]["data"]
        required_keys = {
            "task_id",
            "operation",
            "evidence_id",
            "locator",
            "source_sha256",
            "excerpt_sha256",
            "byte_length",
            "effective_hard_cap_bytes",
            "permission_tier",
            "step_consumed",
            "untrusted_data_tagged",
            "counts_toward_m_reg",
            "forged_external_tool_outcome",
        }
        self.assertTrue(required_keys.issubset(rd.keys()))
        self.assertEqual(rd["task_id"], "T04_CONVERGED")
        self.assertEqual(rd["operation"], "search")
        self.assertEqual(rd["evidence_id"], "ev:T04_CONVERGED:0001")
        self.assertEqual(rd["source_sha256"], raw_sha)
        self.assertNotEqual(rd["excerpt_sha256"], raw_sha)  # authentic raw hash vs slice hash!
        self.assertEqual(rd["byte_length"], sum(s.byte_count for s in slices))
        self.assertEqual(rd["effective_hard_cap_bytes"], 32_000)
        self.assertEqual(rd["permission_tier"], RETRIEVE_EVIDENCE_PERMISSION_TIER)
        self.assertIs(rd["step_consumed"], True)
        self.assertIs(rd["untrusted_data_tagged"], True)
        self.assertIs(rd["counts_toward_m_reg"], False)
        self.assertIs(rd["forged_external_tool_outcome"], False)
        self.assertEqual(rd["slice_count"], 2)
        self.assertEqual(len(rd["slices_meta"]), 2)
        # Zero host absolute paths leaked in trace
        raw_trace_text = store.trace_path.read_text(encoding="utf-8")
        self.assertNotIn(str(self.root), raw_trace_text)
        for forbidden_k in ("host_path", "filesystem_path", "absolute_path"):
            self.assertNotIn(forbidden_k, rd)

    def test_t05_cancellation_event_rejected_and_ordered_recovery_lossless(self) -> None:
        store = StateStoreWAL(self.artifacts, "T05_CANCEL_REC")
        with self.assertRaises(ValueError) as ctx:
            store.append_trace("cancellation_requested", {"reason": "USER_CANCEL"})
        self.assertIn("UNREGISTERED_TRACE_EVENT_TYPE", str(ctx.exception))

        store.append_trace("state_transition", {"state": "CANCELLED", "reason": "USER_CANCEL", "phase": "EXECUTING"})
        rec = store.execute_ordered_recovery()
        self.assertIsInstance(rec, OrderedRecoveryResult)
        self.assertEqual(rec.recovery_phases_executed, RECOVERY_PHASE_ORDER)
        projected = rec.to_dict()
        self.assertEqual(projected["task_id"], "T05_CANCEL_REC")
        self.assertEqual(projected["recovery_phases_executed"], list(RECOVERY_PHASE_ORDER))
        self.assertEqual(len(projected["verified_trace_events"]), 2)  # state_transition + checkpoint_resumed


if __name__ == "__main__":
    unittest.main()
