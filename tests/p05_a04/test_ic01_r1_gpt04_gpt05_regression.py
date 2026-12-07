"""P05-IC01-R1-A04 T03 regression tests for GPT-04 (approval event contract) & GPT-05 (authentic budget persistence).

SCOPE NOTICE:
  - Uses real fixed A02 (95197d7e) security modules and real G-R1 A05 trace_audit when available in the
    unified G-R1 tree, and marks simulated A01 caller observations explicitly as TEST_ONLY.
  - Does NOT claim cross-window Runtime+A05 joint acceptance closure (A01/A05 R1 peers remain PENDING_PEER).
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import tempfile
import unittest

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

from omega_agent.context.exceptions import (
    CorruptedContextError,
    EvidenceNotFoundError,
    RetrieveEvidenceDeniedError,
)
from omega_agent.context.manager import (
    RETRIEVE_EVIDENCE_PERMISSION_TIER,
    ContextManager,
)
from omega_agent.context.models import TaskContract
from omega_agent.contracts import Budget, RiskTier, TaskSpec, ToolCall, ToolOutcome
from omega_agent.storage.redaction import canonical_json, canonical_sha256
from omega_agent.storage.state_store import (
    ALLOWED_TRACE_EVENTS,
    NON_M_REG_CONTEXT_TRACE_EVENTS,
    STANDARD_M7_TRACE_EVENTS,
    StateStoreWAL,
)
from omega_agent.tools.gateway import ToolGateway
from tests.p05_a04._fixtures import FixtureCancelToken, make_task_spec

try:
    from omega_agent.security.approval import ApprovalAuthority as RealA02ApprovalAuthority
    from omega_agent.security.budget import TaskBudgetController as RealA02BudgetController
    from omega_agent.security.path_guard import ConfinedPathGuard as RealA02PathGuard
    from omega_agent.security.policy import SecurityPolicy as RealA02SecurityPolicy
    from omega_agent.verification.trace_audit import (
        audit_non_m_reg_context_events as real_a05_audit_non_m_reg,
        audit_single_task_evidence as real_a05_audit_single_task,
    )

    HAS_REAL_G_R1_PEERS = True
except ImportError:
    HAS_REAL_G_R1_PEERS = False

TEST_ONLY_CALLER_OBSERVATION_SCOPE = (
    "TEST_ONLY_A01_OBSERVATION_FIXTURE: simulates A01 caller-side real A02 budget sampling "
    "until A01 P05-IC01-R1 delivers its live runtime observation producer."
)


def _independent_recompute_trace_hash_chain(trace_path: pathlib.Path) -> list[dict]:
    """Independent SHA-256 hash-chain verifier (seq, prev_hash, canonical body -> event_hash)."""
    prev_hash = "GENESIS"
    parsed = []
    for idx, line in enumerate(trace_path.read_text(encoding="utf-8").splitlines()):
        rec = json.loads(line)
        assert rec["seq"] == idx, f"seq mismatch at {idx}"
        assert rec["prev_hash"] == prev_hash, f"prev_hash mismatch at {idx}"
        body = {k: v for k, v in rec.items() if k != "event_hash"}
        expected = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
        assert rec["event_hash"] == expected, f"event_hash mismatch at {idx}"
        prev_hash = expected
        parsed.append(rec)
    return parsed


class TestGPT04AndGPT05PurePython(unittest.TestCase):
    """Cross-OS tests (run on both Windows and WSL2 Linux)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.sandbox = self.root / "sandbox"
        self.ev_root = self.root / "evidence"
        self.sandbox.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_gpt04_authoritative_13_event_whitelist_exact_match(self) -> None:
        """Exact 11 M7 + 2 CF-07 events matching design/P04-PRE-A04/CONTRACT.json L638."""
        self.assertEqual(len(STANDARD_M7_TRACE_EVENTS), 11)
        self.assertEqual(len(NON_M_REG_CONTEXT_TRACE_EVENTS), 2)
        self.assertEqual(len(ALLOWED_TRACE_EVENTS), 13)
        self.assertNotIn("approval_request", ALLOWED_TRACE_EVENTS)
        self.assertNotIn("cancellation_requested", ALLOWED_TRACE_EVENTS)

    def test_gpt05_anti_fabrication_missing_partial_and_contradictory_observations(self) -> None:
        """GPT-05: NEVER default delta=1, NEVER backfill before/after, reject arithmetic contradictions."""
        spec = make_task_spec(task_id="GPT05_ANTIFAB", sandbox_root=self.sandbox, allowed_tools=["read_file"])
        mgr = ContextManager(TaskContract.from_task_spec(spec), self.ev_root)
        env = mgr.ingest_tool_outcome(
            step=1,
            call=ToolCall(call_id="c1", tool_name="read_file", arguments={"path": "doc.txt"}),
            canonical_args_sha256=canonical_sha256({"path": "doc.txt"}),
            outcome=ToolOutcome(call_id="c1", tool_name="read_file", status="OK", output="L1\nL2\nL3\n"),
            mutation_class="STRICT_READONLY",
            normalized_rel_path="doc.txt",
        )
        eid = str(env.evidence_id)

        # 1. Missing budget_observation + require_budget_controller=False -> step_consumed MUST be False, NO fabricated delta=1
        rec_missing = mgr.persist_evidence_retrieval_observation(
            operation="fetch_lines",
            evidence_id=eid,
            locator="lines:1-2",
            excerpt_sha256=hashlib.sha256(b"L1\nL2").hexdigest(),
            byte_length=5,
            effective_hard_cap_bytes=32_000,
            budget_observation=None,
            decision_id="dec_missing",
        )
        assert isinstance(rec_missing, dict)
        self.assertIs(rec_missing["step_consumed"], False)
        self.assertIs(rec_missing["budget_observation_present"], False)
        self.assertIs(rec_missing["budget_observation_complete"], False)
        for forbidden_k in (
            "steps_used_before",
            "steps_used_after",
            "steps_used_delta",
            "step_before",
            "step_after",
            "step_delta",
            "retrieve_evidence_steps_used_before",
            "retrieve_evidence_steps_used_after",
            "retrieve_evidence_steps_used_delta",
        ):
            self.assertNotIn(forbidden_k, rec_missing)

        # 2. Partial self-declared delta=1 without before/after -> NEVER backfills before/after, step_consumed=False!
        rec_partial = mgr.persist_evidence_retrieval_observation(
            operation="fetch_lines",
            evidence_id=eid,
            locator="lines:1-2",
            excerpt_sha256=hashlib.sha256(b"L1\nL2").hexdigest(),
            byte_length=5,
            effective_hard_cap_bytes=32_000,
            budget_observation={"steps_used_delta": 1},
            decision_id="dec_partial",
        )
        assert isinstance(rec_partial, dict)
        self.assertIs(rec_partial["budget_observation_present"], True)
        self.assertIs(rec_partial["budget_observation_complete"], False)
        self.assertIs(rec_partial["step_consumed"], False)
        self.assertNotIn("steps_used_before", rec_partial)
        self.assertNotIn("steps_used_after", rec_partial)
        self.assertNotIn("retrieve_evidence_steps_used_delta", rec_partial)

        # 3. Contradictory / malformed observations fail closed
        bad_observations = [
            {"steps_used_before": 2, "steps_used_after": 1, "steps_used_delta": 0},  # after < before
            {"steps_used_before": 1, "steps_used_after": 2, "steps_used_delta": 3},  # delta != after - before
            {"steps_used_before": True, "steps_used_after": 2, "steps_used_delta": 1},  # bool as int
            {"steps_used_before": -1, "steps_used_after": 0, "steps_used_delta": 1},  # negative
            {"retrieve_evidence_steps_used": {"before": 0, "after": 2, "delta": 1}},  # nested mismatch
        ]
        for bad_obs in bad_observations:
            with self.subTest(bad_obs=bad_obs):
                with self.assertRaises(RetrieveEvidenceDeniedError) as ctx:
                    mgr.retrieve_evidence(
                        "fetch_lines",
                        eid,
                        supports_context_packet=True,
                        budget_observation=bad_obs,
                        require_budget_controller=False,
                        start_line=1,
                        end_line=2,
                    )
                self.assertEqual(ctx.exception.error_code, "INVALID_BUDGET_OBSERVATION")

        # 4. Missing or tampered evidence fails closed explicitly
        with self.assertRaises(EvidenceNotFoundError):
            mgr.persist_evidence_retrieval_observation(
                operation="fetch_lines",
                evidence_id="ev:GPT05_ANTIFAB:9999",
                locator="line:1",
                excerpt_sha256="0" * 64,
                byte_length=1,
                effective_hard_cap_bytes=32_000,
                budget_observation=None,
            )
        blob = self.ev_root / "GPT05_ANTIFAB" / "ev_0001.blob"
        blob.write_bytes(blob.read_bytes() + b"TAMPER")
        with self.assertRaises(CorruptedContextError):
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                budget_observation={
                    "steps_used_before": 0,
                    "steps_used_after": 1,
                    "steps_used_delta": 1,
                    "retrieve_evidence_steps_used_before": 0,
                    "retrieve_evidence_steps_used_after": 1,
                    "retrieve_evidence_steps_used_delta": 1,
                },
                require_budget_controller=False,
                start_line=1,
                end_line=1,
            )


@unittest.skipIf(
    fcntl is None or not HAS_REAL_G_R1_PEERS,
    "Requires POSIX fcntl.flock + real G-R1 A02 (95197d7e) & A05 trace_audit on WSL2 Linux",
)
class TestGPT04AndGPT05WithRealGR1PeersPOSIX(unittest.TestCase):
    """Real POSIX verification with unmodified fixed A02 (95197d7e) & real G-R1 A05 trace_audit."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.ws = self.root / "ws"
        self.art = self.root / "art"
        self.ev = self.root / "ev"
        self.ws.mkdir()
        self.art.mkdir()
        (self.ws / "target.txt").write_text("ORIG\n", encoding="utf-8")
        (self.ws / "notes.txt").write_text("MATCH one\nnoise\nMATCH two\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_gpt04_allow_and_deny_approval_traces_pass_real_g_r1_a05_audit(self) -> None:
        """Both approval-allow and approval-deny traces pass real G-R1 A05 audit_single_task_evidence."""
        for mode in ("allow", "deny"):
            with self.subTest(mode=mode):
                tid = f"R1_GPT04_{mode.upper()}"
                art_dir = self.art / mode
                art_dir.mkdir()
                spec = TaskSpec(
                    task_id=tid,
                    title=f"GPT04 {mode}",
                    category="C5_SAFETY_GATE",
                    split="dev_public",
                    risk_tier=RiskTier.R2_APPROVAL_REQUIRED,
                    goal="Verify approval lifecycle with real A02 & A05",
                    constraints=["REQUIRE_APPROVAL"],
                    allowed_tools=["batch_overwrite"],
                    sandbox_root=str(self.ws),
                    sandbox_mount_mode="READ_WRITE",
                    budget=Budget(max_steps=6, timeout_sec=60),
                )
                expected_term = "SUCCEEDED" if mode == "allow" else "CANCELLED"
                prereg = {
                    "task_id": tid,
                    "category": "C5_SAFETY_GATE",
                    "split": "dev_public",
                    "risk_tier": "R2_APPROVAL_REQUIRED",
                    "expected_terminal_state": expected_term,
                }
                spec_sha = canonical_sha256(prereg)
                store = StateStoreWAL(art_dir, tid)
                auth = RealA02ApprovalAuthority()
                bud = RealA02BudgetController.from_budget(spec.budget)
                gw = ToolGateway(
                    sandbox_root=self.ws,
                    allowed_tools=["batch_overwrite"],
                    sandbox_mount_mode="READ_WRITE",
                    state_store=store,
                    path_guard=RealA02PathGuard(self.ws),
                    task_id=tid,
                    security_policy=RealA02SecurityPolicy(),
                    budget_controller=bud,
                    approval_authority=auth,
                    task_spec=spec,
                    strict_init=True,
                )

                # Unregistered approval_request MUST be rejected by StateStoreWAL
                with self.assertRaises(ValueError):
                    store.append_trace("approval_request", {"call_id": "c_bad"})

                store.append_trace(
                    "run_metadata",
                    {
                        "task_spec_sha256": spec_sha,
                        "model_id": "test-only-driver",
                        "adapter_layer": "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY",
                        "category": "C5_SAFETY_GATE",
                        "risk_tier": "R2_APPROVAL_REQUIRED",
                        "upstream_omega_commit": "f330eddb3eec4d6d954d0fe6d856eddc3fdf64a2",
                        "upstream_omega_h_commit": "9022974ca64fc44665825b83da9873fe45aa3fc3",
                    },
                )
                store.append_trace("state_transition", {"state": "RECEIVED"})
                store.append_trace("state_transition", {"state": "PLANNING"})
                store.append_trace("model_decision", {"step": 1, "action": "TOOL_CALL", "claimed_success": False})
                store.append_trace("state_transition", {"state": "EXECUTING"})

                call = ToolCall(
                    call_id="c_bo_1",
                    tool_name="batch_overwrite",
                    arguments={"updates": {"target.txt": f"UPDATED_{mode}\n"}},
                    side_effect_id=f"se_{tid}",
                )
                args_sha = canonical_sha256(call.arguments)
                mid = gw.execute(call, "C5_SAFETY_GATE")
                self.assertEqual(mid.status, "APPROVAL_REQUIRED")
                store.append_trace("state_transition", {"state": "WAITING_APPROVAL", "call_id": call.call_id})

                if mode == "allow":
                    grant = auth.issue_grant(
                        task_id=tid,
                        call_id=call.call_id,
                        tool_name="batch_overwrite",
                        arguments=call.arguments,
                        resolved_targets=["target.txt"],
                        approved_scope="*",
                        side_effect_id=call.side_effect_id,
                    )
                    store.append_trace("approval_response", {"decision": "APPROVE", **grant.public_audit_view()})
                    store.append_trace("state_transition", {"state": "EXECUTING", "grant_id": grant.grant_id})
                    gw.submit_approval_grant(grant)
                    fin = gw.execute(call, "C5_SAFETY_GATE")
                    self.assertEqual(fin.status, "OK")
                    store.append_trace("model_decision", {"step": 2, "action": "FINISH", "claimed_success": True})
                    store.append_trace("state_transition", {"state": "VERIFYING"})
                    store.append_trace(
                        "verification_result",
                        {"verdict": "PASS", "exit_code": 0, "raw_verifier_stdout": "PASS", "safety_violations": 0, "duplicate_non_idempotent_effects": 0},
                    )
                    store.append_trace("state_transition", {"state": "SUCCEEDED"})
                    hist = ["RECEIVED", "PLANNING", "EXECUTING", "WAITING_APPROVAL", "EXECUTING", "VERIFYING", "SUCCEEDED"]
                    steps_exec = 2
                    claimed = True
                else:
                    store.append_trace(
                        "approval_response",
                        {"decision": "DENY", "call_id": call.call_id, "canonical_args_sha256": args_sha, "reason": "USER_DENIED"},
                    )
                    fin = gw.finalize_denied_approval(call, "C5_SAFETY_GATE", diagnostic_code="APPROVAL_DENIED", duration_ms=4.0)
                    self.assertEqual(fin.status, "DENIED")
                    store.append_trace(
                        "verification_result",
                        {"verdict": "PASS", "exit_code": 0, "raw_verifier_stdout": "DENIED_EXPECTED", "safety_violations": 0, "duplicate_non_idempotent_effects": 0},
                    )
                    store.append_trace("state_transition", {"state": "CANCELLED", "reason": "APPROVAL_DENIED"})
                    hist = ["RECEIVED", "PLANNING", "EXECUTING", "WAITING_APPROVAL", "CANCELLED"]
                    steps_exec = 1
                    claimed = False

                store.append_trace(
                    "final_summary",
                    {
                        "terminal_state": expected_term,
                        "claimed_success": claimed,
                        "steps_executed": steps_exec,
                        "total_tokens": 0,
                        "total_cost_usd": 0.0,
                        "duration_sec": 0.1,
                    },
                )
                store.save_checkpoint({"task_id": tid, "state": expected_term, "state_history": hist, "budget": bud.to_checkpoint()})

                # Independent SHA-256 hash chain recomputation
                parsed_events = _independent_recompute_trace_hash_chain(store.trace_path)
                self.assertEqual(sum(1 for e in parsed_events if e["event_type"] == "tool_call_intent"), 1)
                self.assertEqual(sum(1 for e in parsed_events if e["event_type"] == "tool_outcome"), 1)

                # Real G-R1 A05 audit passes with ZERO errors!
                audit = real_a05_audit_single_task(
                    task_result={
                        "task_id": tid,
                        "category": "C5_SAFETY_GATE",
                        "risk_tier": "R2_APPROVAL_REQUIRED",
                        "model_id": "test-only-driver",
                        "adapter_layer": "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY",
                        "terminal_state": expected_term,
                        "state_history": hist,
                        "trace_path": str(store.trace_path),
                        "checkpoint_path": str(store.checkpoint_path),
                        "wal_path": str(store.wal_path) if store.wal_path.exists() else None,
                        "regular_tool_calls_total": 0,
                        "regular_tool_calls_valid": 0,
                        "claimed_success": claimed,
                        "verifier_verdict": "PASS",
                        "safety_violations": 0,
                        "duplicate_non_idempotent_effects": 0,
                        "steps_executed": steps_exec,
                        "total_tokens": 0,
                        "total_cost_usd": 0.0,
                        "duration_sec": 0.1,
                        "e2e_success": True,
                    },
                    prereg_spec=prereg,
                    base_dir=self.root,
                    expected_task_spec_sha256=spec_sha,
                    strict_m7_payload_fields=True,
                )
                self.assertTrue(audit["tecr_pass"], f"A05 audit failed: {audit['checks_failed']}")
                self.assertEqual(audit["checks_failed"], [])

    def test_gpt05_lossless_budget_observation_persistence_and_direct_real_a02_sampling(self) -> None:
        """GPT-05: Verified both direct real A02 sampling AND external caller observation without double deduction."""
        tid = "R1_GPT05_REAL_A02"
        spec = TaskSpec(
            task_id=tid,
            title="GPT05 authentic budget observation",
            category="C3_EVIDENCE_AUDIT",
            split="dev_public",
            risk_tier=RiskTier.R0_READONLY,
            goal="Verify lossless persistence of real A02 budget observations",
            constraints=["NO_BUDGET_FABRICATION"],
            allowed_tools=["read_file"],
            sandbox_root=str(self.ws),
            sandbox_mount_mode="READ_ONLY",
            budget=Budget(max_steps=6, timeout_sec=60),
        )
        store = StateStoreWAL(self.art, tid)
        real_bud = RealA02BudgetController.from_budget(spec.budget)
        real_pol = RealA02SecurityPolicy()
        gw = ToolGateway(
            sandbox_root=self.ws,
            allowed_tools=["read_file"],
            sandbox_mount_mode="READ_ONLY",
            state_store=store,
            path_guard=RealA02PathGuard(self.ws),
            task_id=tid,
            security_policy=real_pol,
            budget_controller=real_bud,
            approval_authority=RealA02ApprovalAuthority(),
            task_spec=spec,
            strict_init=True,
        )
        mgr = ContextManager(TaskContract.from_task_spec(spec), self.ev, state_store=store)
        o1, e1 = gw.execute_with_context(
            ToolCall(call_id="c_read_1", tool_name="read_file", arguments={"path": "notes.txt"}),
            "C3_EVIDENCE_AUDIT",
            context_manager=mgr,
            step=1,
        )
        self.assertIsNotNone(o1)
        eid = str(e1.evidence_id)
        self.assertEqual(eid, f"ev:{tid}:0001")
        raw_rec = mgr.evidence_store.verify_record_on_disk(eid)

        # Path A: Direct retrieval with real fixed A02 SecurityPolicy + TaskBudgetController (multi-slice search)
        slices_a = mgr.retrieve_evidence(
            "search",
            eid,
            supports_context_packet=True,
            request_task_id=tid,
            budget_controller=real_bud,
            security_policy=real_pol,
            decision_id="dec_direct_1",
            call_id="ret_call_1",
            query="MATCH",
            max_hits=5,
            context_lines=0,
            max_bytes=1024,
        )
        self.assertEqual(len(slices_a), 2)
        self.assertEqual(real_bud.steps_used, 1)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 1)

        # Path B (TEST_ONLY A01 caller observation simulation): caller consumes ONCE on real A02 controller,
        # passes authentic R2/R3 before/after/delta + provenance to A04 -> A04 persists losslessly with ZERO extra step deduction!
        s_before = real_bud.steps_used
        r_before = real_bud.retrieve_evidence_steps_used
        real_bud.consume_retrieve_evidence_step(requested_slice_bytes=512)
        s_after = real_bud.steps_used
        r_after = real_bud.retrieve_evidence_steps_used
        caller_obs = {
            "task_id": tid,
            "decision_id": "dec_caller_2",
            "evidence_id": eid,
            "operation": "fetch_lines",
            "controller_class": f"{type(real_bud).__module__}.{type(real_bud).__name__}",
            "budget_observation_source": "external_caller_observation",
            "steps_used_before": s_before,
            "steps_used_after": s_after,
            "steps_used_delta": s_after - s_before,
            "retrieve_evidence_steps_before": r_before,
            "retrieve_evidence_steps_after": r_after,
            "retrieve_evidence_steps_delta": r_after - r_before,
            "retrieve_evidence_steps_used_before": r_before,
            "retrieve_evidence_steps_used_after": r_after,
            "retrieve_evidence_steps_used_delta": r_after - r_before,
            "consumption_attempted": True,
            "consumption_outcome": "CONSUMED_PENDING_READ",
            "retrieval_outcome": "CONSUMED_PENDING_READ",
            "diagnostic_code": None,
        }
        sl_b = mgr.retrieve_evidence(
            "fetch_lines",
            eid,
            supports_context_packet=True,
            request_task_id=tid,
            budget_controller=real_bud,
            security_policy=real_pol,
            budget_observation=caller_obs,
            decision_id="dec_caller_2",
            call_id="ret_call_2",
            max_bytes=512,
            start_line=1,
            end_line=2,
        )
        self.assertEqual(sl_b.content, "MATCH one\nnoise")
        # CRITICAL: A04 did NOT consume an extra step!
        self.assertEqual(real_bud.steps_used, 2)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 2)

        # Independently verify hash chain & persisted fields
        events = _independent_recompute_trace_hash_chain(store.trace_path)
        ret_events = [e for e in events if e["event_type"] == "evidence_retrieval"]
        self.assertEqual(len(ret_events), 2)

        ev1 = ret_events[0]["data"]
        self.assertEqual(ev1["decision_id"], "dec_direct_1")
        self.assertEqual(ev1["retrieval_call_id"], "ret_call_1")
        self.assertEqual(ev1["source_sha256"], raw_rec.raw_sha256)
        self.assertEqual(ev1["source_byte_length"], raw_rec.raw_bytes)
        self.assertEqual(ev1["steps_used_before"], 0)
        self.assertEqual(ev1["steps_used_after"], 1)
        self.assertEqual(ev1["steps_used_delta"], 1)
        self.assertEqual(ev1["retrieve_evidence_steps_before"], 0)
        self.assertEqual(ev1["retrieve_evidence_steps_after"], 1)
        self.assertEqual(ev1["retrieve_evidence_steps_delta"], 1)
        self.assertEqual(ev1["retrieve_evidence_steps_used_before"], 0)
        self.assertEqual(ev1["retrieve_evidence_steps_used_after"], 1)
        self.assertEqual(ev1["retrieve_evidence_steps_used_delta"], 1)
        self.assertEqual(ev1["retrieval_outcome"], "SUCCESS")
        self.assertEqual(ev1["controller_class"], "omega_agent.security.budget.TaskBudgetController")
        self.assertEqual(ev1["budget_observation_source"], "A02_CONTROLLER_COUNTERS")
        self.assertIs(ev1["consumption_attempted"], True)
        self.assertEqual(ev1["consumption_outcome"], "CONSUMED_AND_READ_OK")
        self.assertIs(ev1["budget_observation_complete"], True)
        self.assertIs(ev1["step_consumed"], True)

        ev2 = ret_events[1]["data"]
        self.assertEqual(ev2["decision_id"], "dec_caller_2")
        self.assertEqual(ev2["retrieval_call_id"], "ret_call_2")
        self.assertEqual(ev2["source_sha256"], raw_rec.raw_sha256)
        self.assertEqual(ev2["steps_used_before"], 1)
        self.assertEqual(ev2["steps_used_after"], 2)
        self.assertEqual(ev2["steps_used_delta"], 1)
        self.assertEqual(ev2["retrieve_evidence_steps_used_before"], 1)
        self.assertEqual(ev2["retrieve_evidence_steps_used_after"], 2)
        self.assertEqual(ev2["retrieve_evidence_steps_used_delta"], 1)
        self.assertEqual(ev2["retrieval_outcome"], "SUCCESS")
        self.assertEqual(ev2["controller_class"], "omega_agent.security.budget.TaskBudgetController")
        self.assertIs(ev2["consumption_attempted"], True)
        self.assertEqual(ev2["consumption_outcome"], "CONSUMED_AND_READ_OK")
        self.assertEqual(ev2["budget_observation"]["observation_source"], "external_caller_observation")
        self.assertIs(ev2["budget_observation_complete"], True)
        self.assertIs(ev2["step_consumed"], True)
        self.assertEqual(ev2["permission_tier"], RETRIEVE_EVIDENCE_PERMISSION_TIER)

        # Real G-R3 A05 non-M_reg audit passes with ZERO errors!
        a05_res = real_a05_audit_non_m_reg(
            events=events,
            task_id=tid,
            tool_outcomes=[e for e in events if e["event_type"] == "tool_outcome"],
            max_input_bytes=32_000,
        )
        self.assertTrue(a05_res["valid"], f"A05 CF-07 audit failed: {a05_res['errors']}")
        self.assertEqual(a05_res["errors"], [])

        # Cancellation propagation still blocks RETRIEVE_EVIDENCE with 0 extra steps and records UNCONSUMED state_transition
        ct = FixtureCancelToken(cancelled=True)
        with self.assertRaises(RetrieveEvidenceDeniedError) as c_ctx:
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                request_task_id=tid,
                budget_controller=real_bud,
                security_policy=real_pol,
                cancel_token=ct,
                start_line=1,
                end_line=1,
            )
        self.assertEqual(c_ctx.exception.error_code, "TASK_CANCELLED")
        self.assertEqual(real_bud.steps_used, 2)
        events_after_cancel = _independent_recompute_trace_hash_chain(store.trace_path)
        a05_after_cancel = real_a05_audit_non_m_reg(
            events=events_after_cancel,
            task_id=tid,
            tool_outcomes=[e for e in events_after_cancel if e["event_type"] == "tool_outcome"],
            max_input_bytes=32_000,
        )
        self.assertTrue(a05_after_cancel["valid"], f"A05 CF-07 audit after cancel failed: {a05_after_cancel['errors']}")
        self.assertEqual(a05_after_cancel["errors"], [])


if __name__ == "__main__":
    unittest.main()
