"""P05-IC01-R3-A04 R2-GPT-04 direct retrieval authenticity & four-phase contract tests.

SCOPE & EPISTEMIC BOUNDARY NOTICE:
  - Tests A04 direct `ContextManager.retrieve_evidence()` against fixed A02 (`95197d7e`),
    fixed A04 `ToolGateway`/`StateStoreWAL`, and G-R3 A05 `audit_non_m_reg_context_events` (`ffe7caa0`),
    plus A01 external-metered path regression (`BudgetStepObservation`, `emit_trace=False`).
  - Passing G-R3 A05 `audit_non_m_reg_context_events` proves structural contract & direct-event
    consistency ONLY; it explicitly does NOT claim `official_real_runtime_budget_verified=True`
    (which requires Wave 1 A05 live observer + Wave 2 A01 runtime joint acceptance).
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
    CrossTaskAccessError,
    EvidenceNotFoundError,
    RetrieveEvidenceDeniedError,
)
from omega_agent.context.manager import (
    BUDGET_OBSERVATION_SOURCE_A02,
    BUDGET_OBSERVATION_SOURCE_NON_A02,
    RETRIEVE_EVIDENCE_PERMISSION_TIER,
    ContextManager,
)
from omega_agent.context.models import TaskContract
from omega_agent.contracts import Budget, RiskTier, TaskSpec, ToolCall, ToolOutcome
from omega_agent.storage.redaction import canonical_json, canonical_sha256
from omega_agent.storage.state_store import ALLOWED_TRACE_EVENTS, StateStoreWAL
from omega_agent.tools.gateway import ToolGateway
from tests.p05_a04._fixtures import FixtureBudgetController, FixtureCancelToken, make_task_spec

try:
    from omega_agent.runtime.model_adapter import BudgetStepObservation as RealA01BudgetStepObservation
    from omega_agent.security.approval import ApprovalAuthority as RealA02ApprovalAuthority
    from omega_agent.security.budget import TaskBudgetController as RealA02BudgetController
    from omega_agent.security.path_guard import ConfinedPathGuard as RealA02PathGuard
    from omega_agent.security.policy import SecurityPolicy as RealA02SecurityPolicy
    from omega_agent.verification.trace_audit import (
        audit_non_m_reg_context_events as real_a05_audit_non_m_reg,
    )

    HAS_REAL_G_R3_PEERS = True
except ImportError:
    HAS_REAL_G_R3_PEERS = False


def _independent_verify_hash_chain(trace_path: pathlib.Path) -> list[dict]:
    """Independent SHA-256 hash-chain verifier over raw trace.jsonl."""
    prev_hash = "GENESIS"
    parsed = []
    for idx, line in enumerate(trace_path.read_text(encoding="utf-8").splitlines()):
        rec = json.loads(line)
        assert rec["seq"] == idx, f"seq mismatch at {idx}"
        assert rec["prev_hash"] == prev_hash, f"prev_hash mismatch at {idx}"
        assert rec["event_type"] in ALLOWED_TRACE_EVENTS, f"non-whitelisted event {rec['event_type']}"
        body = {k: v for k, v in rec.items() if k != "event_hash"}
        expected = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
        assert rec["event_hash"] == expected, f"event_hash mismatch at {idx}"
        prev_hash = expected
        parsed.append(rec)
    return parsed


class _NoOpBudgetController:
    """Negative-control controller that returns without incrementing counters."""

    def __init__(self) -> None:
        self.max_steps = 5
        self.steps_used = 0
        self.retrieve_evidence_steps_used = 0
        self.max_input_bytes = 32_000

    def consume_retrieve_evidence_step(self, **_kwargs) -> int:
        return 32_000


class _DoubleChargeBudgetController:
    """Negative-control controller that erroneously deducts 2 steps for 1 retrieval."""

    def __init__(self) -> None:
        self.max_steps = 5
        self.steps_used = 0
        self.retrieve_evidence_steps_used = 0
        self.max_input_bytes = 32_000

    def consume_retrieve_evidence_step(self, **_kwargs) -> int:
        self.steps_used += 2
        self.retrieve_evidence_steps_used += 2
        return 32_000


class _MutateThenRaiseBudgetController:
    """Negative-control controller that mutates counters AND raises an error."""

    def __init__(self) -> None:
        self.max_steps = 5
        self.steps_used = 0
        self.retrieve_evidence_steps_used = 0
        self.max_input_bytes = 32_000

    def consume_retrieve_evidence_step(self, **_kwargs) -> int:
        self.steps_used += 1
        self.retrieve_evidence_steps_used += 1
        raise RuntimeError("boom_after_mutation")


class _InMemoryTraceCollector:
    """Pure-Python trace sink so cross-OS tests can verify exact payload fields on Windows & Linux."""

    def __init__(self) -> None:
        self.events: list[dict] = []

    def append_trace(self, event_type: str, data: dict) -> dict:
        assert event_type in ALLOWED_TRACE_EVENTS, f"Non-whitelisted event_type={event_type!r}"
        rec = {"seq": len(self.events), "event_type": event_type, "data": dict(data)}
        self.events.append(rec)
        return rec


class TestR3DirectRetrievalPurePython(unittest.TestCase):
    """Cross-OS tests (run on both Windows and WSL2 Linux)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.sandbox = self.root / "sandbox"
        self.ev_root = self.root / "evidence"
        self.sandbox.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_mgr_with_doc(self, tid: str = "R3_PURE_PY"):
        collector = _InMemoryTraceCollector()
        spec = make_task_spec(task_id=tid, sandbox_root=self.sandbox, allowed_tools=["read_file"])
        mgr = ContextManager(TaskContract.from_task_spec(spec), self.ev_root, state_store=collector)
        env = mgr.ingest_tool_outcome(
            step=1,
            call=ToolCall(call_id="c1", tool_name="read_file", arguments={"path": "doc.txt"}),
            canonical_args_sha256=canonical_sha256({"path": "doc.txt"}),
            outcome=ToolOutcome(
                call_id="c1",
                tool_name="read_file",
                status="OK",
                output="ALPHA line 1\nBETA line 2\nALPHA line 3\n",
            ),
            mutation_class="STRICT_READONLY",
            normalized_rel_path="doc.txt",
        )
        return mgr, collector, str(env.evidence_id)

    def test_r3_anti_fabrication_forbidden_sources_alias_conflicts_and_anomalous_consume(self) -> None:
        """Fail closed on forbidden sources, alias conflicts, phase conflicts, and anomalous consumption."""
        mgr, collector, eid = self._make_mgr_with_doc("R3_ANTIFAB")

        # 1. Forbidden self-declared / laundered observation sources rejected fail-closed
        for bad_src in (
            "SELF_DECLARED",
            "UNKNOWN",
            "MODEL_PROVIDED",
            "TRACE_COPY",
            "RUNTIME_LAST_BUDGET_OBSERVATIONS",
        ):
            with self.subTest(bad_src=bad_src):
                with self.assertRaises(RetrieveEvidenceDeniedError) as ctx:
                    mgr.retrieve_evidence(
                        "fetch_lines",
                        eid,
                        supports_context_packet=True,
                        budget_observation={
                            "budget_observation_source": bad_src,
                            "steps_used_before": 0,
                            "steps_used_after": 1,
                            "steps_used_delta": 1,
                            "retrieve_evidence_steps_before": 0,
                            "retrieve_evidence_steps_after": 1,
                            "retrieve_evidence_steps_delta": 1,
                        },
                        require_budget_controller=False,
                        emit_trace=False,
                        start_line=1,
                        end_line=2,
                    )
                self.assertEqual(ctx.exception.error_code, "INVALID_BUDGET_OBSERVATION")

        # 2. Alias conflict between retrieve_evidence_steps_* and retrieve_evidence_steps_used_* rejected
        with self.assertRaises(RetrieveEvidenceDeniedError) as alias_ctx:
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                budget_observation={
                    "steps_used_before": 0,
                    "steps_used_after": 1,
                    "steps_used_delta": 1,
                    "retrieve_evidence_steps_before": 0,
                    "retrieve_evidence_steps_used_before": 1,
                    "retrieve_evidence_steps_after": 1,
                    "retrieve_evidence_steps_delta": 1,
                },
                require_budget_controller=False,
                emit_trace=False,
                start_line=1,
                end_line=2,
            )
        self.assertEqual(alias_ctx.exception.error_code, "INVALID_BUDGET_OBSERVATION")

        # 3. Conflicting retrieval_outcome vs consumption_outcome rejected
        with self.assertRaises(RetrieveEvidenceDeniedError) as phase_ctx:
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                budget_observation={
                    "steps_used_before": 0,
                    "steps_used_after": 1,
                    "steps_used_delta": 1,
                    "retrieve_evidence_steps_before": 0,
                    "retrieve_evidence_steps_after": 1,
                    "retrieve_evidence_steps_delta": 1,
                    "retrieval_outcome": "SUCCESS",
                    "consumption_outcome": "DENIED_BEFORE_CONSUMPTION",
                },
                require_budget_controller=False,
                emit_trace=False,
                start_line=1,
                end_line=2,
            )
        self.assertEqual(phase_ctx.exception.error_code, "INVALID_BUDGET_OBSERVATION")

        # 4. Anomalous direct controllers (no-op delta=0, double-charge delta=2, mutate-then-raise) fail closed
        for bad_ctrl in (
            _NoOpBudgetController(),
            _DoubleChargeBudgetController(),
            _MutateThenRaiseBudgetController(),
        ):
            with self.subTest(controller=type(bad_ctrl).__name__):
                ev_count_before = len(collector.events)
                with self.assertRaises(RetrieveEvidenceDeniedError) as anom_ctx:
                    mgr.retrieve_evidence(
                        "fetch_lines",
                        eid,
                        supports_context_packet=True,
                        budget_controller=bad_ctrl,
                        start_line=1,
                        end_line=2,
                    )
                self.assertEqual(anom_ctx.exception.error_code, "RETRIEVE_EVIDENCE_BUDGET_CONSUMPTION_ANOMALY")
                # Must NEVER emit a false SUCCESS evidence_retrieval event!
                new_evs = collector.events[ev_count_before:]
                self.assertEqual([e for e in new_evs if e["event_type"] == "evidence_retrieval"], [])

    def test_r3_standalone_correlation_id_never_forges_model_decision(self) -> None:
        """Direct standalone calls without decision_id get distinct direct_retrieve IDs, never fake model_decision."""
        mgr, collector, eid = self._make_mgr_with_doc("R3_CORR")
        bud = FixtureBudgetController(max_steps=4)

        # Call 1 without decision_id
        mgr.retrieve_evidence(
            "fetch_lines",
            eid,
            supports_context_packet=True,
            budget_controller=bud,
            start_line=1,
            end_line=1,
        )
        # Call 2 without decision_id -> unique incremented correlation ID
        mgr.retrieve_evidence(
            "fetch_lines",
            eid,
            supports_context_packet=True,
            budget_controller=bud,
            start_line=2,
            end_line=2,
        )
        # Call 3 with caller-supplied decision_id -> preserved verbatim
        mgr.retrieve_evidence(
            "fetch_lines",
            eid,
            supports_context_packet=True,
            budget_controller=bud,
            decision_id="caller_supplied_dec_03",
            start_line=3,
            end_line=3,
        )

        self.assertEqual(len(collector.events), 3)
        d0, d1, d2 = (e["data"] for e in collector.events)

        self.assertEqual(d0["decision_id"], "direct_retrieve:R3_CORR:0001")
        self.assertEqual(d0["decision_id_source"], "STANDALONE_DIRECT_CORRELATION_ID_NOT_MODEL_DECISION")
        self.assertEqual(d0["invocation_mode"], "DIRECT_CONTEXT_MANAGER_STANDALONE_CALL")
        self.assertIs(d0["runtime_model_decision_backed"], False)
        self.assertEqual(d0["budget_observation_source"], BUDGET_OBSERVATION_SOURCE_NON_A02)
        self.assertEqual(d0["controller_class"], f"{type(bud).__module__}.{type(bud).__name__}")
        self.assertEqual(d0["retrieval_outcome"], "SUCCESS")
        self.assertIs(d0["consumption_attempted"], True)
        self.assertEqual(d0["consumption_outcome"], "CONSUMED_AND_READ_OK")

        self.assertEqual(d1["decision_id"], "direct_retrieve:R3_CORR:0002")
        self.assertNotEqual(d0["decision_id"], d1["decision_id"])

        self.assertEqual(d2["decision_id"], "caller_supplied_dec_03")
        self.assertEqual(d2["decision_id_source"], "CALLER_SUPPLIED")
        self.assertEqual(d2["invocation_mode"], "DIRECT_CONTEXT_MANAGER_CALL_WITH_CALLER_DECISION_ID")
        self.assertIs(d2["runtime_model_decision_backed"], False)

    def test_r3_external_metered_path_zero_trace_and_zero_extra_consume(self) -> None:
        """A01 external-metered path (`emit_trace=False`, `budget_observation`) emits 0 trace & consumes 0 steps."""
        mgr, collector, eid = self._make_mgr_with_doc("R3_EXT_PURE")
        raw_rec = mgr.evidence_store.verify_record_on_disk(eid)
        ext_obs = {
            "task_id": "R3_EXT_PURE",
            "decision_id": "dec:R3_EXT_PURE:turn-1:retrieve_evidence",
            "evidence_id": eid,
            "operation": "fetch_lines",
            "controller_class": "omega_agent.security.budget.TaskBudgetController",
            "budget_observation_source": BUDGET_OBSERVATION_SOURCE_A02,
            "steps_used_before": 0,
            "steps_used_after": 1,
            "steps_used_delta": 1,
            "retrieve_evidence_steps_before": 0,
            "retrieve_evidence_steps_after": 1,
            "retrieve_evidence_steps_delta": 1,
            "retrieve_evidence_steps_used_before": 0,
            "retrieve_evidence_steps_used_after": 1,
            "retrieve_evidence_steps_used_delta": 1,
            "consumption_attempted": True,
            "consumption_outcome": "CONSUMED_PENDING_READ",
            "retrieval_outcome": "CONSUMED_PENDING_READ",
            "diagnostic_code": None,
        }
        sl = mgr.retrieve_evidence(
            "fetch_lines",
            eid,
            supports_context_packet=True,
            request_task_id="R3_EXT_PURE",
            budget_controller=None,
            security_policy=None,
            require_budget_controller=False,
            budget_observation=ext_obs,
            decision_id="dec:R3_EXT_PURE:turn-1:retrieve_evidence",
            emit_trace=False,
            start_line=1,
            end_line=2,
            max_bytes=512,
        )
        self.assertEqual(sl.evidence_id, eid)
        self.assertEqual(sl.source_sha256, raw_rec.raw_sha256)
        self.assertEqual(sl.content, "ALPHA line 1\nBETA line 2")
        self.assertEqual(collector.events, [])


@unittest.skipIf(
    fcntl is None or not HAS_REAL_G_R3_PEERS,
    "Requires POSIX fcntl.flock + real G-R3 A01/A02/A05 modules on WSL2 Linux",
)
class TestR3DirectRetrievalWithRealGR3PeersPOSIX(unittest.TestCase):
    """Real POSIX verification with unmodified fixed A02 (95197d7e) & real G-R3 A05 trace_audit (ffe7caa0)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.ws = self.root / "ws"
        self.art = self.root / "art"
        self.ev = self.root / "ev"
        self.ws.mkdir()
        self.art.mkdir()
        (self.ws / "notes.txt").write_text("MATCH one\nmiddle\nMATCH two\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_wired_env(self, tid: str, *, max_steps: int = 6):
        art_dir = self.art / tid
        ev_dir = self.ev / tid
        art_dir.mkdir(parents=True, exist_ok=True)
        spec = TaskSpec(
            task_id=tid,
            title=f"R3 {tid}",
            category="C3_EVIDENCE_AUDIT",
            split="dev_public",
            risk_tier=RiskTier.R0_READONLY,
            goal="Verify authentic R2-C02/C03 direct retrieval events",
            constraints=["NO_BUDGET_FABRICATION"],
            allowed_tools=["read_file"],
            sandbox_root=str(self.ws),
            sandbox_mount_mode="READ_ONLY",
            budget=Budget(max_steps=max_steps, timeout_sec=60),
        )
        store = StateStoreWAL(art_dir, tid)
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
        mgr = ContextManager(TaskContract.from_task_spec(spec), ev_dir, state_store=store)
        o1, e1 = gw.execute_with_context(
            ToolCall(call_id="c_read_1", tool_name="read_file", arguments={"path": "notes.txt"}),
            "C3_EVIDENCE_AUDIT",
            context_manager=mgr,
            step=1,
        )
        assert o1 is not None and e1.evidence_id is not None
        return spec, store, real_bud, real_pol, mgr, str(e1.evidence_id)

    def test_r3_direct_success_multi_slice_last_lawful_step_and_exhaustion(self) -> None:
        """Real A02 direct SUCCESS (multi-slice), last lawful step (1->2/2), and exhaustion ADMISSION_DENIED."""
        tid = "R3_DIRECT_LAST_STEP"
        _, store, real_bud, real_pol, mgr, eid = self._build_wired_env(tid, max_steps=2)
        raw_rec = mgr.evidence_store.verify_record_on_disk(eid)

        # 1. Multi-slice search WITHOUT decision_id -> consumes step 0->1, standalone correlation ID
        slices = mgr.retrieve_evidence(
            "search",
            eid,
            supports_context_packet=True,
            request_task_id=tid,
            budget_controller=real_bud,
            security_policy=real_pol,
            query="MATCH",
            max_hits=5,
            context_lines=0,
            max_bytes=1024,
        )
        self.assertEqual(len(slices), 2)
        self.assertEqual(real_bud.steps_used, 1)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 1)

        # 2. Last lawful step (1->2 where max_steps=2) -> succeeds cleanly!
        sl_last = mgr.retrieve_evidence(
            "fetch_lines",
            eid,
            supports_context_packet=True,
            request_task_id=tid,
            budget_controller=real_bud,
            security_policy=real_pol,
            decision_id="caller_last_step_dec",
            start_line=1,
            end_line=2,
            max_bytes=512,
        )
        self.assertEqual(sl_last.content, "MATCH one\nmiddle")
        self.assertEqual(real_bud.steps_used, 2)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 2)

        # 3. Budget exhausted (2/2) -> A02 SecurityPolicy denies before consumption -> ADMISSION_DENIED (delta=0)
        with self.assertRaises(RetrieveEvidenceDeniedError) as exh_ctx:
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                request_task_id=tid,
                budget_controller=real_bud,
                security_policy=real_pol,
                start_line=1,
                end_line=1,
                max_bytes=512,
            )
        self.assertEqual(exh_ctx.exception.error_code, "MAX_STEPS_EXCEEDED")
        self.assertEqual(real_bud.steps_used, 2)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 2)

        # Independent hash chain + real G-R3 A05 structural audit
        events = _independent_verify_hash_chain(store.trace_path)
        ret_evs = [e for e in events if e["event_type"] == "evidence_retrieval"]
        st_evs = [e for e in events if e["event_type"] == "state_transition"]
        self.assertEqual(len(ret_evs), 2)
        self.assertEqual(len(st_evs), 1)

        # Verify standalone correlation ID vs caller-supplied decision_id
        self.assertEqual(ret_evs[0]["data"]["decision_id"], f"direct_retrieve:{tid}:0001")
        self.assertEqual(
            ret_evs[0]["data"]["decision_id_source"],
            "STANDALONE_DIRECT_CORRELATION_ID_NOT_MODEL_DECISION",
        )
        self.assertEqual(ret_evs[0]["data"]["source_sha256"], raw_rec.raw_sha256)
        self.assertEqual(ret_evs[0]["data"]["controller_class"], "omega_agent.security.budget.TaskBudgetController")
        self.assertEqual(ret_evs[0]["data"]["budget_observation_source"], BUDGET_OBSERVATION_SOURCE_A02)
        self.assertEqual(ret_evs[0]["data"]["retrieval_outcome"], "SUCCESS")
        self.assertIs(ret_evs[0]["data"]["consumption_attempted"], True)
        self.assertEqual(ret_evs[0]["data"]["consumption_outcome"], "CONSUMED_AND_READ_OK")

        self.assertEqual(ret_evs[1]["data"]["decision_id"], "caller_last_step_dec")
        self.assertEqual(ret_evs[1]["data"]["steps_used_before"], 1)
        self.assertEqual(ret_evs[1]["data"]["steps_used_after"], 2)
        self.assertEqual(ret_evs[1]["data"]["steps_used_delta"], 1)

        denied_d = st_evs[0]["data"]
        self.assertEqual(denied_d["retrieval_outcome"], "ADMISSION_DENIED")
        self.assertIs(denied_d["step_consumed"], False)
        self.assertIs(denied_d["consumption_attempted"], False)
        self.assertEqual(denied_d["consumption_outcome"], "DENIED_BEFORE_CONSUMPTION")
        self.assertEqual(denied_d["steps_used_before"], 2)
        self.assertEqual(denied_d["steps_used_after"], 2)
        self.assertEqual(denied_d["steps_used_delta"], 0)
        self.assertNotIn("source_sha256", denied_d)
        self.assertNotIn("excerpt_sha256", denied_d)
        self.assertNotIn("byte_length", denied_d)

        a05 = real_a05_audit_non_m_reg(
            events=events,
            task_id=tid,
            tool_outcomes=[e for e in events if e["event_type"] == "tool_outcome"],
            max_input_bytes=32_000,
        )
        self.assertTrue(a05["valid"], f"A05 audit failed: {a05['errors']}")
        self.assertEqual(a05["errors"], [])
        self.assertEqual(a05["unknown_event_types"], [])
        # Epistemic honesty: structural A05 audit without live observer MUST NOT claim official runtime verification
        self.assertIs(a05["official_real_runtime_budget_verified"], False)

    def test_r3_direct_all_four_phases_including_post_consume_read_fail_and_post_consume_cancel(self) -> None:
        """Covers ADMISSION_DENIED, UNCONSUMED (pre-cancel & consume-reject), POST_CONSUMPTION_READ_FAILURE (read & cancel)."""
        tid = "R3_ALL_FOUR_PHASES"
        _, store, real_bud, real_pol, mgr, eid = self._build_wired_env(tid, max_steps=6)

        # Phase 1: ADMISSION_DENIED (cross-task denial + A02 SecurityPolicy invalid evidence_id)
        with self.assertRaises(CrossTaskAccessError):
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                request_task_id="OTHER_TASK_99",
                budget_controller=real_bud,
                security_policy=real_pol,
                start_line=1,
                end_line=1,
            )
        with self.assertRaises(RetrieveEvidenceDeniedError) as inv_ctx:
            mgr.retrieve_evidence(
                "fetch_lines",
                "../escape_id",
                supports_context_packet=True,
                request_task_id=tid,
                budget_controller=real_bud,
                security_policy=real_pol,
                start_line=1,
                end_line=1,
            )
        self.assertEqual(inv_ctx.exception.error_code, "RETRIEVE_EVIDENCE_INVALID_ID")
        self.assertEqual(real_bud.steps_used, 0)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 0)

        # Phase 2: UNCONSUMED (pre-consumption cancellation)
        pre_cancel = FixtureCancelToken(cancelled=True)
        with self.assertRaises(RetrieveEvidenceDeniedError) as c_pre:
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                request_task_id=tid,
                budget_controller=real_bud,
                security_policy=real_pol,
                cancel_token=pre_cancel,
                start_line=1,
                end_line=1,
            )
        self.assertEqual(c_pre.exception.error_code, "TASK_CANCELLED")
        self.assertEqual(real_bud.steps_used, 0)

        # Phase 3: SUCCESS (step 0 -> 1)
        sl = mgr.retrieve_evidence(
            "fetch_lines",
            eid,
            supports_context_packet=True,
            request_task_id=tid,
            budget_controller=real_bud,
            security_policy=real_pol,
            start_line=1,
            end_line=1,
            max_bytes=512,
        )
        self.assertEqual(sl.content, "MATCH one")
        self.assertEqual(real_bud.steps_used, 1)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 1)

        # Phase 4a: POST_CONSUMPTION_READ_FAILURE on missing evidence (step 1 -> 2, NO rollback, NO fake hashes!)
        with self.assertRaises(EvidenceNotFoundError):
            mgr.retrieve_evidence(
                "fetch_lines",
                f"ev:{tid}:9999",
                supports_context_packet=True,
                request_task_id=tid,
                budget_controller=real_bud,
                security_policy=real_pol,
                start_line=1,
                end_line=1,
                max_bytes=512,
            )
        self.assertEqual(real_bud.steps_used, 2)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 2)

        # Phase 4b: POST_CONSUMPTION_READ_FAILURE on post-consumption cancellation (step 2 -> 3, NEVER labeled UNCONSUMED!)
        # Cancel token transitions to cancelled right AFTER consume_retrieve_evidence_step runs:
        # We simulate cooperative cancellation triggered right after step deduction (before read completes)
        # using a real cancel_token whose is_cancelled() flips true once real_bud.steps_used reaches 3.
        class _PostConsumeCancelToken:
            def __init__(self, target_steps: int) -> None:
                self._target_steps = target_steps

            def is_cancelled(self) -> bool:
                return real_bud.steps_used >= self._target_steps

            def reason(self) -> str:
                return "USER_CANCELLED_POST_CONSUME"

        post_cancel = _PostConsumeCancelToken(target_steps=3)
        with self.assertRaises(RetrieveEvidenceDeniedError) as c_post:
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                request_task_id=tid,
                budget_controller=real_bud,
                security_policy=real_pol,
                cancel_token=post_cancel,
                start_line=1,
                end_line=1,
                max_bytes=512,
            )
        self.assertEqual(c_post.exception.error_code, "TASK_CANCELLED")
        self.assertEqual(real_bud.steps_used, 3)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 3)

        # Phase 4c: POST_CONSUMPTION_READ_FAILURE on corrupted on-disk blob (step 3 -> 4, NO rollback!)
        blob_path = self.ev / tid / tid / "ev_0001.blob"
        blob_path.write_bytes(blob_path.read_bytes() + b"CORRUPTED")
        with self.assertRaises(CorruptedContextError):
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                request_task_id=tid,
                budget_controller=real_bud,
                security_policy=real_pol,
                start_line=1,
                end_line=1,
                max_bytes=512,
            )
        self.assertEqual(real_bud.steps_used, 4)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 4)

        # Phase 2b: UNCONSUMED rejected inside consume_retrieve_evidence_step (no SecurityPolicy, exhausted controller)
        real_bud.steps_used = real_bud.max_steps  # exhaust for consume-point rejection test
        with self.assertRaises(RetrieveEvidenceDeniedError) as rej_ctx:
            mgr.retrieve_evidence(
                "fetch_lines",
                eid,
                supports_context_packet=True,
                request_task_id=tid,
                budget_controller=real_bud,
                security_policy=None,
                start_line=1,
                end_line=1,
                max_bytes=512,
            )
        self.assertEqual(rej_ctx.exception.error_code, "MAX_STEPS_EXCEEDED")
        self.assertEqual(real_bud.steps_used, real_bud.max_steps)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 4)

        # Verify ALL trace events independently + real G-R3 A05 audit
        events = _independent_verify_hash_chain(store.trace_path)
        ret_evs = [e for e in events if e["event_type"] == "evidence_retrieval"]
        st_evs = [e for e in events if e["event_type"] == "state_transition"]
        self.assertEqual(len(ret_evs), 1)
        self.assertEqual(len(st_evs), 7)  # 2 denied + 1 pre-cancel + 3 post-consume failures + 1 consume-rejected

        # Verify exact phase labels & zero fabricated hashes on every non-SUCCESS state_transition
        phases = [e["data"]["retrieval_outcome"] for e in st_evs]
        self.assertEqual(
            phases,
            [
                "ADMISSION_DENIED",
                "ADMISSION_DENIED",
                "UNCONSUMED",
                "POST_CONSUMPTION_READ_FAILURE",
                "POST_CONSUMPTION_READ_FAILURE",
                "POST_CONSUMPTION_READ_FAILURE",
                "UNCONSUMED",
            ],
        )
        for st in st_evs:
            d = st["data"]
            self.assertEqual(d["task_id"], tid)
            self.assertNotIn("source_sha256", d)
            self.assertNotIn("excerpt_sha256", d)
            self.assertNotIn("byte_length", d)
            self.assertTrue(d["diagnostic_code"])
            self.assertEqual(d["controller_class"], "omega_agent.security.budget.TaskBudgetController")
            self.assertEqual(d["budget_observation_source"], BUDGET_OBSERVATION_SOURCE_A02)

        # Specifically check post-consume cancel record (st_evs[4])
        post_c = st_evs[4]["data"]
        self.assertEqual(post_c["state"], "CANCELLED")
        self.assertEqual(post_c["retrieval_outcome"], "POST_CONSUMPTION_READ_FAILURE")
        self.assertEqual(post_c["consumption_outcome"], "CONSUMED_BUT_CANCELLED")
        self.assertIs(post_c["step_consumed"], True)
        self.assertEqual(post_c["steps_used_delta"], 1)
        self.assertEqual(post_c["retrieve_evidence_steps_delta"], 1)

        # Specifically check consume-rejected record (st_evs[6])
        rej_c = st_evs[6]["data"]
        self.assertEqual(rej_c["retrieval_outcome"], "UNCONSUMED")
        self.assertIs(rej_c["consumption_attempted"], True)
        self.assertEqual(rej_c["consumption_outcome"], "NOT_CONSUMED")
        self.assertIs(rej_c["step_consumed"], False)
        self.assertEqual(rej_c["steps_used_delta"], 0)
        self.assertEqual(rej_c["retrieve_evidence_steps_delta"], 0)

        a05 = real_a05_audit_non_m_reg(
            events=events,
            task_id=tid,
            tool_outcomes=[e for e in events if e["event_type"] == "tool_outcome"],
            max_input_bytes=32_000,
        )
        self.assertTrue(a05["valid"], f"A05 4-phase audit failed: {a05['errors']}")
        self.assertEqual(a05["errors"], [])

    def test_r3_a01_external_metered_path_parity_on_last_lawful_step(self) -> None:
        """Real A01 BudgetStepObservation + emit_trace=False works on last lawful step with 0 extra steps & 0 trace."""
        tid = "R3_A01_EXT_PARITY"
        _, store, real_bud, _, mgr, eid = self._build_wired_env(tid, max_steps=1)
        raw_rec = mgr.evidence_store.verify_record_on_disk(eid)

        # Simulate A01 consuming the single last lawful step BEFORE calling A04
        sb, rb = real_bud.steps_used, real_bud.retrieve_evidence_steps_used
        real_bud.consume_retrieve_evidence_step(requested_slice_bytes=512)
        sa, ra = real_bud.steps_used, real_bud.retrieve_evidence_steps_used
        self.assertEqual((sb, sa, rb, ra), (0, 1, 0, 1))

        a01_obs = RealA01BudgetStepObservation(
            task_id=tid,
            decision_id=f"dec:{tid}:turn-1:retrieve_evidence",
            evidence_id=eid,
            operation="fetch_lines",
            controller_class=f"{type(real_bud).__module__}.{type(real_bud).__name__}",
            budget_observation_source=BUDGET_OBSERVATION_SOURCE_A02,
            steps_used_before=sb,
            steps_used_after=sa,
            steps_used_delta=sa - sb,
            retrieve_evidence_steps_before=rb,
            retrieve_evidence_steps_after=ra,
            retrieve_evidence_steps_delta=ra - rb,
            requested_slice_bytes=512,
            effective_hard_cap_bytes=32_000,
            consumption_attempted=True,
            consumption_outcome="CONSUMED_PENDING_READ",
            retrieval_outcome="CONSUMED_PENDING_READ",
            diagnostic_code=None,
        )
        events_before = _independent_verify_hash_chain(store.trace_path)

        # Exact A01 model_adapter.py call signature on last lawful step (steps_used == max_steps == 1!)
        sl = mgr.retrieve_evidence(
            "fetch_lines",
            eid,
            supports_context_packet=True,
            request_task_id=tid,
            budget_controller=None,
            security_policy=None,
            budget_max_input_bytes=32_000,
            require_budget_controller=False,
            max_bytes=512,
            budget_observation=a01_obs.to_dict(),
            decision_id=a01_obs.decision_id,
            emit_trace=False,
            start_line=1,
            end_line=2,
        )
        self.assertEqual(sl.evidence_id, eid)
        self.assertEqual(sl.source_sha256, raw_rec.raw_sha256)
        self.assertEqual(sl.content, "MATCH one\nmiddle")
        # 0 extra steps consumed, 0 extra trace events emitted by A04
        self.assertEqual(real_bud.steps_used, 1)
        self.assertEqual(real_bud.retrieve_evidence_steps_used, 1)
        events_after = _independent_verify_hash_chain(store.trace_path)
        self.assertEqual(len(events_after), len(events_before))


if __name__ == "__main__":
    unittest.main()
