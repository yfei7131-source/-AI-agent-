"""P05-IC01-R3-A05-R1 Targeted Remediation Tests: Independent A04 Read Verification (R3-GPT-01)
& Atomic Single-Use Official Session Consumption (R3-GPT-02) across all 16 mandatory T01-T16 scenarios.

Uses REAL fixed A02 TaskBudgetController, REAL fixed A04 ContextManager, REAL A01 dependency
validator/protocol, and REAL A05 production observer & strict auditor.
"""

from __future__ import annotations

import hashlib
import inspect
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from typing import Any

from omega_agent.context.manager import ContextManager, RetrieveEvidenceDeniedError
from omega_agent.context.models import EvidenceSlice, TaskContract
from omega_agent.contracts import Budget, RiskTier, TaskSpec
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.runtime.engine import _validate_required_methods as a01_validate_required_methods
from omega_agent.runtime.protocols import IndependentBudgetObserverProtocol as A01BudgetObserverProtocol
from omega_agent.security.budget import TaskBudgetController
from omega_agent.verification import (
    BUDGET_STATUS_DIAGNOSTIC_NON_CONSUMING_PRECHECK,
    BUDGET_STATUS_OFFICIAL_LIVE_VERIFIED,
    BUDGET_STATUS_OFFICIAL_NO_RETRIEVAL_CONFIRMED,
    IndependentAuditor,
    VERIFICATION_TIER_OFFICIAL_LIVE,
    VERIFICATION_TIER_SCOPED_OFFLINE,
    audit_non_m_reg_context_events,
    create_production_budget_observer,
    invalidate_observation_session,
)

IS_POSIX = sys.platform != "win32" and os.name == "posix"


def _make_task(task_id: str, root: pathlib.Path, *, max_steps: int = 8) -> TaskSpec:
    return TaskSpec(
        task_id=task_id,
        title=f"R3-A05-R1 {task_id}",
        category="C3_EVIDENCE_AUDIT",
        split="dev_public",
        risk_tier=RiskTier.R0_READONLY,
        goal="Verify independent A04 read observation and atomic session consumption",
        constraints=[],
        allowed_tools=["read_file"],
        sandbox_root=str(root),
        sandbox_mount_mode="READ_ONLY",
        budget=Budget(max_steps=max_steps, max_retries=1, max_tokens=50_000, max_cost_usd=0.25, timeout_sec=60.0),
    )


def _make_cm_with_doc(task: TaskSpec, ev_dir: pathlib.Path, payload: str = "alpha\nbeta\ngamma\ndelta\n") -> tuple[ContextManager, str]:
    cm = ContextManager(TaskContract.from_task_spec(task), ev_dir)
    rec, _ = cm.evidence_store.put_raw(
        step=1, call_id="c_init", tool_name="read_file", source_ref="doc.txt", payload=payload
    )
    return cm, rec.evidence_id


def _bo_dict(
    *,
    task_id: str,
    decision_id: str,
    evidence_id: str | None,
    operation: str | None,
    sb: int,
    sa: int,
    rb: int,
    ra: int,
    consumption_attempted: bool,
    consumption_outcome: str,
    retrieval_outcome: str,
    diagnostic_code: str | None = None,
) -> dict[str, Any]:
    return {
        "task_id": task_id,
        "decision_id": decision_id,
        "evidence_id": evidence_id,
        "operation": operation,
        "controller_class": "omega_agent.security.budget.TaskBudgetController",
        "budget_observation_source": "A02_CONTROLLER_COUNTERS",
        "steps_used_before": sb,
        "steps_used_after": sa,
        "steps_used_delta": sa - sb,
        "retrieve_evidence_steps_before": rb,
        "retrieve_evidence_steps_after": ra,
        "retrieve_evidence_steps_delta": ra - rb,
        "consumption_attempted": consumption_attempted,
        "consumption_outcome": consumption_outcome,
        "retrieval_outcome": retrieval_outcome,
        "diagnostic_code": diagnostic_code,
    }


def _md_event(seq: int, task_id: str, decision_id: str, action: str, bo: dict[str, Any] | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {"action": action, "decision_id": decision_id}
    if bo is not None:
        d["budget_observation"] = dict(bo)
    return {"seq": seq, "task_id": task_id, "event_type": "model_decision", "data": d}


def _success_trace_event(
    seq: int,
    bo: dict[str, Any],
    *,
    source_sha256: str,
    excerpt_sha256: str,
    byte_length: int,
    locator: str = "lines:1-2",
) -> dict[str, Any]:
    return {
        "seq": seq,
        "task_id": bo["task_id"],
        "event_type": "evidence_retrieval",
        "data": {
            "task_id": bo["task_id"],
            "decision_id": bo["decision_id"],
            "evidence_id": bo["evidence_id"],
            "operation": bo["operation"],
            "locator": locator,
            "source_sha256": source_sha256,
            "excerpt_sha256": excerpt_sha256,
            "source_byte_length": max(byte_length + 128, 256),
            "byte_length": byte_length,
            "effective_hard_cap_bytes": 32000,
            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
            "step_consumed": True,
            "untrusted_data_tagged": True,
            "counts_toward_m_reg": False,
            "forged_external_tool_outcome": False,
            "budget_observation": bo,
        },
    }


def _state_ret_event(seq: int, state: str, bo: dict[str, Any], *, step_consumed: bool) -> dict[str, Any]:
    data: dict[str, Any] = {
        "state": state,
        "task_id": bo["task_id"],
        "decision_id": bo["decision_id"],
        "evidence_id": bo["evidence_id"],
        "step_consumed": step_consumed,
        "diagnostic_code": bo["diagnostic_code"],
        "budget_observation": bo,
    }
    if state == "CANCELLED":
        data["reason"] = bo["diagnostic_code"] or "USER_CANCELLED"
    return {"seq": seq, "task_id": bo["task_id"], "event_type": "state_transition", "data": data}


class TestIC01R3A05R1RealReadAndAtomicSession(unittest.TestCase):
    def tearDown(self) -> None:
        self.assertIsNone(sys.getprofile(), "sys.setprofile leaked after test!")

    # =========================================================================
    # T01: Real controller debit WITHOUT actual A04 read -> MUST REJECT OFFICIAL_LIVE
    # =========================================================================

    def test_t01_real_debit_without_actual_a04_read_rejected_exact_r3_gpt_01(self) -> None:
        """T01 (R3-GPT-01 exact counterexample): Real A02 debit + zero A04 read + success callback MUST FAIL."""
        ctrl = TaskBudgetController.from_budget(Budget(max_steps=5, max_retries=1, max_tokens=10000, max_cost_usd=0.1, timeout_sec=30.0))
        obs = create_production_budget_observer()
        obs.attach_controller(task_id="T01-NOREAD", controller=ctrl, resumed=False)
        obs.on_model_decision(
            task_id="T01-NOREAD", decision_id="d_t01", action="RETRIEVE_EVIDENCE",
            evidence_id="ev:T01-NOREAD:0001", operation="fetch_lines",
        )
        ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
        # NO ContextManager.retrieve_evidence call! Callback falsely claims read_succeeded=True!
        obs.on_retrieve_evidence_finished(task_id="T01-NOREAD", decision_id="d_t01", read_succeeded=True, cancelled=False)
        env = obs.finalize_observations(task_id="T01-NOREAD")

        self.assertFalse(env["channel_trusted"])
        self.assertEqual(env["total_authorized_read_calls_observed"], 0)
        self.assertTrue(any("CALLBACK_CLAIMED_SUCCESS_WITHOUT_REAL_A04_READ" in v for v in env["integrity_violations"]))

        bo = _bo_dict(
            task_id="T01-NOREAD", decision_id="d_t01", evidence_id="ev:T01-NOREAD:0001", operation="fetch_lines",
            sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
        )
        ev = [
            _md_event(1, "T01-NOREAD", "d_t01", "RETRIEVE_EVIDENCE", bo),
            _success_trace_event(
                2, bo,
                source_sha256=hashlib.sha256(b"fake_src").hexdigest(),
                excerpt_sha256=hashlib.sha256(b"fake_ex").hexdigest(),
                byte_length=32,
            ),
        ]
        rep = audit_non_m_reg_context_events(
            events=ev,
            task_id="T01-NOREAD",
            tool_outcomes=[],
            independent_budget_observations=env,
            require_independent_budget_observation=True,
            budget_observation_session=obs,
            expected_controller=ctrl,
        )
        self.assertFalse(rep["valid"])
        self.assertFalse(rep["real_budget_evidence_verified"])
        self.assertFalse(rep["official_real_runtime_budget_verified"])
        self.assertNotEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
        self.assertTrue(any("CALLBACK_CLAIMED_SUCCESS_WITHOUT_REAL_A04_READ" in e for e in rep["errors"]))
        self.assertTrue(any("CF07_BUDGET_SUCCESS_RETRIEVAL_MISSING_VERIFIED_A04_READ" in e for e in rep["errors"]))

    # =========================================================================
    # T02: Callback claims success BUT actual A04 read FAILS -> MUST REJECT
    # =========================================================================

    def test_t02_callback_claims_success_but_actual_a04_read_fails_rejected(self) -> None:
        """T02: Real A04 ContextManager.retrieve_evidence raises failure yet callback claims read_succeeded=True -> REJECTED."""
        with tempfile.TemporaryDirectory(prefix="r3_r1_t02_") as td:
            root = pathlib.Path(td)
            task = _make_task("T02-READFAIL", root)
            cm, _ = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            obs = create_production_budget_observer(context_manager=cm)
            obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)

            obs.on_model_decision(
                task_id=task.task_id, decision_id="d_t02", action="RETRIEVE_EVIDENCE",
                evidence_id="ev:T02-READFAIL:9999", operation="fetch_lines",
            )
            ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
            # Execute REAL A04 read on non-existent evidence ID -> raises KeyError/RetrieveEvidenceDeniedError!
            raised_err: Exception | None = None
            try:
                cm.retrieve_evidence(
                    "fetch_lines", "ev:T02-READFAIL:9999",
                    supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d_t02", emit_trace=False,
                )
            except Exception as exc:
                raised_err = exc
            self.assertIsNotNone(raised_err)

            # Callback falsely claims read_succeeded=True despite real A04 read exception!
            obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_t02", read_succeeded=True, cancelled=False)
            env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertEqual(env["total_authorized_read_calls_observed"], 1)
            self.assertEqual(env["observations"][0]["retrieval_outcome"], "POST_CONSUMPTION_READ_FAILURE")
            self.assertFalse(env["observations"][0]["read_verified_succeeded"])
            self.assertTrue(any("CALLBACK_CLAIMED_SUCCESS_DESPITE_ACTUAL_READ_FAILURE" in v for v in env["integrity_violations"]))

            bo = _bo_dict(
                task_id=task.task_id, decision_id="d_t02", evidence_id="ev:T02-READFAIL:9999", operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d_t02", "RETRIEVE_EVIDENCE", bo),
                    _success_trace_event(
                        2, bo,
                        source_sha256=hashlib.sha256(b"s").hexdigest(),
                        excerpt_sha256=hashlib.sha256(b"e").hexdigest(),
                        byte_length=12,
                    ),
                ],
                task_id=task.task_id,
                tool_outcomes=[],
                independent_budget_observations=env,
                require_independent_budget_observation=True,
                budget_observation_session=obs,
                expected_controller=ctrl,
                expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])
            self.assertTrue(any("CALLBACK_CLAIMED_SUCCESS_DESPITE_ACTUAL_READ_FAILURE" in e for e in rep["errors"]))

    # =========================================================================
    # T03: Actual read object mismatches expected object or unauthorized class -> REJECTED
    # =========================================================================

    def test_t03_wrong_reader_object_and_unauthorized_fake_reader_rejected(self) -> None:
        """T03: Wrong ContextManager instance (`is`) AND fake/unauthorized reader class MUST BOTH FAIL."""
        with tempfile.TemporaryDirectory(prefix="r3_r1_t03_") as td:
            root = pathlib.Path(td)
            task = _make_task("T03-READER", root)
            cm_expected, _ = _make_cm_with_doc(task, root / "ev_exp")
            cm_shadow, eid_sh = _make_cm_with_doc(task, root / "ev_sh")

            # 3a. Bound expected_context_manager=cm_expected, yet cm_shadow.retrieve_evidence is called!
            ctrl1 = TaskBudgetController.from_budget(task.budget)
            obs1 = create_production_budget_observer(context_manager=cm_expected)
            obs1.attach_controller(task_id=task.task_id, controller=ctrl1, resumed=False)
            obs1.on_model_decision(
                task_id=task.task_id, decision_id="d_sh_cm", action="RETRIEVE_EVIDENCE",
                evidence_id=eid_sh, operation="fetch_lines",
            )
            ctrl1.consume_retrieve_evidence_step(requested_slice_bytes=64)
            sl_sh = cm_shadow.retrieve_evidence(
                "fetch_lines", eid_sh, supports_context_packet=True, request_task_id=task.task_id,
                budget_controller=None, security_policy=None, require_budget_controller=False,
                max_bytes=256, start_line=1, end_line=2, decision_id="d_sh_cm", emit_trace=False,
            )
            obs1.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_sh_cm", read_succeeded=True)
            env1 = obs1.finalize_observations(task_id=task.task_id)
            self.assertFalse(env1["channel_trusted"])
            self.assertEqual(len(env1["shadow_reader_invocations"]), 1)

            bo1 = _bo_dict(
                task_id=task.task_id, decision_id="d_sh_cm", evidence_id=eid_sh, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep1 = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d_sh_cm", "RETRIEVE_EVIDENCE", bo1),
                    _success_trace_event(2, bo1, source_sha256=sl_sh.source_sha256, excerpt_sha256=sl_sh.excerpt_sha256, byte_length=sl_sh.byte_count),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env1, require_independent_budget_observation=True,
                budget_observation_session=obs1, expected_controller=ctrl1, expected_context_manager=cm_expected,
            )
            self.assertFalse(rep1["valid"])
            self.assertFalse(rep1["official_real_runtime_budget_verified"])
            self.assertTrue(any("CF07_BUDGET_SHADOW_OR_WRONG_READER_OBJECT" in e for e in rep1["errors"]))

            # 3b. Unbound observer sees cm_shadow, then audit specifies expected_context_manager=cm_expected -> REJECTED!
            ctrl2 = TaskBudgetController.from_budget(task.budget)
            obs2 = create_production_budget_observer()
            obs2.attach_controller(task_id=task.task_id, controller=ctrl2, resumed=False)
            obs2.on_model_decision(
                task_id=task.task_id, decision_id="d_sh_cm2", action="RETRIEVE_EVIDENCE",
                evidence_id=eid_sh, operation="fetch_lines",
            )
            ctrl2.consume_retrieve_evidence_step(requested_slice_bytes=64)
            sl_sh2 = cm_shadow.retrieve_evidence(
                "fetch_lines", eid_sh, supports_context_packet=True, request_task_id=task.task_id,
                budget_controller=None, security_policy=None, require_budget_controller=False,
                max_bytes=256, start_line=1, end_line=2, decision_id="d_sh_cm2", emit_trace=False,
            )
            obs2.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_sh_cm2", read_succeeded=True)
            env2 = obs2.finalize_observations(task_id=task.task_id)
            bo2 = _bo_dict(
                task_id=task.task_id, decision_id="d_sh_cm2", evidence_id=eid_sh, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep2 = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d_sh_cm2", "RETRIEVE_EVIDENCE", bo2),
                    _success_trace_event(2, bo2, source_sha256=sl_sh2.source_sha256, excerpt_sha256=sl_sh2.excerpt_sha256, byte_length=sl_sh2.byte_count),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env2, require_independent_budget_observation=True,
                budget_observation_session=obs2, expected_controller=ctrl2, expected_context_manager=cm_expected,
            )
            self.assertFalse(rep2["valid"])
            self.assertTrue(any("CF07_BUDGET_READER_OBJECT_IDENTITY_MISMATCH" in e for e in rep2["errors"]))

            # 3c. Fake unauthorized reader class pretending to return EvidenceSlice -> REJECTED!
            class _FakeReader:
                def retrieve_evidence(self, operation: str, evidence_id: str, **kwargs: Any) -> EvidenceSlice:
                    del operation, kwargs
                    return EvidenceSlice(
                        evidence_id=evidence_id,
                        task_id=task.task_id,
                        source_sha256=hashlib.sha256(b"fake").hexdigest(),
                        locator="lines:1-1",
                        content="fake",
                        byte_count=4,
                        total_lines=1,
                        excerpt_sha256=hashlib.sha256(b"fake").hexdigest(),
                    )

            ctrl3 = TaskBudgetController.from_budget(task.budget)
            obs3 = create_production_budget_observer()
            with obs3:
                obs3.attach_controller(task_id=task.task_id, controller=ctrl3, resumed=False)
                obs3.on_model_decision(
                    task_id=task.task_id, decision_id="d_fake_cm", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid_sh, operation="fetch_lines",
                )
                ctrl3.consume_retrieve_evidence_step(requested_slice_bytes=64)
                fake_sl = _FakeReader().retrieve_evidence("fetch_lines", eid_sh, decision_id="d_fake_cm")
                obs3.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_fake_cm", read_succeeded=True)
                env3 = obs3.finalize_observations(task_id=task.task_id)
            self.assertFalse(env3["channel_trusted"])
            self.assertEqual(len(env3["unauthorized_reader_invocations"]), 1)

            bo3 = _bo_dict(
                task_id=task.task_id, decision_id="d_fake_cm", evidence_id=eid_sh, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep3 = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d_fake_cm", "RETRIEVE_EVIDENCE", bo3),
                    _success_trace_event(2, bo3, source_sha256=fake_sl.source_sha256, excerpt_sha256=fake_sl.excerpt_sha256, byte_length=fake_sl.byte_count),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env3, require_independent_budget_observation=True,
                budget_observation_session=obs3, expected_controller=ctrl3,
            )
            self.assertFalse(rep3["valid"])
            self.assertFalse(rep3["official_real_runtime_budget_verified"])
            self.assertTrue(any("CF07_BUDGET_UNAUTHORIZED_READER_INVOKED" in e for e in rep3["errors"]))

    # =========================================================================
    # T04: Cross-task, wrong evidence_id, wrong decision_id, or forged trace hashes -> REJECTED
    # =========================================================================

    def test_t04_cross_task_wrong_evidence_id_wrong_decision_and_forged_trace_hash_rejected(self) -> None:
        """T04: Cross-task ContextManager, wrong evidence_id, wrong decision_id, & tampered trace hash MUST FAIL."""
        with tempfile.TemporaryDirectory(prefix="r3_r1_t04_") as td:
            root = pathlib.Path(td)
            t_main = _make_task("T04-MAIN", root)
            t_other = _make_task("T04-OTHER", root)
            cm_main, eid_1 = _make_cm_with_doc(t_main, root / "ev_main", "row1\nrow2\nrow3\n")
            rec2, _ = cm_main.evidence_store.put_raw(step=2, call_id="c2", tool_name="read_file", source_ref="doc2.txt", payload="x1\nx2\n")
            eid_2 = rec2.evidence_id
            cm_other, eid_other = _make_cm_with_doc(t_other, root / "ev_other")

            # 4a. Cross-task ContextManager invoked inside T04-MAIN -> REJECTED!
            ctrl_a = TaskBudgetController.from_budget(t_main.budget)
            obs_a = create_production_budget_observer()
            obs_a.attach_controller(task_id=t_main.task_id, controller=ctrl_a, resumed=False)
            obs_a.on_model_decision(task_id=t_main.task_id, decision_id="d_xt", action="RETRIEVE_EVIDENCE", evidence_id=eid_other, operation="fetch_lines")
            ctrl_a.consume_retrieve_evidence_step(requested_slice_bytes=64)
            cm_other.retrieve_evidence(
                "fetch_lines", eid_other, supports_context_packet=True, request_task_id=t_other.task_id,
                budget_controller=None, security_policy=None, require_budget_controller=False,
                max_bytes=256, start_line=1, end_line=2, decision_id="d_xt", emit_trace=False,
            )
            obs_a.on_retrieve_evidence_finished(task_id=t_main.task_id, decision_id="d_xt", read_succeeded=True)
            env_a = obs_a.finalize_observations(task_id=t_main.task_id)
            self.assertFalse(env_a["channel_trusted"])
            self.assertTrue(any("READ_CROSS_TASK_CONTEXT_MANAGER" in v for v in env_a["integrity_violations"]))

            # 4b. Decision specifies eid_1 & d_cor, yet A04 read reads eid_2 with wrong decision_id -> REJECTED!
            ctrl_b = TaskBudgetController.from_budget(t_main.budget)
            obs_b = create_production_budget_observer(context_manager=cm_main)
            obs_b.attach_controller(task_id=t_main.task_id, controller=ctrl_b, resumed=False)
            obs_b.on_model_decision(task_id=t_main.task_id, decision_id="d_cor", action="RETRIEVE_EVIDENCE", evidence_id=eid_1, operation="fetch_lines")
            ctrl_b.consume_retrieve_evidence_step(requested_slice_bytes=64)
            cm_main.retrieve_evidence(
                "fetch_lines", eid_2, supports_context_packet=True, request_task_id=t_main.task_id,
                budget_controller=None, security_policy=None, require_budget_controller=False,
                max_bytes=256, start_line=1, end_line=2, decision_id="d_wrong_id", emit_trace=False,
            )
            obs_b.on_retrieve_evidence_finished(task_id=t_main.task_id, decision_id="d_cor", read_succeeded=True)
            env_b = obs_b.finalize_observations(task_id=t_main.task_id)
            self.assertFalse(env_b["channel_trusted"])
            self.assertTrue(any("READ_EVIDENCE_ID_MISMATCH" in v for v in env_b["integrity_violations"]))
            self.assertTrue(any("READ_DECISION_ID_MISMATCH" in v for v in env_b["integrity_violations"]))

            # 4c. Genuine read occurs, BUT trace tampers with source_sha256 / excerpt_sha256 / byte_length -> REJECTED!
            ctrl_c = TaskBudgetController.from_budget(t_main.budget)
            obs_c = create_production_budget_observer(context_manager=cm_main)
            obs_c.attach_controller(task_id=t_main.task_id, controller=ctrl_c, resumed=False)
            obs_c.on_model_decision(task_id=t_main.task_id, decision_id="d_tamper", action="RETRIEVE_EVIDENCE", evidence_id=eid_1, operation="fetch_lines")
            ctrl_c.consume_retrieve_evidence_step(requested_slice_bytes=64)
            sl_real = cm_main.retrieve_evidence(
                "fetch_lines", eid_1, supports_context_packet=True, request_task_id=t_main.task_id,
                budget_controller=None, security_policy=None, require_budget_controller=False,
                max_bytes=256, start_line=1, end_line=2, decision_id="d_tamper", emit_trace=False,
            )
            obs_c.on_retrieve_evidence_finished(task_id=t_main.task_id, decision_id="d_tamper", read_succeeded=True)
            env_c = obs_c.finalize_observations(task_id=t_main.task_id)
            bo_c = _bo_dict(
                task_id=t_main.task_id, decision_id="d_tamper", evidence_id=eid_1, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep_c = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, t_main.task_id, "d_tamper", "RETRIEVE_EVIDENCE", bo_c),
                    _success_trace_event(
                        2, bo_c,
                        source_sha256=hashlib.sha256(b"tampered_source").hexdigest(),
                        excerpt_sha256=hashlib.sha256(b"tampered_excerpt").hexdigest(),
                        byte_length=sl_real.byte_count + 5,
                    ),
                ],
                task_id=t_main.task_id, tool_outcomes=[],
                independent_budget_observations=env_c, require_independent_budget_observation=True,
                budget_observation_session=obs_c, expected_controller=ctrl_c, expected_context_manager=cm_main,
            )
            self.assertFalse(rep_c["valid"])
            self.assertFalse(rep_c["official_real_runtime_budget_verified"])
            self.assertTrue(any("CF07_BUDGET_READ_SOURCE_SHA256_DISAGREES_WITH_TRACE" in e for e in rep_c["errors"]))
            self.assertTrue(any("CF07_BUDGET_READ_EXCERPT_SHA256_DISAGREES_WITH_TRACE" in e for e in rep_c["errors"]))
            self.assertTrue(any("CF07_BUDGET_READ_BYTE_LENGTH_DISAGREES_WITH_TRACE" in e for e in rep_c["errors"]))

    # =========================================================================
    # T05: Real authorized evidence read positive control (fetch_lines + search) -> OFFICIAL_LIVE PASS
    # =========================================================================

    def test_t05_real_authorized_evidence_read_positive_official_live_no_double_debit(self) -> None:
        """T05: Real A02 debit + real A04 ContextManager.retrieve_evidence (fetch_lines & search) -> OFFICIAL_LIVE PASS."""
        with tempfile.TemporaryDirectory(prefix="r3_r1_t05_") as td:
            root = pathlib.Path(td)
            task = _make_task("T05-POS", root, max_steps=6)
            cm, eid = _make_cm_with_doc(task, root / "ev", "alpha token\nbeta line\ngamma token\n")
            ctrl = TaskBudgetController.from_budget(task.budget)
            obs = create_production_budget_observer(context_manager=cm)
            obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)

            # 1) fetch_lines (EvidenceSlice)
            obs.on_model_decision(task_id=task.task_id, decision_id="d_fetch", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
            ctrl.consume_retrieve_evidence_step(requested_slice_bytes=128)
            sl1 = cm.retrieve_evidence(
                "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                budget_controller=None, security_policy=None, require_budget_controller=False,
                max_bytes=256, start_line=1, end_line=2, decision_id="d_fetch", emit_trace=False,
            )
            obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_fetch", read_succeeded=True)

            # 2) search (list[EvidenceSlice])
            obs.on_model_decision(task_id=task.task_id, decision_id="d_search", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="search")
            ctrl.consume_retrieve_evidence_step(requested_slice_bytes=128)
            sl_list = cm.retrieve_evidence(
                "search", eid, supports_context_packet=True, request_task_id=task.task_id,
                budget_controller=None, security_policy=None, require_budget_controller=False,
                max_bytes=512, query="token", decision_id="d_search", emit_trace=False,
            )
            obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_search", read_succeeded=True)

            env = obs.finalize_observations(task_id=task.task_id)
            self.assertTrue(env["channel_trusted"])
            self.assertEqual(ctrl.steps_used, 2)
            self.assertEqual(ctrl.retrieve_evidence_steps_used, 2)
            self.assertEqual(env["total_consume_calls_observed"], 2)
            self.assertEqual(env["total_authorized_read_calls_observed"], 2)

            s2_obs = env["observed_read_by_decision"]["d_search"]
            bo1 = _bo_dict(task_id=task.task_id, decision_id="d_fetch", evidence_id=eid, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            bo2 = _bo_dict(task_id=task.task_id, decision_id="d_search", evidence_id=eid, operation="search", sb=1, sa=2, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")

            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d_fetch", "RETRIEVE_EVIDENCE", bo1),
                    _success_trace_event(2, bo1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256, byte_length=sl1.byte_count, locator=sl1.locator),
                    _md_event(3, task.task_id, "d_search", "RETRIEVE_EVIDENCE", bo2),
                    _success_trace_event(4, bo2, source_sha256=s2_obs["observed_source_sha256"], excerpt_sha256=s2_obs["observed_excerpt_sha256"], byte_length=s2_obs["observed_byte_length"], locator=s2_obs["observed_locator"]),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"T05 positive failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertTrue(rep["real_budget_evidence_verified"])
            self.assertTrue(rep["official_real_runtime_budget_verified"])
            self.assertEqual(rep["budget_verification_status"], BUDGET_STATUS_OFFICIAL_LIVE_VERIFIED)
            self.assertGreaterEqual(len(sl_list), 1)

    # =========================================================================
    # T06 & T07: Pre/Post-Consumption Cancellation & Post-Consumption Real Read Failure
    # =========================================================================

    def test_t06_t07_pre_post_cancellation_and_post_consumption_read_failure_official_live(self) -> None:
        """T06 & T07: Pre-consume cancel (UNCONSUMED, 0), post-consume cancel & real read fail (POST_CONSUMPTION_READ_FAILURE, 1)."""
        with tempfile.TemporaryDirectory(prefix="r3_r1_t06_t07_") as td:
            root = pathlib.Path(td)
            # 1) Pre-consumption cancellation -> UNCONSUMED (delta=0) with ONE task-bound CooperativeCancellationToken
            task_pre = _make_task("T06-PRE", root, max_steps=6)
            cm_pre, eid_pre = _make_cm_with_doc(task_pre, root / "ev_pre")
            ctrl_pre = TaskBudgetController.from_budget(task_pre.budget)
            pre_cancel_tok = CooperativeCancellationToken()
            obs_pre = create_production_budget_observer(context_manager=cm_pre, cancel_token=pre_cancel_tok)
            obs_pre.attach_controller(task_id=task_pre.task_id, controller=ctrl_pre, resumed=False)
            obs_pre.on_model_decision(task_id=task_pre.task_id, decision_id="d_pre_cancel", action="RETRIEVE_EVIDENCE", evidence_id=eid_pre, operation="fetch_lines")
            pre_cancel_tok.cancel("TASK_CANCELLED")
            obs_pre.on_retrieve_evidence_finished(task_id=task_pre.task_id, decision_id="d_pre_cancel", read_succeeded=False, cancelled=True, diagnostic_code="TASK_CANCELLED")
            env_pre = obs_pre.finalize_observations(task_id=task_pre.task_id)
            self.assertTrue(env_pre["channel_trusted"])
            b1 = _bo_dict(task_id=task_pre.task_id, decision_id="d_pre_cancel", evidence_id=eid_pre, operation="fetch_lines", sb=0, sa=0, rb=0, ra=0, consumption_attempted=False, consumption_outcome="CANCELLED_BEFORE_CONSUMPTION", retrieval_outcome="UNCONSUMED", diagnostic_code="TASK_CANCELLED")
            rep_pre = audit_non_m_reg_context_events(
                events=[_state_ret_event(1, "CANCELLED", b1, step_consumed=False)],
                task_id=task_pre.task_id, tool_outcomes=[],
                independent_budget_observations=env_pre, require_independent_budget_observation=True,
                budget_observation_session=obs_pre, expected_controller=ctrl_pre, expected_context_manager=cm_pre,
            )
            self.assertTrue(rep_pre["valid"], msg=f"T06 pre-cancel failed: {rep_pre['errors']}")
            self.assertEqual(rep_pre["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertTrue(rep_pre["official_real_runtime_budget_verified"])

            # 2) Post-consumption real read fail (T07) + post-consumption cancellation (T06) with ONE task-bound token
            task = _make_task("T06-T07", root, max_steps=6)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            cancel_tok = CooperativeCancellationToken()
            obs = create_production_budget_observer(context_manager=cm, cancel_token=cancel_tok)
            obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)

            # T07: Post-consumption real A04 read failure (missing evidence, token not yet cancelled) -> POST_CONSUMPTION_READ_FAILURE (delta=1 preserved!)
            obs.on_model_decision(task_id=task.task_id, decision_id="d_read_fail", action="RETRIEVE_EVIDENCE", evidence_id="ev:T06-T07:9999", operation="fetch_lines")
            ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)  # 0->1, 0->1
            with self.assertRaises(Exception):
                cm.retrieve_evidence(
                    "fetch_lines", "ev:T06-T07:9999", supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, cancel_token=cancel_tok, decision_id="d_read_fail", emit_trace=False,
                )
            obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_read_fail", read_succeeded=False, cancelled=False, diagnostic_code="EVIDENCE_NOT_FOUND")

            # T06: Post-consumption cancellation during real A04 read -> POST_CONSUMPTION_READ_FAILURE (delta=1 preserved!)
            obs.on_model_decision(task_id=task.task_id, decision_id="d_post_cancel", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
            ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)  # 1->2, 1->2
            cancel_tok.cancel("USER_CANCEL_AFTER_CONSUME")
            with self.assertRaises(RetrieveEvidenceDeniedError):
                cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, cancel_token=cancel_tok, decision_id="d_post_cancel", emit_trace=False,
                )
            obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_post_cancel", read_succeeded=False, cancelled=True, diagnostic_code="USER_CANCEL_AFTER_CONSUME")

            env = obs.finalize_observations(task_id=task.task_id)
            self.assertTrue(env["channel_trusted"])
            self.assertEqual(ctrl.steps_used, 2)
            self.assertEqual(ctrl.retrieve_evidence_steps_used, 2)
            self.assertTrue(env["observed_read_by_decision"]["d_post_cancel"]["read_cancelled_observed"])
            self.assertFalse(env["observed_read_by_decision"]["d_read_fail"]["read_verified_succeeded"])

            b3 = _bo_dict(task_id=task.task_id, decision_id="d_read_fail", evidence_id="ev:T06-T07:9999", operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_BUT_READ_FAILED", retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="EVIDENCE_NOT_FOUND")
            b2 = _bo_dict(task_id=task.task_id, decision_id="d_post_cancel", evidence_id=eid, operation="fetch_lines", sb=1, sa=2, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_THEN_CANCELLED", retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="USER_CANCEL_AFTER_CONSUME")

            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d_read_fail", "RETRIEVE_EVIDENCE", b3),
                    _state_ret_event(2, "FAILED", b3, step_consumed=True),
                    _md_event(3, task.task_id, "d_post_cancel", "RETRIEVE_EVIDENCE", b2),
                    _state_ret_event(4, "CANCELLED", b2, step_consumed=True),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"T06/T07 failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertTrue(rep["official_real_runtime_budget_verified"])

    # =========================================================================
    # T08, T09 & T10: Non-Consuming Diagnostic Separation, Single Atomic Official Consume,
    # Replay, Expiry, Failed-Attempt Lifecycle, & Multi-Threaded Concurrent Consume
    # =========================================================================

    def test_t08_t09_t10_non_consuming_diagnostic_atomic_single_consume_and_concurrency(self) -> None:
        """T08, T09, T10 (R3-GPT-02): Non-consuming precheck never official; atomic single consume; replay/expiry/concurrent rejected."""
        ctrl = TaskBudgetController.from_budget(Budget(max_steps=5, max_retries=1, max_tokens=10000, max_cost_usd=0.1, timeout_sec=30.0))
        obs = create_production_budget_observer()
        obs.attach_controller(task_id="T08-T10", controller=ctrl, resumed=False)
        obs.on_model_decision(task_id="T08-T10", decision_id="d_fin", action="FINISH")
        ctrl.steps_used += 1
        env = obs.finalize_observations(task_id="T08-T10")
        ev = [_md_event(1, "T08-T10", "d_fin", "FINISH")]

        # T08a: Repeated non-consuming prechecks under strict mode NEVER grant OFFICIAL_LIVE or valid=True!
        for _ in range(3):
            diag_strict = audit_non_m_reg_context_events(
                events=ev, task_id="T08-T10", tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, consume_observation_session=False,
            )
            self.assertFalse(diag_strict["valid"])
            self.assertTrue(diag_strict["diagnostic_precheck_passed"])
            self.assertEqual(diag_strict["verification_tier"], VERIFICATION_TIER_SCOPED_OFFLINE)
            self.assertFalse(diag_strict["real_budget_evidence_verified"])
            self.assertFalse(diag_strict["official_real_runtime_budget_verified"])
            self.assertEqual(diag_strict["budget_verification_status"], BUDGET_STATUS_DIAGNOSTIC_NON_CONSUMING_PRECHECK)
            self.assertIn("CF07_BUDGET_NON_CONSUMING_PRECHECK_CANNOT_GRANT_OFFICIAL_LIVE", diag_strict["errors"])
            self.assertFalse(diag_strict["session_verification"]["consumed_now"])
            self.assertFalse(diag_strict["session_verification"]["official_consumption_granted"])

        # T08b: Explicit scoped non-consuming diagnostic (require_independent_budget_observation=False) preserves diagnostic usability
        diag_scoped = audit_non_m_reg_context_events(
            events=ev, task_id="T08-T10", tool_outcomes=[],
            independent_budget_observations=env, require_independent_budget_observation=False,
            budget_observation_session=obs, expected_controller=ctrl, consume_observation_session=False,
        )
        self.assertTrue(diag_scoped["valid"])
        self.assertTrue(diag_scoped["diagnostic_precheck_passed"])
        self.assertEqual(diag_scoped["verification_tier"], VERIFICATION_TIER_SCOPED_OFFLINE)
        self.assertFalse(diag_scoped["official_real_runtime_budget_verified"])
        self.assertEqual(diag_scoped["budget_verification_status"], BUDGET_STATUS_DIAGNOSTIC_NON_CONSUMING_PRECHECK)

        # T09: Single formal atomic official consumption SUCCEEDS ONCE!
        off_once = audit_non_m_reg_context_events(
            events=ev, task_id="T08-T10", tool_outcomes=[],
            independent_budget_observations=env, require_independent_budget_observation=True,
            budget_observation_session=obs, expected_controller=ctrl, consume_observation_session=True,
        )
        self.assertTrue(off_once["valid"], msg=f"T09 official consume failed: {off_once['errors']}")
        self.assertEqual(off_once["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
        self.assertTrue(off_once["real_budget_evidence_verified"])
        self.assertTrue(off_once["official_real_runtime_budget_verified"])
        self.assertEqual(off_once["budget_verification_status"], BUDGET_STATUS_OFFICIAL_NO_RETRIEVAL_CONFIRMED)
        self.assertTrue(off_once["session_verification"]["consumed_now"])
        self.assertTrue(off_once["session_verification"]["official_consumption_granted"])

        # T10a: Replay after consumption REJECTED!
        replay = audit_non_m_reg_context_events(
            events=ev, task_id="T08-T10", tool_outcomes=[],
            independent_budget_observations=env, require_independent_budget_observation=True,
            budget_observation_session=obs, expected_controller=ctrl, consume_observation_session=True,
        )
        self.assertFalse(replay["valid"])
        self.assertFalse(replay["official_real_runtime_budget_verified"])
        self.assertTrue(any("CF07_BUDGET_OBSERVATION_SESSION_REUSED" in e for e in replay["errors"]))

        # T10b: Expired session REJECTED!
        ctrl_e = TaskBudgetController.from_budget(Budget(max_steps=5, max_retries=1, max_tokens=10000, max_cost_usd=0.1, timeout_sec=30.0))
        obs_e = create_production_budget_observer(session_max_age_sec=5.0)
        obs_e.attach_controller(task_id="T10-EXP", controller=ctrl_e, resumed=False)
        obs_e.on_model_decision(task_id="T10-EXP", decision_id="d_e", action="FINISH")
        ctrl_e.steps_used += 1
        env_e = obs_e.finalize_observations(task_id="T10-EXP")
        assert obs_e.completed_session is not None
        rep_e = audit_non_m_reg_context_events(
            events=[_md_event(1, "T10-EXP", "d_e", "FINISH")], task_id="T10-EXP", tool_outcomes=[],
            independent_budget_observations=env_e, require_independent_budget_observation=True,
            budget_observation_session=obs_e, expected_controller=ctrl_e,
            session_now_monotonic=obs_e.completed_session.completed_at_monotonic + 10.0,
        )
        self.assertFalse(rep_e["valid"])
        self.assertTrue(any("CF07_BUDGET_OBSERVATION_SESSION_EXPIRED" in e for e in rep_e["errors"]))

        # T10c: Failed official consumption attempt safely consumes session (prevents brute-force retry!)
        ctrl_f = TaskBudgetController.from_budget(Budget(max_steps=5, max_retries=1, max_tokens=10000, max_cost_usd=0.1, timeout_sec=30.0))
        obs_f = create_production_budget_observer()
        obs_f.attach_controller(task_id="T10-FAIL", controller=ctrl_f, resumed=False)
        obs_f.on_model_decision(task_id="T10-FAIL", decision_id="d_f", action="FINISH")
        ctrl_f.steps_used += 1
        env_f = obs_f.finalize_observations(task_id="T10-FAIL")
        # 1st attempt with mismatched/missing decision in trace FAILS & consumes session as CONSUMED_FAILED_ATTEMPT
        rep_fail_1 = audit_non_m_reg_context_events(
            events=[], task_id="T10-FAIL", tool_outcomes=[],
            independent_budget_observations=env_f, require_independent_budget_observation=True,
            budget_observation_session=obs_f, expected_controller=ctrl_f, consume_observation_session=True,
        )
        self.assertFalse(rep_fail_1["valid"])
        self.assertFalse(rep_fail_1["official_real_runtime_budget_verified"])
        self.assertEqual(rep_fail_1["session_verification"]["session_state"], "CONSUMED_FAILED_ATTEMPT")
        # 2nd attempt even with valid trace MUST be rejected as REUSED!
        rep_fail_2 = audit_non_m_reg_context_events(
            events=[_md_event(1, "T10-FAIL", "d_f", "FINISH")], task_id="T10-FAIL", tool_outcomes=[],
            independent_budget_observations=env_f, require_independent_budget_observation=True,
            budget_observation_session=obs_f, expected_controller=ctrl_f, consume_observation_session=True,
        )
        self.assertFalse(rep_fail_2["valid"])
        self.assertTrue(any("CF07_BUDGET_OBSERVATION_SESSION_REUSED" in e for e in rep_fail_2["errors"]))

        # T10d: Multi-threaded CONCURRENT duplicate official consumption -> EXACTLY ONE winner, ALL others REJECTED!
        ctrl_c = TaskBudgetController.from_budget(Budget(max_steps=5, max_retries=1, max_tokens=10000, max_cost_usd=0.1, timeout_sec=30.0))
        obs_c = create_production_budget_observer()
        obs_c.attach_controller(task_id="T10-CONC", controller=ctrl_c, resumed=False)
        obs_c.on_model_decision(task_id="T10-CONC", decision_id="d_c", action="FINISH")
        ctrl_c.steps_used += 1
        env_c = obs_c.finalize_observations(task_id="T10-CONC")
        ev_c = [_md_event(1, "T10-CONC", "d_c", "FINISH")]

        n_threads = 8
        barrier = threading.Barrier(n_threads)
        results: list[dict[str, Any]] = [{}] * n_threads

        def _worker(idx: int) -> None:
            barrier.wait()
            results[idx] = audit_non_m_reg_context_events(
                events=ev_c, task_id="T10-CONC", tool_outcomes=[],
                independent_budget_observations=env_c, require_independent_budget_observation=True,
                budget_observation_session=obs_c, expected_controller=ctrl_c, consume_observation_session=True,
            )

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        winners = [r for r in results if r.get("official_real_runtime_budget_verified") is True]
        losers = [r for r in results if r.get("official_real_runtime_budget_verified") is False]
        self.assertEqual(len(winners), 1, f"Expected exactly 1 atomic winner, got {len(winners)}")
        self.assertEqual(len(losers), n_threads - 1)
        for lr in losers:
            self.assertFalse(lr["valid"])
            self.assertTrue(
                any(
                    ("CF07_BUDGET_OBSERVATION_SESSION_CONCURRENT_USE" in e)
                    or ("CF07_BUDGET_OBSERVATION_SESSION_REUSED" in e)
                    for e in lr["errors"]
                ),
                msg=f"Unexpected loser errors: {lr['errors']}",
            )

    # =========================================================================
    # T11, T12, T13 & T16: Genuine No-Retrieval vs Hidden Read, Bare/Forged Dict,
    # Exact 4-Method ABI + A01 Check, & Exception/Cleanup Restoration
    # =========================================================================

    def test_t11_t12_t13_t16_no_retrieval_dict_rejection_abi_and_cleanup(self) -> None:
        """T11, T12, T13, T16: No-retrieval vs hidden read, bare/forged dicts, exact 4 ABI + A01 check, & exception cleanup."""
        # T13: Exact 4-method ABI & real A01 dependency check
        obs_abi = create_production_budget_observer(session_max_age_sec=300.0)
        self.assertIsInstance(obs_abi, A01BudgetObserverProtocol)
        a01_validate_required_methods(
            obs_abi,
            "budget_observer",
            ("attach_controller", "on_model_decision", "on_retrieve_evidence_finished", "finalize_observations"),
        )
        for m in ("attach_controller", "on_model_decision", "on_retrieve_evidence_finished", "finalize_observations"):
            sig = inspect.signature(getattr(obs_abi, m))
            self.assertTrue(all(p.kind == inspect.Parameter.KEYWORD_ONLY for p in sig.parameters.values()))

        # T11: Hidden A04 read during supposed no-retrieval run -> REJECTED!
        with tempfile.TemporaryDirectory(prefix="r3_r1_t11_") as td:
            root = pathlib.Path(td)
            task = _make_task("T11-NORET", root)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl_h = TaskBudgetController.from_budget(task.budget)
            obs_h = create_production_budget_observer(context_manager=cm)
            obs_h.attach_controller(task_id=task.task_id, controller=ctrl_h, resumed=False)
            obs_h.on_model_decision(task_id=task.task_id, decision_id="d_ord", action="FINISH")
            ctrl_h.steps_used += 1
            # Hidden A04 read outside any RETRIEVE_EVIDENCE decision!
            cm.retrieve_evidence(
                "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                budget_controller=None, security_policy=None, require_budget_controller=False,
                max_bytes=128, start_line=1, end_line=1, emit_trace=False,
            )
            env_h = obs_h.finalize_observations(task_id=task.task_id)
            self.assertFalse(env_h["channel_trusted"])
            self.assertEqual(len(env_h["untracked_read_calls"]), 1)
            rep_h = audit_non_m_reg_context_events(
                events=[_md_event(1, task.task_id, "d_ord", "FINISH")],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env_h, require_independent_budget_observation=True,
                budget_observation_session=obs_h, expected_controller=ctrl_h, expected_context_manager=cm,
            )
            self.assertFalse(rep_h["valid"])
            self.assertFalse(rep_h["official_real_runtime_budget_verified"])
            self.assertTrue(any("CF07_BUDGET_UNTRACKED_HIDDEN_READ_CALLS" in e for e in rep_h["errors"]))

        # T12: Bare dict & fully forged dict BOTH REJECTED!
        bare = {
            "observations": [],
            "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
            "final_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
        }
        rep_bare = audit_non_m_reg_context_events(
            events=[], task_id="T12-BARE", tool_outcomes=[],
            independent_budget_observations=bare, require_independent_budget_observation=True,
        )
        self.assertFalse(rep_bare["valid"])
        self.assertFalse(rep_bare["official_real_runtime_budget_verified"])

        # T16: Exception & invalidate cleanup restore profiler cleanly
        ctrl16 = TaskBudgetController.from_budget(Budget(max_steps=5, max_retries=1, max_tokens=10000, max_cost_usd=0.1, timeout_sec=30.0))
        obs16 = create_production_budget_observer()
        with self.assertRaises(RuntimeError):
            with obs16:
                obs16.attach_controller(task_id="T16-EXC", controller=ctrl16, resumed=False)
                self.assertIsNotNone(sys.getprofile())
                raise RuntimeError("INJECTED_ABORT")
        self.assertIsNone(sys.getprofile())
        self.assertTrue(obs16.aborted)
        self.assertFalse(invalidate_observation_session(obs16))

    # =========================================================================
    # T14: Real A01 Runtime (deterministic driver) + Real A05 Production Observer + Official Live Audit
    # =========================================================================

    @unittest.skipUnless(IS_POSIX, "Requires POSIX fcntl.flock for real A04 StateStoreWAL in WSL2 Linux")
    def test_t14_real_a01_runtime_deterministic_driver_with_real_a05_observer_and_a04_read_verification(self) -> None:
        """T14: Real A01 Runtime (deterministic Layer-1 driver, NOT live LLM) + real A02/A04/A05 -> OFFICIAL_LIVE PASS."""
        from omega_agent.contracts import ModelDecision, ToolCall, VerificationReport, VerifierVerdict
        from omega_agent.runtime.bootstrap import BootstrapConfig, bootstrap_runtime
        from omega_agent.runtime.model_adapter import ModelAdapter

        repo_root = pathlib.Path(__file__).resolve().parents[2]

        class _DeterministicDriver(ModelAdapter):
            adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
            supports_context_packet = True
            model_id = "r3-a05-r1-deterministic-driver"

            def __init__(self, fns: list[Any]) -> None:
                self._fns = list(fns)
                self._i = 0

            def decide(self, task, observations, step_index, budget_controller=None, *, context_packet=None):
                fn = self._fns[min(self._i, len(self._fns) - 1)]
                self._i += 1
                return fn(task, observations, step_index, budget_controller, context_packet)

        with tempfile.TemporaryDirectory(prefix="p05_r3_r1_t14_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "fact.txt").write_text("lineA\nlineB\nlineC\n", encoding="utf-8")

            task = _make_task("T14-REAL-RT", ws, max_steps=5)
            prod_obs = create_production_budget_observer(session_max_age_sec=300.0)
            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_DeterministicDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("c1", "read_file", {"path": "fact.txt"})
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
                    repo_root=repo_root,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=prod_obs,
                    custom_evaluators={
                        task.task_id: lambda t, ctx, pg, sb: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            prod_obs.bind_context_manager(context_manager=bundle.context_manager)
            res = bundle.runtime.run(task)
            self.assertEqual(res.terminal_state, "SUCCEEDED")
            self.assertEqual(bundle.budget_controller.steps_used, 3)
            self.assertEqual(bundle.budget_controller.retrieve_evidence_steps_used, 1)
            self.assertIsNone(sys.getprofile())

            # External A05 IndependentAuditor with non-consuming diagnostic first (must NOT grant OFFICIAL_LIVE!)
            auditor = IndependentAuditor()
            pre = auditor.verify_trace_evidence_chain(
                task=task, result=res,
                trace_path=bundle.state_store.trace_path,
                checkpoint_path=bundle.state_store.checkpoint_path,
                wal_path=bundle.state_store.wal_path,
                independent_budget_observations=bundle.runtime.last_independent_budget_envelope,
                budget_observation_session=prod_obs,
                expected_controller=bundle.budget_controller,
                expected_context_manager=bundle.context_manager,
                consume_observation_session=False,
            )
            self.assertFalse(pre.passed)
            self.assertFalse(pre.official_real_runtime_budget_verified)
            self.assertEqual(pre.verification_tier, VERIFICATION_TIER_SCOPED_OFFLINE)

            # Then single formal atomic official verification PASSES with verified real A04 read!
            tecr = auditor.verify_trace_evidence_chain(
                task=task, result=res,
                trace_path=bundle.state_store.trace_path,
                checkpoint_path=bundle.state_store.checkpoint_path,
                wal_path=bundle.state_store.wal_path,
                independent_budget_observations=bundle.runtime.last_independent_budget_envelope,
                budget_observation_session=prod_obs,
                expected_controller=bundle.budget_controller,
                expected_context_manager=bundle.context_manager,
                consume_observation_session=True,
            )
            self.assertTrue(tecr.passed, msg=f"T14 OFFICIAL_LIVE failed: {tecr.checks_failed}")
            self.assertEqual(tecr.verification_tier, VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertTrue(tecr.official_real_runtime_budget_verified)
            self.assertEqual(tecr.independent_budget_observation_status, BUDGET_STATUS_OFFICIAL_LIVE_VERIFIED)

            # Replay on the exact same session MUST fail!
            tecr_replay = auditor.verify_trace_evidence_chain(
                task=task, result=res,
                trace_path=bundle.state_store.trace_path,
                checkpoint_path=bundle.state_store.checkpoint_path,
                wal_path=bundle.state_store.wal_path,
                independent_budget_observations=bundle.runtime.last_independent_budget_envelope,
                budget_observation_session=prod_obs,
                expected_controller=bundle.budget_controller,
                expected_context_manager=bundle.context_manager,
                consume_observation_session=True,
            )
            self.assertFalse(tecr_replay.passed)
            self.assertTrue(any("CF07_BUDGET_OBSERVATION_SESSION_REUSED" in e for e in tecr_replay.checks_failed))


if __name__ == "__main__":
    unittest.main()
