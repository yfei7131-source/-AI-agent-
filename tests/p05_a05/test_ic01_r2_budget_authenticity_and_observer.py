"""P05-IC01-R2-A05 Tests: Independent Budget Controller Observer, 4-Phase Unified Reconciliation
(R2-C02/C03/C04), and All 13 Required T05 Positive & Negative Controls.

All synthetic controller doubles and fixtures in this file are explicitly marked `TEST_ONLY` and
NEVER substitute for real A01/A05 cross-window joint Runtime verification.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import tempfile
import unittest
from typing import Any

try:
    from ._helpers import HashChainedTraceBuilder, build_clean_task_artifacts
except ImportError:
    from _helpers import HashChainedTraceBuilder, build_clean_task_artifacts

from omega_agent.verification import (
    Budget,
    IndependentAuditor,
    IndependentBudgetControllerObserver,
    RiskTier,
    TaskSpec,
    audit_non_m_reg_context_events,
    audit_single_task_evidence,
    create_production_budget_observer,
    verify_real_dependency_usage,
)
from omega_agent.verification.trace_audit import canonical_sha256


class _TestOnlyBudgetController:
    """TEST_ONLY pure-stdlib stand-in modeling real A02 TaskBudgetController counter semantics."""

    def __init__(self, *, max_steps: int = 10, steps_used: int = 0, retrieve_evidence_steps_used: int = 0) -> None:
        self.max_steps = max_steps
        self.steps_used = steps_used
        self.retrieve_evidence_steps_used = retrieve_evidence_steps_used

    def consume_retrieve_evidence_step(self, *, decision_id: str = "", evidence_id: str = "", operation: str = "fetch_lines") -> None:
        del decision_id, evidence_id, operation
        if self.steps_used >= self.max_steps:
            raise RuntimeError("MAX_STEPS_EXCEEDED")
        self.steps_used += 1
        self.retrieve_evidence_steps_used += 1

    def consume_ordinary_step(self) -> None:
        if self.steps_used >= self.max_steps:
            raise RuntimeError("MAX_STEPS_EXCEEDED")
        self.steps_used += 1


def _bo_record(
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
    source: str | None = "A02_CONTROLLER_COUNTERS",
    controller_class: str | None = "omega_agent.security.budget.TaskBudgetController",
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "task_id": task_id,
        "decision_id": decision_id,
        "evidence_id": evidence_id,
        "operation": operation,
        "steps_used_before": sb,
        "steps_used_after": sa,
        "steps_used_delta": (sa - sb) if (type(sb) is int and type(sa) is int) else sa,
        "retrieve_evidence_steps_before": rb,
        "retrieve_evidence_steps_after": ra,
        "retrieve_evidence_steps_delta": (ra - rb) if (type(rb) is int and type(ra) is int) else ra,
        "consumption_attempted": consumption_attempted,
        "consumption_outcome": consumption_outcome,
        "retrieval_outcome": retrieval_outcome,
        "diagnostic_code": diagnostic_code,
    }
    if source is not None:
        rec["budget_observation_source"] = source
    if controller_class is not None:
        rec["controller_class"] = controller_class
    return rec


def _success_ev(seq: int, bo: dict[str, Any], *, locator: str = "lines:1-5") -> dict[str, Any]:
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
            "source_sha256": hashlib.sha256(b"raw_source_doc").hexdigest(),
            "excerpt_sha256": hashlib.sha256(f"excerpt:{seq}".encode("utf-8")).hexdigest(),
            "source_byte_length": 4096,
            "byte_length": 120,
            "effective_hard_cap_bytes": 32000,
            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
            "step_consumed": True,
            "untrusted_data_tagged": True,
            "counts_toward_m_reg": False,
            "forged_external_tool_outcome": False,
            "budget_observation": bo,
        },
    }


def _state_trans_ret_ev(seq: int, state: str, bo: dict[str, Any], *, step_consumed: bool) -> dict[str, Any]:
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
    return {
        "seq": seq,
        "task_id": bo["task_id"],
        "event_type": "state_transition",
        "data": data,
    }


def _md_ret(seq: int, task_id: str, decision_id: str, bo: dict[str, Any] | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {"action": "RETRIEVE_EVIDENCE", "decision_id": decision_id}
    if bo is not None:
        d["budget_observation"] = dict(bo)
    return {"seq": seq, "task_id": task_id, "event_type": "model_decision", "data": d}


class TestIC01R2BudgetAuthenticityAndObserver(unittest.TestCase):
    # =========================================================================
    # Scenario 1 & 2: All 4 Outcome Phases + Pre- & Post-Consumption Cancellation
    # =========================================================================

    def test_s01_s02_four_phases_and_pre_post_consumption_cancellation_with_live_observer(self) -> None:
        """T05 #1 & #2: Live IndependentBudgetControllerObserver captures all 4 phases incl. pre/post-consume cancel."""
        ctrl = _TestOnlyBudgetController(max_steps=10)
        obs = IndependentBudgetControllerObserver(task_id="T-R2-4P", controller=ctrl, is_test_only_probe=True)

        with obs.observe():
            # 1) ADMISSION_DENIED (0 consume)
            with obs.observe_retrieval_decision(decision_id="d1_deny", evidence_id="ev:OTHER:0001", operation="fetch_lines") as c:
                c["retrieval_outcome"] = "ADMISSION_DENIED"
                c["consumption_outcome"] = "DENIED_BEFORE_CONSUMPTION"
                c["diagnostic_code"] = "CROSS_TASK_EVIDENCE_DENIED"

            # 2) UNCONSUMED pre-consumption cancel (0 consume)
            with obs.observe_retrieval_decision(decision_id="d2_pre_cancel", evidence_id="ev:T-R2-4P:0001", operation="fetch_lines") as c:
                c["retrieval_outcome"] = "UNCONSUMED"
                c["consumption_outcome"] = "CANCELLED_BEFORE_CONSUMPTION"
                c["diagnostic_code"] = "USER_CANCELLED_BEFORE_CONSUME"

            # 3) POST_CONSUMPTION_READ_FAILURE (consumed 1, then cancelled/failed after consume!)
            with obs.observe_retrieval_decision(decision_id="d3_post_cancel", evidence_id="ev:T-R2-4P:0001", operation="fetch_lines") as c:
                ctrl.consume_retrieve_evidence_step(decision_id="d3_post_cancel", evidence_id="ev:T-R2-4P:0001")
                c["retrieval_outcome"] = "POST_CONSUMPTION_READ_FAILURE"
                c["consumption_outcome"] = "CONSUMED_THEN_CANCELLED"
                c["diagnostic_code"] = "USER_CANCELLED_AFTER_CONSUME"

            # 4) SUCCESS (consumed 1, read OK)
            with obs.observe_retrieval_decision(decision_id="d4_ok", evidence_id="ev:T-R2-4P:0001", operation="fetch_lines") as c:
                ctrl.consume_retrieve_evidence_step(decision_id="d4_ok", evidence_id="ev:T-R2-4P:0001")
                c["retrieval_outcome"] = "SUCCESS"
                c["consumption_outcome"] = "CONSUMED_AND_READ_OK"

        env = obs.export_envelope()
        self.assertEqual(env["initial_controller_state"], {"steps_used": 0, "retrieve_evidence_steps_used": 0})
        self.assertEqual(env["final_controller_state"], {"steps_used": 2, "retrieve_evidence_steps_used": 2})
        self.assertEqual(env["total_consume_calls_observed"], 2)
        self.assertTrue(env["channel_trusted"])

        bo1 = _bo_record(task_id="T-R2-4P", decision_id="d1_deny", evidence_id="ev:OTHER:0001", operation="fetch_lines", sb=0, sa=0, rb=0, ra=0, consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION", retrieval_outcome="ADMISSION_DENIED", diagnostic_code="CROSS_TASK_EVIDENCE_DENIED")
        bo2 = _bo_record(task_id="T-R2-4P", decision_id="d2_pre_cancel", evidence_id="ev:T-R2-4P:0001", operation="fetch_lines", sb=0, sa=0, rb=0, ra=0, consumption_attempted=False, consumption_outcome="CANCELLED_BEFORE_CONSUMPTION", retrieval_outcome="UNCONSUMED", diagnostic_code="USER_CANCELLED_BEFORE_CONSUME")
        bo3 = _bo_record(task_id="T-R2-4P", decision_id="d3_post_cancel", evidence_id="ev:T-R2-4P:0001", operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_THEN_CANCELLED", retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="USER_CANCELLED_AFTER_CONSUME")
        bo4 = _bo_record(task_id="T-R2-4P", decision_id="d4_ok", evidence_id="ev:T-R2-4P:0001", operation="fetch_lines", sb=1, sa=2, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")

        events = [
            {"seq": 0, "task_id": "T-R2-4P", "event_type": "state_transition", "data": {"state": "EXECUTING"}},
            _state_trans_ret_ev(1, "FAILED", bo1, step_consumed=False),
            _state_trans_ret_ev(2, "CANCELLED", bo2, step_consumed=False),
            _md_ret(3, "T-R2-4P", "d3_post_cancel", bo3),
            _state_trans_ret_ev(4, "CANCELLED", bo3, step_consumed=True),
            _md_ret(5, "T-R2-4P", "d4_ok", bo4),
            _success_ev(6, bo4),
        ]
        # R2-GPT-02 hardened: plain serialized envelope / TEST_ONLY direct observe() is SCOPED_OFFLINE, never OFFICIAL_LIVE!
        rep_strict_plain = audit_non_m_reg_context_events(
            events=events,
            task_id="T-R2-4P",
            tool_outcomes=[],
            independent_budget_observations=env,
            require_independent_budget_observation=True,
        )
        self.assertFalse(rep_strict_plain["valid"])
        self.assertFalse(rep_strict_plain["official_real_runtime_budget_verified"])
        self.assertIn("CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION", rep_strict_plain["errors"])

        rep = audit_non_m_reg_context_events(
            events=events,
            task_id="T-R2-4P",
            tool_outcomes=[],
            independent_budget_observations=env,
            require_independent_budget_observation=False,
        )
        self.assertTrue(rep["valid"], msg=f"Unexpected errors: {rep['errors']}")
        self.assertEqual(rep["verification_tier"], "SCOPED_OFFLINE")
        self.assertFalse(rep["official_real_runtime_budget_verified"])
        self.assertEqual(rep["evidence_retrieval_success_count"], 1)
        self.assertEqual(rep["state_transition_retrieval_count"], 3)
        self.assertEqual(rep["retrieval_decisions_count"], 4)

        # Negative control: Mislabeling post-consumption cancellation as UNCONSUMED MUST FAIL!
        bad_bo3 = dict(bo3, retrieval_outcome="UNCONSUMED", consumption_outcome="CANCELLED_BEFORE_CONSUMPTION")
        bad_events = [
            _md_ret(3, "T-R2-4P", "d3_post_cancel"),
            _state_trans_ret_ev(4, "CANCELLED", bad_bo3, step_consumed=False),
        ]
        bad_rep = audit_non_m_reg_context_events(
            events=bad_events,
            task_id="T-R2-4P",
            tool_outcomes=[],
        )
        self.assertFalse(bad_rep["valid"])
        self.assertTrue(any("CF07_BUDGET_CONSUMED_CANCELLATION_MISLABELED_UNCONSUMED" in e for e in bad_rep["errors"]))

    # =========================================================================
    # Scenario 3, 4 & 5: Last Lawful Step + Exhausted + Interleaved Ordinary Tools + WAL Non-Zero Baseline
    # =========================================================================

    def test_s03_s04_s05_last_lawful_step_exhaustion_interleaved_tools_and_nonzero_recovery_baseline(self) -> None:
        """T05 #3, #4, #5: Non-zero WAL recovery baseline (steps=3, ret=1), interleaved ordinary tools, last lawful step, exhaustion."""
        # Simulate WAL-recovered non-zero controller state: steps_used=3, retrieve_evidence_steps_used=1, max_steps=6
        ctrl = _TestOnlyBudgetController(max_steps=6, steps_used=3, retrieve_evidence_steps_used=1)
        obs = IndependentBudgetControllerObserver(task_id="T-R2-REC", controller=ctrl, is_test_only_probe=True)

        with obs.observe():
            # Ordinary tool step: 3 -> 4 (NOT retrieval!)
            ctrl.consume_ordinary_step()
            # Retrieval 1: 4 -> 5, ret 1 -> 2
            with obs.observe_retrieval_decision(decision_id="d_rec_1", evidence_id="ev:T-R2-REC:0001", operation="fetch_lines") as c:
                ctrl.consume_retrieve_evidence_step(decision_id="d_rec_1", evidence_id="ev:T-R2-REC:0001")
                c["retrieval_outcome"] = "SUCCESS"
                c["consumption_outcome"] = "CONSUMED_AND_READ_OK"
            # Last lawful step (5 -> 6, ret 2 -> 3)
            with obs.observe_retrieval_decision(decision_id="d_rec_last", evidence_id="ev:T-R2-REC:0002", operation="fetch_lines") as c:
                ctrl.consume_retrieve_evidence_step(decision_id="d_rec_last", evidence_id="ev:T-R2-REC:0002")
                c["retrieval_outcome"] = "SUCCESS"
                c["consumption_outcome"] = "CONSUMED_AND_READ_OK"
            # Exhausted budget attempt (6 == max_steps -> raises, delta=0!)
            with obs.observe_retrieval_decision(decision_id="d_rec_exh", evidence_id="ev:T-R2-REC:0003", operation="fetch_lines") as c:
                try:
                    ctrl.consume_retrieve_evidence_step(decision_id="d_rec_exh", evidence_id="ev:T-R2-REC:0003")
                except RuntimeError:
                    c["retrieval_outcome"] = "ADMISSION_DENIED"
                    c["consumption_outcome"] = "BUDGET_EXHAUSTED_BEFORE_CONSUMPTION"
                    c["diagnostic_code"] = "MAX_STEPS_EXCEEDED"

        env = obs.export_envelope()
        self.assertEqual(env["initial_controller_state"], {"steps_used": 3, "retrieve_evidence_steps_used": 1})
        self.assertEqual(env["final_controller_state"], {"steps_used": 6, "retrieve_evidence_steps_used": 3})
        self.assertEqual(env["ordinary_non_retrieval_steps_delta"], 1)  # 3 total steps - 2 retrieval steps == 1 ordinary step!

        bo1 = _bo_record(task_id="T-R2-REC", decision_id="d_rec_1", evidence_id="ev:T-R2-REC:0001", operation="fetch_lines", sb=4, sa=5, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
        bo2 = _bo_record(task_id="T-R2-REC", decision_id="d_rec_last", evidence_id="ev:T-R2-REC:0002", operation="fetch_lines", sb=5, sa=6, rb=2, ra=3, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
        bo3 = _bo_record(task_id="T-R2-REC", decision_id="d_rec_exh", evidence_id="ev:T-R2-REC:0003", operation="fetch_lines", sb=6, sa=6, rb=3, ra=3, consumption_attempted=True, consumption_outcome="BUDGET_EXHAUSTED_BEFORE_CONSUMPTION", retrieval_outcome="ADMISSION_DENIED", diagnostic_code="MAX_STEPS_EXCEEDED")

        events = [
            _md_ret(1, "T-R2-REC", "d_rec_1", bo1),
            _success_ev(2, bo1),
            _md_ret(3, "T-R2-REC", "d_rec_last", bo2),
            _success_ev(4, bo2),
            _state_trans_ret_ev(5, "FAILED", bo3, step_consumed=False),
        ]
        rep = audit_non_m_reg_context_events(
            events=events,
            task_id="T-R2-REC",
            tool_outcomes=[],
            independent_budget_observations=env,
            require_independent_budget_observation=False,
        )
        self.assertTrue(rep["valid"], msg=f"WAL non-zero recovery baseline failed: {rep['errors']}")
        self.assertEqual(rep["verification_tier"], "SCOPED_OFFLINE")
        self.assertFalse(rep["official_real_runtime_budget_verified"])

    # =========================================================================
    # Scenario 6: Genuine No-Retrieval Task Independent Zero-Consumption Proof
    # =========================================================================

    def test_s06_no_retrieval_events_requires_independent_zero_consumption_proof(self) -> None:
        """T05 #6: Absence of retrieval events in trace ALONE NEVER proves NO_RETRIEVAL_EVENTS."""
        ordinary_events = [
            {"seq": 0, "task_id": "T-R2-NORET", "event_type": "state_transition", "data": {"state": "RECEIVED"}},
            {"seq": 1, "task_id": "T-R2-NORET", "event_type": "state_transition", "data": {"state": "SUCCEEDED"}},
        ]
        # 6a. Without independent observation -> NEVER NO_RETRIEVAL_EVENTS; strict mode FAILS CLOSED!
        r_no_obs = audit_non_m_reg_context_events(
            events=ordinary_events,
            task_id="T-R2-NORET",
            tool_outcomes=[],
            independent_budget_observations=None,
            require_independent_budget_observation=True,
        )
        self.assertFalse(r_no_obs["valid"])
        self.assertFalse(r_no_obs["real_budget_evidence_verified"])
        self.assertEqual(r_no_obs["budget_verification_status"], "UNVERIFIED_ABSENCE_OF_RETRIEVAL_NO_INDEPENDENT_OBSERVATION")
        self.assertTrue(any("CF07_BUDGET_MISSING_INDEPENDENT_CONTROLLER_OBSERVATION" in e for e in r_no_obs["errors"]))

        # 6b. Trace claims 0 retrievals, BUT independent controller actually consumed 1 retrieval -> HIDDEN RETRIEVAL CAUGHT!
        ctrl_hidden = _TestOnlyBudgetController(max_steps=5)
        obs_hidden = IndependentBudgetControllerObserver(task_id="T-R2-NORET", controller=ctrl_hidden, is_test_only_probe=True)
        with obs_hidden.observe():
            ctrl_hidden.consume_retrieve_evidence_step(decision_id="d_hidden", evidence_id="ev:T-R2-NORET:0001")
        r_hidden = audit_non_m_reg_context_events(
            events=ordinary_events,
            task_id="T-R2-NORET",
            tool_outcomes=[],
            independent_budget_observations=obs_hidden.export_envelope(),
            require_independent_budget_observation=True,
        )
        self.assertFalse(r_hidden["valid"])
        self.assertTrue(any("CF07_BUDGET_HIDDEN_RETRIEVAL_IN_CONTROLLER_MISSING_FROM_TRACE" in e for e in r_hidden["errors"]))

        # 6c. Genuine ordinary-only run observed by production A05 4-method lifecycle -> NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED!
        ctrl_clean = _TestOnlyBudgetController(max_steps=5, steps_used=1, retrieve_evidence_steps_used=0)
        obs_clean = create_production_budget_observer()
        obs_clean.attach_controller(task_id="T-R2-NORET", controller=ctrl_clean, resumed=False)
        obs_clean.on_model_decision(task_id="T-R2-NORET", decision_id="dec:T-R2-NORET:1", action="TOOL_CALL")
        ctrl_clean.consume_ordinary_step()
        env_clean = obs_clean.finalize_observations(task_id="T-R2-NORET")
        ordinary_events_with_md = [
            {"seq": 0, "task_id": "T-R2-NORET", "event_type": "state_transition", "data": {"state": "RECEIVED"}},
            {"seq": 1, "task_id": "T-R2-NORET", "event_type": "model_decision", "data": {"action": "TOOL_CALL", "decision_id": "dec:T-R2-NORET:1"}},
            {"seq": 2, "task_id": "T-R2-NORET", "event_type": "state_transition", "data": {"state": "SUCCEEDED"}},
        ]
        # Passing plain env_clean alone (no live session) MUST NOT earn OFFICIAL_LIVE or NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED!
        r_plain_only = audit_non_m_reg_context_events(
            events=ordinary_events_with_md,
            task_id="T-R2-NORET",
            tool_outcomes=[],
            independent_budget_observations=env_clean,
            require_independent_budget_observation=True,
        )
        self.assertFalse(r_plain_only["valid"])
        self.assertFalse(r_plain_only["official_real_runtime_budget_verified"])

        # Passing live A05 session + bound controller object earns OFFICIAL_LIVE & NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED!
        r_ok = audit_non_m_reg_context_events(
            events=ordinary_events_with_md,
            task_id="T-R2-NORET",
            tool_outcomes=[],
            independent_budget_observations=env_clean,
            require_independent_budget_observation=True,
            budget_observation_session=obs_clean,
            expected_controller=ctrl_clean,
        )
        self.assertTrue(r_ok["valid"], msg=f"Genuine zero-retrieval failed: {r_ok['errors']}")
        self.assertEqual(r_ok["verification_tier"], "OFFICIAL_LIVE")
        self.assertTrue(r_ok["real_budget_evidence_verified"])
        self.assertTrue(r_ok["official_real_runtime_budget_verified"])
        self.assertEqual(r_ok["budget_verification_status"], "NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED")

    # =========================================================================
    # Scenario 7, 8, 9, 10, 11: All Negative Controls (Missing/Forged Source, Bool,
    # Double Charge, Trace vs Controller Mismatch, Laundered Copy, Extra/Missing, Dup Canonical)
    # =========================================================================

    def test_s07_s08_missing_phase_bad_source_bool_counters_and_alias_conflicts_rejected(self) -> None:
        """T05 #7 & #8: Missing phase never defaults to SUCCESS; bad/laundered source; bool counters; alias conflict."""
        # Missing phase & missing source
        bo_no_phase = _bo_record(
            task_id="T-NEG", decision_id="d_np", evidence_id="ev:T-NEG:0001", operation="fetch_lines",
            sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK",
            retrieval_outcome="SUCCESS", source=None,
        )
        del bo_no_phase["retrieval_outcome"]
        r1 = audit_non_m_reg_context_events(
            events=[_md_ret(1, "T-NEG", "d_np"), _success_ev(2, bo_no_phase)],
            task_id="T-NEG",
            tool_outcomes=[],
        )
        self.assertFalse(r1["valid"])
        self.assertTrue(any("CF07_BUDGET_MISSING_OUTCOME_PHASE" in e for e in r1["errors"]))
        self.assertTrue(any("CF07_BUDGET_MISSING_OBSERVATION_SOURCE" in e for e in r1["errors"]))

        # Bool counters (True/False masquerading as 1/0!)
        bo_bool = _bo_record(
            task_id="T-NEG", decision_id="d_bool", evidence_id="ev:T-NEG:0001", operation="fetch_lines",
            sb=False, sa=True, rb=False, ra=True,  # type: ignore[arg-type]
            consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
        )
        r_bool = audit_non_m_reg_context_events(
            events=[_md_ret(1, "T-NEG", "d_bool"), _success_ev(2, bo_bool)],
            task_id="T-NEG",
            tool_outcomes=[],
        )
        self.assertFalse(r_bool["valid"])
        self.assertTrue(any("CF07_RETRIEVAL_INVALID_STEP_BEFORE_AFTER" in e for e in r_bool["errors"]))
        self.assertTrue(any("CF07_BUDGET_INVALID_RETRIEVE_STEPS_BEFORE_AFTER" in e for e in r_bool["errors"]))

        # Alias conflict (top-level step_after=2 vs budget_observation.steps_used_after=1)
        bo_ok = _bo_record(
            task_id="T-NEG", decision_id="d_al", evidence_id="ev:T-NEG:0001", operation="fetch_lines",
            sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
        )
        ev_al = _success_ev(2, bo_ok)
        ev_al["data"]["step_after"] = 2
        r_al = audit_non_m_reg_context_events(
            events=[_md_ret(1, "T-NEG", "d_al"), ev_al],
            task_id="T-NEG",
            tool_outcomes=[],
        )
        self.assertFalse(r_al["valid"])
        self.assertTrue(any("CF07_BUDGET_ALIAS_CONFLICT" in e for e in r_al["errors"]))

        # Non-SUCCESS state_transition fabricating read hashes MUST FAIL
        bo_deny = _bo_record(
            task_id="T-NEG", decision_id="d_fab", evidence_id=None, operation="fetch_lines",
            sb=0, sa=0, rb=0, ra=0, consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION",
            retrieval_outcome="ADMISSION_DENIED", diagnostic_code="MISSING_EVIDENCE_ID",
        )
        ev_fab = _state_trans_ret_ev(2, "FAILED", bo_deny, step_consumed=False)
        ev_fab["data"]["excerpt_sha256"] = "a" * 64
        r_fab = audit_non_m_reg_context_events(events=[ev_fab], task_id="T-NEG", tool_outcomes=[])
        self.assertFalse(r_fab["valid"])
        self.assertTrue(any("CF07_BUDGET_FABRICATED_READ_HASH_ON_NON_SUCCESS" in e for e in r_fab["errors"]))

    def test_s09_s10_s11_laundered_channel_corroborating_conflict_missing_extra_and_dup_canonical(self) -> None:
        """T05 #9, #10, #11: Laundered Runtime copy rejected; corroborating conflict rejected; missing/extra/dup canonical rejected."""
        bo1 = _bo_record(
            task_id="T-NEG2", decision_id="d1", evidence_id="ev:T-NEG2:0001", operation="fetch_lines",
            sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
        )
        # 1. Laundered observation_channel copied from Runtime.last_budget_observations MUST FAIL!
        r_launder = audit_non_m_reg_context_events(
            events=[_md_ret(1, "T-NEG2", "d1", bo1), _success_ev(2, bo1)],
            task_id="T-NEG2",
            tool_outcomes=[],
            independent_budget_observations={
                "observation_channel": "RUNTIME_LAST_BUDGET_OBSERVATIONS_COPY",
                "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
                "final_controller_state": {"steps_used": 1, "retrieve_evidence_steps_used": 1},
                "observations": [bo1],
            },
            require_independent_budget_observation=True,
        )
        self.assertFalse(r_launder["valid"])
        self.assertTrue(any("CF07_BUDGET_LAUNDERED_NON_INDEPENDENT_OBSERVATION" in e for e in r_launder["errors"]))

        # 2. Corroborating model_decision budget_observation disagrees with canonical record -> FAIL!
        bo1_bad_md = dict(bo1, steps_used_after=2)
        r_corrob = audit_non_m_reg_context_events(
            events=[_md_ret(1, "T-NEG2", "d1", bo1_bad_md), _success_ev(2, bo1)],
            task_id="T-NEG2",
            tool_outcomes=[],
        )
        self.assertFalse(r_corrob["valid"])
        self.assertTrue(any("CF07_BUDGET_CORROBORATING_COPY_CONFLICT" in e for e in r_corrob["errors"]))

        # 3. Duplicate canonical events for SAME decision_id (evidence_retrieval + state_transition) -> FAIL!
        r_dup = audit_non_m_reg_context_events(
            events=[
                _md_ret(1, "T-NEG2", "d1", bo1),
                _success_ev(2, bo1),
                _state_trans_ret_ev(3, "FAILED", dict(bo1, retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", consumption_outcome="CONSUMED_BUT_READ_FAILED", diagnostic_code="ERR"), step_consumed=True),
            ],
            task_id="T-NEG2",
            tool_outcomes=[],
        )
        self.assertFalse(r_dup["valid"])
        self.assertTrue(any("CF07_BUDGET_DUPLICATE_DECISION_ID:decision=d1" in e for e in r_dup["errors"]))

        # 4. Missing & extra controller decisions rejected bidirectionally
        bo_extra = _bo_record(
            task_id="T-NEG2", decision_id="d_extra_in_ctrl", evidence_id="ev:T-NEG2:0002", operation="fetch_lines",
            sb=1, sa=2, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
        )
        r_extra = audit_non_m_reg_context_events(
            events=[_md_ret(1, "T-NEG2", "d1", bo1), _success_ev(2, bo1)],
            task_id="T-NEG2",
            tool_outcomes=[],
            independent_budget_observations={
                "is_test_only_probe": True,
                "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
                "final_controller_state": {"steps_used": 2, "retrieve_evidence_steps_used": 2},
                "observations": [bo1, bo_extra],
            },
            require_independent_budget_observation=True,
        )
        self.assertFalse(r_extra["valid"])
        self.assertTrue(any("CF07_BUDGET_CONTROLLER_DECISION_MISSING_IN_TRACE:d_extra_in_ctrl" in e for e in r_extra["errors"]))

    # =========================================================================
    # Scenario 12 & 13: Wrong/Shadow Budget Controller Identity + Unwired Strict Audit (R1-GPT-04)
    # =========================================================================

    def test_s12_shadow_wrong_budget_controller_and_idle_correct_controller_rejected(self) -> None:
        """T05 #12: Bound controller held idle while shadow controller is invoked -> observer marks untrusted & audit FAILS!"""
        bound_ctrl = _TestOnlyBudgetController(max_steps=10)
        shadow_ctrl = _TestOnlyBudgetController(max_steps=10)
        obs = IndependentBudgetControllerObserver(task_id="T-SHADOW", controller=bound_ctrl, is_test_only_probe=True)

        with obs.observe():
            # Business code mistakenly invokes shadow_ctrl instead of bound_ctrl!
            shadow_ctrl.consume_retrieve_evidence_step(decision_id="d_sh", evidence_id="ev:T-SHADOW:0001")

        env = obs.export_envelope()
        self.assertFalse(env["channel_trusted"])
        self.assertEqual(len(env["shadow_controller_invocations"]), 1)
        self.assertEqual(env["total_consume_calls_observed"], 0)
        self.assertEqual(bound_ctrl.retrieve_evidence_steps_used, 0)
        self.assertEqual(shadow_ctrl.retrieve_evidence_steps_used, 1)

        bo_sh = _bo_record(
            task_id="T-SHADOW", decision_id="d_sh", evidence_id="ev:T-SHADOW:0001", operation="fetch_lines",
            sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
        )
        rep = audit_non_m_reg_context_events(
            events=[_md_ret(1, "T-SHADOW", "d_sh", bo_sh), _success_ev(2, bo_sh)],
            task_id="T-SHADOW",
            tool_outcomes=[],
            independent_budget_observations=env,
            require_independent_budget_observation=True,
        )
        self.assertFalse(rep["valid"])
        self.assertTrue(any("CF07_BUDGET_SHADOW_OR_UNTRUSTED_CONTROLLER_CHANNEL" in e for e in rep["errors"]))
        self.assertTrue(any("CF07_BUDGET_SHADOW_CONTROLLER_INVOKED" in e for e in rep["errors"]))

    def test_s13_formal_verify_trace_evidence_chain_enforces_strict_independent_observation_by_default(self) -> None:
        """T05 #13 (R1-GPT-04): IndependentAuditor.verify_trace_evidence_chain enforces require_independent_budget_observation=True by default."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            prereg, result, trace_p, ckpt_p, _ = build_clean_task_artifacts(base, task_id="C1-01")
            spec_obj = TaskSpec(
                task_id="C1-01",
                title="strict default test",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="test",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(base),
                budget=Budget(max_steps=10, timeout_sec=60),
            )
            auditor = IndependentAuditor()

            # Calling formal verify_trace_evidence_chain WITHOUT independent_budget_observations MUST FAIL CLOSED!
            tecr_unwired = auditor.verify_trace_evidence_chain(
                task=spec_obj,
                result=result,
                trace_path=trace_p,
                checkpoint_path=ckpt_p,
                wal_path=None,
            )
            self.assertFalse(tecr_unwired.passed)
            self.assertTrue(
                any("CF07_BUDGET_MISSING_INDEPENDENT_CONTROLLER_OBSERVATION" in e for e in tecr_unwired.checks_failed)
            )

            # Plain dict without A05 live session MUST FAIL CLOSED (R2-GPT-02)!
            tecr_plain_dict = auditor.verify_trace_evidence_chain(
                task=spec_obj,
                result=result,
                trace_path=trace_p,
                checkpoint_path=ckpt_p,
                wal_path=None,
                independent_budget_observations={
                    "is_test_only_probe": True,
                    "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
                    "final_controller_state": {"steps_used": 2, "retrieve_evidence_steps_used": 0},
                    "total_consume_calls_observed": 0,
                    "observations": [],
                },
            )
            self.assertFalse(tecr_plain_dict.passed)
            self.assertFalse(tecr_plain_dict.official_real_runtime_budget_verified)
            self.assertIn("CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION", tecr_plain_dict.checks_failed)

            # Calling with genuine completed A05 production live session + bound controller -> OFFICIAL_LIVE PASS!
            ctrl_live = _TestOnlyBudgetController(max_steps=10, steps_used=0, retrieve_evidence_steps_used=0)
            obs_live = create_production_budget_observer()
            obs_live.attach_controller(task_id="C1-01", controller=ctrl_live, resumed=False)
            obs_live.on_model_decision(task_id="C1-01", decision_id="dec:C1-01:turn-1", action="TOOL_CALL")
            ctrl_live.consume_ordinary_step()
            obs_live.on_model_decision(task_id="C1-01", decision_id="dec:C1-01:turn-2", action="FINISH")
            ctrl_live.consume_ordinary_step()
            env_live = obs_live.finalize_observations(task_id="C1-01")
            tecr_wired = auditor.verify_trace_evidence_chain(
                task=spec_obj,
                result=result,
                trace_path=trace_p,
                checkpoint_path=ckpt_p,
                wal_path=None,
                independent_budget_observations=env_live,
                budget_observation_session=obs_live,
                expected_controller=ctrl_live,
            )
            self.assertTrue(tecr_wired.passed, msg=f"Wired strict audit failed: {tecr_wired.checks_failed}")
            self.assertEqual(tecr_wired.verification_tier, "OFFICIAL_LIVE")
            self.assertTrue(tecr_wired.official_real_runtime_budget_verified)
            self.assertTrue(tecr_wired.independent_no_retrieval_confirmed)
            self.assertEqual(
                tecr_wired.raw_audit["non_m_reg_audit"]["budget_verification_status"],
                "NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED",
            )


if __name__ == "__main__":
    unittest.main()
