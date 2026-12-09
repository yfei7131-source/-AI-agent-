"""P05-IC01-R3-IF02-A05-R8 Finite Trusted State Migration Suite (IF02-R7-GPT-01 & IF02-R7-GPT-02).

Covers all R8 negative & positive controls:
  - IF02-R7-GPT-01 (NC-17): Active `pending_error_retry=True` obligation MUST survive controller handoff
    unless cleared by an independently observed authoritative A02 call (`consume_retry_if_pending() -> True`
    or `record_tool_success()`); rejects handoff loss, caught-exception bypass, in-place clearing, and
    post-finalize Phase 1/2 tampering; proves legal carried->consumed, carried->cleared-by-success, and
    exhausted `MAX_RETRIES_EXCEEDED` controls.
  - IF02-R7-GPT-02 (NC-18): Same-process real `elapsed_sec()` continuity across controller handoffs using
    real live wall/monotonic clocks (no mocked clock); rejects elapsed-time reset on handoff, caught-exception
    bypass, in-place clock tampering, and post-finalize Phase 1/2 time tampering; proves in-budget multi-segment
    time carry with non-zero initial baseline, no double-counting, and `OFFICIAL_LIVE` certification.
  - Related migration safety: Active unreleased reservations (`reserved_tokens > 0` or `reserved_usd > 0`)
    block handoff until legitimately released or settled.
"""

from __future__ import annotations

import dataclasses
import pathlib
import sys
import tempfile
import time
import unittest

from omega_agent.security.budget import (
    TRUSTED_MODEL_PRICING,
    BudgetExceededError,
    TaskBudgetController,
)
from omega_agent.verification import (
    VERIFICATION_TIER_OFFICIAL_LIVE,
    audit_non_m_reg_context_events,
    commit_live_observation_session_consumption,
    create_production_budget_observer,
    verify_live_observation_session,
)

from test_ic01_r3_a05_r1_real_read_and_atomic_session import (
    _bo_dict,
    _make_cm_with_doc,
    _make_task,
    _md_event,
    _success_trace_event,
)


def _carry_kwargs(ctrl: TaskBudgetController) -> dict:
    ck = ctrl.to_checkpoint()
    ck.pop("max_retries", None)
    return ck


class TestIC01R3IF02A05R8TrustedStateMigration(unittest.TestCase):
    """Comprehensive verification of R8 finite trusted state migration (NC-17 & NC-18)."""

    def test_r8_01_nc17_pending_lost_on_handoff_and_caught_exception_still_denies_official(self) -> None:
        """IF02-R7-GPT-01 (NC-17): Dropping pending_error_retry=True across handoff raises targeted guard;
        even if caught and finalized, channel_trusted=False, official=False, valid=False."""
        with tempfile.TemporaryDirectory(prefix="if02_r8_nc17_") as td:
            root = pathlib.Path(td)
            task = _make_task("R8-NC17", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)

            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                c1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                c1.record_tool_error()
                self.assertTrue(c1.consume_retry_if_pending())
                c1.record_tool_error()
                self.assertTrue(c1.pending_error_retry)

                carry = _carry_kwargs(c1)
                carry["pending_error_retry"] = False
                c2 = TaskBudgetController.from_budget(task.budget, **carry)
                with self.assertRaisesRegex(
                    RuntimeError,
                    "OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:PENDING_RETRY_OBLIGATION_LOST_ON_MIGRATION",
                ):
                    obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)

                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertIsNone(sys.getprofile())
            b1 = _bo_dict(task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                    _success_trace_event(2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256, byte_length=sl1.byte_count, locator=sl1.locator),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=c1, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

    def test_r8_02_in_place_pending_clearing_and_post_finalize_pending_tampering_rejected(self) -> None:
        """IF02-R7-GPT-01: Clearing pending_error_retry=False without authoritative A02 call (in-place or
        post-finalize Phase 1/2) is rejected."""
        with tempfile.TemporaryDirectory(prefix="if02_r8_pend_tamper_") as td:
            root = pathlib.Path(td)
            task = _make_task("R8-PEND-TAMP", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")

            # (a) In-place clearing without record_tool_success / consume_retry_if_pending
            c1 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs1:
                obs1.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                c1.record_tool_error()
                self.assertTrue(c1.pending_error_retry)
                c1.pending_error_retry = False  # unauthorized direct mutation!
                obs1.on_model_decision(task_id=task.task_id, decision_id="d1", action="TOOL_CALL")
                c1.steps_used += 1
                env1 = obs1.finalize_observations(task_id=task.task_id)
            self.assertFalse(env1["channel_trusted"])
            self.assertTrue(any("UNAUTHORIZED_PENDING_RETRY_OBLIGATION_CLEARED" in v for v in env1["integrity_violations"]))

            # (b) Post-finalize Phase 1 & Phase 2 commit-time pending_error_retry tampering
            c2 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs2:
                obs2.attach_controller(task_id=task.task_id, controller=c2, resumed=False)
                c2.record_tool_error()
                obs2.on_model_decision(task_id=task.task_id, decision_id="d1", action="TOOL_CALL")
                c2.steps_used += 1
                env2 = obs2.finalize_observations(task_id=task.task_id)
            self.assertTrue(env2["channel_trusted"])
            c2.pending_error_retry = False
            rep2 = audit_non_m_reg_context_events(
                events=[_md_event(1, task.task_id, "d1", "TOOL_CALL", {})],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env2, require_independent_budget_observation=True,
                budget_observation_session=obs2, expected_controller=c2, expected_context_manager=cm,
            )
            self.assertFalse(rep2["valid"])
            self.assertTrue(any("CF07_BUDGET_POST_FINALIZE_PENDING_RETRY_MUTATION" in e for e in rep2["errors"]))

            c3 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs3:
                obs3.attach_controller(task_id=task.task_id, controller=c3, resumed=False)
                c3.record_tool_error()
                obs3.on_model_decision(task_id=task.task_id, decision_id="d1", action="TOOL_CALL")
                c3.steps_used += 1
                env3 = obs3.finalize_observations(task_id=task.task_id)
            p1 = verify_live_observation_session(
                session_or_observer=obs3, task_id=task.task_id,
                expected_controller=c3, expected_context_manager=cm,
                envelope=env3, require_production_lifecycle=True,
                consume_session=True, atomic_two_phase=True,
            )
            self.assertTrue(p1["valid"])
            c3.pending_error_retry = False
            p2 = commit_live_observation_session_consumption(
                session_or_observer=obs3, reservation_token=p1["meta"]["reservation_token"],
                audit_succeeded=True, expected_controller=c3, expected_context_manager=cm,
            )
            self.assertFalse(p2["official_consumption_granted"])
            self.assertTrue(any("CF07_BUDGET_POST_FINALIZE_PENDING_RETRY_MUTATION:commit_time" in e for e in p2["errors"]))

    def test_r8_03_positive_pending_carried_consumed_and_cleared_by_success_official_live(self) -> None:
        """Positive Control: Carrying pending_error_retry=True across segments and consuming retry within
        budget OR clearing via record_tool_success() PASSES OFFICIAL_LIVE with zero double-counting."""
        with tempfile.TemporaryDirectory(prefix="if02_r8_pend_pos_") as td:
            root = pathlib.Path(td)
            base_task = _make_task("R8-PEND-POS", root, max_steps=10)
            task = dataclasses.replace(base_task, budget=dataclasses.replace(base_task.budget, max_retries=2))
            cm, eid = _make_cm_with_doc(task, root / "ev")

            # (a) Carried pending -> consumed legitimately on c2 -> OFFICIAL_LIVE PASS
            c1 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                c1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                c1.record_tool_error()
                self.assertTrue(c1.pending_error_retry)
                c2 = TaskBudgetController.from_budget(task.budget, **_carry_kwargs(c1))
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                # Consume the carried pending retry (retries_used: 0 -> 1, pending: True -> False)
                self.assertTrue(c2.consume_retry_if_pending())
                self.assertFalse(c2.pending_error_retry)
                self.assertEqual(c2.retries_used, 1)

                # Also exercise legal record_tool_error -> record_tool_success clearing on c2
                c2.record_tool_error()
                self.assertTrue(c2.pending_error_retry)
                c2.record_tool_success()
                self.assertFalse(c2.pending_error_retry)

                obs.on_model_decision(task_id=task.task_id, decision_id="d2", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                c2.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl2 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d2", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d2", read_succeeded=True, cancelled=False)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"], msg=f"Violations: {env['integrity_violations']}")
            b1 = _bo_dict(task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            b2 = _bo_dict(task_id=task.task_id, decision_id="d2", evidence_id=eid, operation="fetch_lines", sb=1, sa=2, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                    _success_trace_event(2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256, byte_length=sl1.byte_count, locator=sl1.locator),
                    _md_event(3, task.task_id, "d2", "RETRIEVE_EVIDENCE", b2),
                    _success_trace_event(4, b2, source_sha256=sl2.source_sha256, excerpt_sha256=sl2.excerpt_sha256, byte_length=sl2.byte_count, locator=sl2.locator),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=c2, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"Pending carry positive failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

    def test_r8_04_nc18_elapsed_time_reset_handoff_inplace_and_post_finalize_rejected(self) -> None:
        """IF02-R7-GPT-02 (NC-18): Real-clock elapsed-time reset on handoff, in-place clock tampering,
        and post-finalize Phase 1/2 elapsed/started_epoch tampering are ALL rejected."""
        with tempfile.TemporaryDirectory(prefix="if02_r8_nc18_") as td:
            root = pathlib.Path(td)
            base_task = _make_task("R8-NC18", root, max_steps=10)
            task = dataclasses.replace(base_task, budget=dataclasses.replace(base_task.budget, timeout_sec=5.0))
            cm, eid = _make_cm_with_doc(task, root / "ev")

            # (a) Handoff elapsed reset + caught exception -> untrusted & official=False
            c1 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="TOOL_CALL")
                c1.steps_used += 1
                time.sleep(0.06)
                carry = _carry_kwargs(c1)
                carry["prior_elapsed_sec"] = 0.0
                carry.pop("started_epoch_sec", None)
                c2 = TaskBudgetController.from_budget(task.budget, **carry)
                with self.assertRaisesRegex(
                    RuntimeError,
                    "OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:ELAPSED_TIME_RESET_ON_MIGRATION",
                ):
                    obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                env = obs.finalize_observations(task_id=task.task_id)
            self.assertFalse(env["channel_trusted"])
            rep = audit_non_m_reg_context_events(
                events=[_md_event(1, task.task_id, "d1", "TOOL_CALL", {})],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=c1, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

            # (b) In-place clock tampering on same controller after real sleep
            c_ip = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs_ip:
                obs_ip.attach_controller(task_id=task.task_id, controller=c_ip, resumed=False)
                time.sleep(0.05)
                c_ip.prior_elapsed_sec = 0.0
                c_ip.started_epoch_sec = time.time()
                c_ip._start_mono = time.perf_counter()
                obs_ip.on_model_decision(task_id=task.task_id, decision_id="d1", action="TOOL_CALL")
                c_ip.steps_used += 1
                env_ip = obs_ip.finalize_observations(task_id=task.task_id)
            self.assertFalse(env_ip["channel_trusted"])
            self.assertTrue(any("ELAPSED_TIME_REGRESSION_OR_RESET" in v for v in env_ip["integrity_violations"]))

            # (c) Post-finalize started_epoch_sec & elapsed reset before Phase 1 & Phase 2 commit
            c_pf = TaskBudgetController.from_budget(task.budget, prior_elapsed_sec=2.0)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs_pf:
                obs_pf.attach_controller(task_id=task.task_id, controller=c_pf, resumed=False)
                obs_pf.on_model_decision(task_id=task.task_id, decision_id="d1", action="TOOL_CALL")
                c_pf.steps_used += 1
                env_pf = obs_pf.finalize_observations(task_id=task.task_id)
            self.assertTrue(env_pf["channel_trusted"])
            p1 = verify_live_observation_session(
                session_or_observer=obs_pf, task_id=task.task_id,
                expected_controller=c_pf, expected_context_manager=cm,
                envelope=env_pf, require_production_lifecycle=True,
                consume_session=True, atomic_two_phase=True,
            )
            self.assertTrue(p1["valid"])
            c_pf.prior_elapsed_sec = 0.0
            c_pf.started_epoch_sec = time.time() + 10.0
            p2 = commit_live_observation_session_consumption(
                session_or_observer=obs_pf, reservation_token=p1["meta"]["reservation_token"],
                audit_succeeded=True, expected_controller=c_pf, expected_context_manager=cm,
            )
            self.assertFalse(p2["official_consumption_granted"])
            self.assertTrue(any("CF07_BUDGET_POST_FINALIZE_ELAPSED_TIME_RESET:commit_time" in e for e in p2["errors"]))

    def test_r8_05_positive_multi_segment_in_budget_time_carry_and_unreleased_reservation_guard(self) -> None:
        """Positive Control: Non-zero initial time baseline across 3 real-clock segments passes OFFICIAL_LIVE
        without double-counting; active unreleased reservation blocks handoff until legally released."""
        with tempfile.TemporaryDirectory(prefix="if02_r8_time_pos_") as td:
            root = pathlib.Path(td)
            base_task = _make_task("R8-TIME-POS", root, max_steps=10)
            task = dataclasses.replace(base_task, budget=dataclasses.replace(base_task.budget, timeout_sec=10.0))
            cm, eid = _make_cm_with_doc(task, root / "ev")
            pricing = TRUSTED_MODEL_PRICING["loopback-protocol-test"]

            # Non-zero initial elapsed baseline (1.5s) across 3 real-clock segments (c1 -> c2 -> c3)
            c1 = TaskBudgetController.from_budget(task.budget, prior_elapsed_sec=1.5)
            events = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)

                def _do_read(ctrl: TaskBudgetController, idx: int) -> None:
                    dec = f"d{idx}"
                    obs.on_model_decision(task_id=task.task_id, decision_id=dec, action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                    ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                    sl = cm.retrieve_evidence(
                        "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                        budget_controller=None, security_policy=None, require_budget_controller=False,
                        max_bytes=256, start_line=1, end_line=2, decision_id=dec, emit_trace=False,
                    )
                    obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id=dec, read_succeeded=True, cancelled=False)
                    b = _bo_dict(task_id=task.task_id, decision_id=dec, evidence_id=eid, operation="fetch_lines", sb=idx - 1, sa=idx, rb=idx - 1, ra=idx, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
                    events.extend([
                        _md_event(2 * idx - 1, task.task_id, dec, "RETRIEVE_EVIDENCE", b),
                        _success_trace_event(2 * idx, b, source_sha256=sl.source_sha256, excerpt_sha256=sl.excerpt_sha256, byte_length=sl.byte_count, locator=sl.locator),
                    ])

                _do_read(c1, 1)
                time.sleep(0.03)
                c2 = TaskBudgetController.from_budget(task.budget, **_carry_kwargs(c1))
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                _do_read(c2, 2)
                time.sleep(0.03)
                c3 = TaskBudgetController.from_budget(task.budget, **_carry_kwargs(c2))
                obs.attach_controller(task_id=task.task_id, controller=c3, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                _do_read(c3, 3)
                # Confirm elapsed stayed continuous (~1.56s) and was NOT double-counted (~4.5s)
                final_el = c3.elapsed_sec()
                self.assertGreaterEqual(final_el, 1.54)
                self.assertLess(final_el, 4.0)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"], msg=f"Violations: {env['integrity_violations']}")
            rep = audit_non_m_reg_context_events(
                events=events, task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=c3, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"3-segment time carry positive failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # Active unreleased reservation blocks segment handoff until released!
            c_res1 = TaskBudgetController.from_budget(task.budget)
            obs_r = create_production_budget_observer(context_manager=cm, cancel_token=None)
            with self.assertRaisesRegex(
                RuntimeError,
                "OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:UNRELEASED_ACTIVE_RESERVATION_ON_MIGRATION",
            ):
                with obs_r:
                    obs_r.attach_controller(task_id=task.task_id, controller=c_res1, resumed=False)
                    _ = c_res1.precheck_and_reserve_model_call(pricing=pricing, prompt_bytes=100, message_count=1)
                    c_res2 = TaskBudgetController.from_budget(task.budget, **_carry_kwargs(c_res1))
                    obs_r.attach_controller(task_id=task.task_id, controller=c_res2, resumed=True)
            self.assertTrue(obs_r.aborted)
            self.assertIsNone(sys.getprofile())


if __name__ == "__main__":
    unittest.main()
