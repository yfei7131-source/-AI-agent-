"""P05-IC01-R3-IF02-A05-R7 Cumulative Budget Continuity Suite (IF02-R6-GPT-01 / NC-16).

Covers all R7 negative & positive controls:
  - NC-16 exact retry-reset across controller segments rejected fail-closed (both uncaught guard
    RuntimeError and caught-exception untrusted/non-official path).
  - In-place reset of cumulative counters (retries_used, tokens_used) on the SAME controller caught
    by independent high-water mark tracking.
  - Cross-segment reset of failed_attempts_used, tokens_used, cost_usd_used, actual_settled_tokens,
    actual_settled_usd, anomalous_fallback_tokens, anomalous_fallback_usd, and carried prior_elapsed_sec
    rejected fail-closed; post-finalize Phase 1 & Phase 2 commit-time cumulative tampering rejected.
  - Positive controls: lawful carried retry state across segments WITHOUT double-counting, budget
    exhaustion rejection by real A02 MAX_RETRIES_EXCEEDED, lawful pending_error_retry False->True->False
    transition via record_tool_success, and lawful pre-call reservation -> release -> 0 & settlement
    without false monotonicity on releasable fields.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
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


class TestIC01R3IF02A05R7CumulativeBudgetContinuity(unittest.TestCase):
    """Comprehensive verification of R7 cumulative budget continuity (IF02-R6-GPT-01 / NC-16)."""

    def test_r7_01_nc16_retry_reset_across_segment_and_caught_exception_still_denies_official(self) -> None:
        """IF02-R6-GPT-01 (NC-16): Resetting retries_used across resumed segments raises targeted guard;
        even if caught, channel_trusted=False, official=False, valid=False, profiler cleanly restored."""
        with tempfile.TemporaryDirectory(prefix="if02_r7_nc16_") as td:
            root = pathlib.Path(td)
            task = _make_task("R7-NC16", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            c2 = TaskBudgetController.from_budget(task.budget)

            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                c1.record_tool_error()
                self.assertTrue(c1.consume_retry_if_pending())
                self.assertEqual(c1.retries_used, 1)

                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid, operation="fetch_lines",
                )
                c1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                # Carry steps & retrieval counters ONLY, resetting retries_used=0 (exact NC-16 pattern)
                c2.steps_used = c1.steps_used
                c2.retrieve_evidence_steps_used = c1.retrieve_evidence_steps_used
                with self.assertRaisesRegex(
                    RuntimeError,
                    "OBSERVER_CUMULATIVE_BUDGET_CONTINUITY_VIOLATION:.*retries_used:new=0<prev=1",
                ):
                    obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)

                # Even if caller catches RuntimeError and finalizes, session MUST stay untrusted & official=False!
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertIsNone(sys.getprofile())
            b1 = _bo_dict(
                task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                    _success_trace_event(
                        2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256,
                        byte_length=sl1.byte_count, locator=sl1.locator,
                    ),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=c1, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

    def test_r7_02_in_place_retry_reset_on_same_controller_rejected(self) -> None:
        """IF02-R6-GPT-01: Resetting retries_used=0 in-place on the SAME controller after real consumption
        is caught by cumulative high-water mark and denied OFFICIAL_LIVE."""
        with tempfile.TemporaryDirectory(prefix="if02_r7_inplace_") as td:
            root = pathlib.Path(td)
            task = _make_task("R7-INPLACE", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)

            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                c1.record_tool_error()
                c1.consume_retry_if_pending()
                # Tamper in-place: reset retries_used back to 0 and consume a second retry!
                c1.retries_used = 0
                c1.record_tool_error()
                c1.consume_retry_if_pending()

                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid, operation="fetch_lines",
                )
                c1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=True, cancelled=False)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertTrue(
                any("NON_MONOTONIC_CUMULATIVE_BUDGET_CONTINUITY" in v and "retries_used" in v for v in env["integrity_violations"])
            )
            b1 = _bo_dict(
                task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                    _success_trace_event(
                        2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256,
                        byte_length=sl1.byte_count, locator=sl1.locator,
                    ),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=c1, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

    def test_r7_03_all_cumulative_dimensions_reset_and_post_finalize_tampering_rejected(self) -> None:
        """Cross-segment reset across every cumulative dimension (failed_attempts, tokens, cost, settled,
        anomalous, carried prior_elapsed) and post-finalize Phase 1/2 cumulative tampering are ALL rejected."""
        with tempfile.TemporaryDirectory(prefix="if02_r7_dims_") as td:
            root = pathlib.Path(td)
            task = _make_task("R7-DIMS", root, max_steps=10)
            cm, _ = _make_cm_with_doc(task, root / "ev")

            dim_cases = [
                ("failed_attempts_used", {"failed_attempts_used": 2}, {"failed_attempts_used": 1}),
                ("tokens_used", {"tokens_used": 1000, "actual_settled_tokens": 1000}, {"tokens_used": 500, "actual_settled_tokens": 500}),
                ("cost_usd_used", {"cost_usd_used": 0.10, "actual_settled_usd": 0.10}, {"cost_usd_used": 0.05, "actual_settled_usd": 0.05}),
                ("actual_settled_tokens", {"tokens_used": 1000, "actual_settled_tokens": 800, "anomalous_fallback_tokens": 200}, {"tokens_used": 1000, "actual_settled_tokens": 600, "anomalous_fallback_tokens": 400}),
                ("anomalous_fallback_tokens", {"tokens_used": 1000, "actual_settled_tokens": 500, "anomalous_fallback_tokens": 500}, {"tokens_used": 1000, "actual_settled_tokens": 800, "anomalous_fallback_tokens": 200}),
                ("actual_settled_usd", {"cost_usd_used": 0.10, "actual_settled_usd": 0.08, "anomalous_fallback_usd": 0.02}, {"cost_usd_used": 0.10, "actual_settled_usd": 0.05, "anomalous_fallback_usd": 0.05}),
                ("anomalous_fallback_usd", {"cost_usd_used": 0.10, "actual_settled_usd": 0.05, "anomalous_fallback_usd": 0.05}, {"cost_usd_used": 0.10, "actual_settled_usd": 0.08, "anomalous_fallback_usd": 0.02}),
                ("prior_elapsed_sec", {"prior_elapsed_sec": 12.5}, {"prior_elapsed_sec": 0.0}),
            ]
            for dim, kw1, kw2 in dim_cases:
                with self.subTest(dimension=dim):
                    c1 = TaskBudgetController.from_budget(task.budget, **kw1)
                    c2 = TaskBudgetController.from_budget(task.budget, **kw2)
                    obs = create_production_budget_observer(context_manager=cm, cancel_token=None)
                    with self.assertRaisesRegex(
                        RuntimeError,
                        f"OBSERVER_CUMULATIVE_BUDGET_CONTINUITY_VIOLATION:.*:{dim}:",
                    ):
                        with obs:
                            obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                            obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                    self.assertTrue(obs.aborted)
                    self.assertIsNone(sys.getprofile())

            # Post-finalize Phase 1 & Phase 2 commit-time cumulative reset rejected!
            c_pf = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs_pf:
                obs_pf.attach_controller(task_id=task.task_id, controller=c_pf, resumed=False)
                c_pf.record_tool_error()
                c_pf.consume_retry_if_pending()
                obs_pf.on_model_decision(task_id=task.task_id, decision_id="d1", action="TOOL_CALL")
                c_pf.steps_used += 1
                env_pf = obs_pf.finalize_observations(task_id=task.task_id)
            self.assertTrue(env_pf["channel_trusted"])
            # Mutate retries_used AFTER finalize, BEFORE Phase 1 verify!
            c_pf.retries_used = 0
            rep_pf = audit_non_m_reg_context_events(
                events=[_md_event(1, task.task_id, "d1", "TOOL_CALL", {})],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env_pf, require_independent_budget_observation=True,
                budget_observation_session=obs_pf, expected_controller=c_pf, expected_context_manager=cm,
            )
            self.assertFalse(rep_pf["valid"])
            self.assertFalse(rep_pf["official_real_runtime_budget_verified"])
            self.assertTrue(any("CF07_BUDGET_POST_FINALIZE_CUMULATIVE_MUTATION:retries_used" in e for e in rep_pf["errors"]))

            # Phase 2 commit-time cumulative reset (between reserve and commit!)
            c_p2 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs_p2:
                obs_p2.attach_controller(task_id=task.task_id, controller=c_p2, resumed=False)
                c_p2.record_tool_error()
                c_p2.consume_retry_if_pending()
                obs_p2.on_model_decision(task_id=task.task_id, decision_id="d1", action="TOOL_CALL")
                c_p2.steps_used += 1
                env_p2 = obs_p2.finalize_observations(task_id=task.task_id)
            res_p1 = verify_live_observation_session(
                session_or_observer=obs_p2, task_id=task.task_id,
                expected_controller=c_p2, expected_context_manager=cm,
                envelope=env_p2, require_production_lifecycle=True,
                consume_session=True, atomic_two_phase=True,
            )
            self.assertTrue(res_p1["valid"])
            c_p2.retries_used = 0
            res_p2 = commit_live_observation_session_consumption(
                session_or_observer=obs_p2, reservation_token=res_p1["meta"]["reservation_token"],
                audit_succeeded=True, expected_controller=c_p2, expected_context_manager=cm,
            )
            self.assertFalse(res_p2["official_consumption_granted"])
            self.assertTrue(
                any("CF07_BUDGET_POST_FINALIZE_CUMULATIVE_MUTATION:commit_time:retries_used" in e for e in res_p2["errors"])
            )

    def test_r7_04_positive_carried_retry_state_no_double_counting_and_exhaustion_enforced(self) -> None:
        """Positive Control: Carrying real retries_used/failed_attempts_used across controller segments
        passes OFFICIAL_LIVE WITHOUT double-counting, and real A02 enforces MAX_RETRIES_EXCEEDED at cap."""
        with tempfile.TemporaryDirectory(prefix="if02_r7_pos_retry_") as td:
            root = pathlib.Path(td)
            task = _make_task("R7-POS-RETRY", root, max_steps=10)
            # Contract allows max_retries=2
            cm, eid = _make_cm_with_doc(task, root / "ev")
            cm.task_contract.budget_limits["max_retries"] = 2

            c1 = TaskBudgetController(
                max_steps=10, timeout_sec=60.0, max_tokens=task.budget.max_tokens,
                max_cost_usd=task.budget.max_cost_usd, max_retries=2,
            )
            c2 = TaskBudgetController(
                max_steps=10, timeout_sec=60.0, max_tokens=task.budget.max_tokens,
                max_cost_usd=task.budget.max_cost_usd, max_retries=2,
            )

            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                # Segment 1: consume retry #1 of 2
                c1.record_tool_error()
                self.assertTrue(c1.consume_retry_if_pending())
                self.assertEqual(c1.retries_used, 1)

                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                c1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                # Segment 2: faithfully inherit cumulative counters (steps, retrieval, retries, failed_attempts)
                c2.steps_used = c1.steps_used
                c2.retrieve_evidence_steps_used = c1.retrieve_evidence_steps_used
                c2.retries_used = c1.retries_used
                c2.failed_attempts_used = c1.failed_attempts_used
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)

                # Consume retry #2 of 2 (proves NO double-counting!)
                c2.record_tool_error()
                self.assertTrue(c2.consume_retry_if_pending())
                self.assertEqual(c2.retries_used, 2)

                # Retry #3 MUST be refused by real A02 MAX_RETRIES_EXCEEDED!
                c2.record_tool_error()
                with self.assertRaises(BudgetExceededError) as exc_ctx:
                    c2.consume_retry_if_pending()
                self.assertEqual(exc_ctx.exception.code, "MAX_RETRIES_EXCEEDED")
                c2.record_tool_success()  # clear pending flag cleanly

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
            self.assertTrue(rep["valid"], msg=f"Carried retry positive failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

    def test_r7_05_positive_releasable_reservations_settlement_and_pending_transitions(self) -> None:
        """Positive Control: Releasable reservations (reserved_tokens/reserved_usd decreasing to 0),
        model call settlement, carried cumulative token/cost state, and pending_error_retry clearing
        via record_tool_success ALL PASS OFFICIAL_LIVE (no false monotonicity on releasable fields)."""
        with tempfile.TemporaryDirectory(prefix="if02_r7_pos_res_") as td:
            root = pathlib.Path(td)
            task = _make_task("R7-POS-RES", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            pricing = TRUSTED_MODEL_PRICING["loopback-protocol-test"]
            c1 = TaskBudgetController.from_budget(task.budget, prior_elapsed_sec=3.0)
            c2 = TaskBudgetController.from_budget(task.budget, prior_elapsed_sec=4.0)

            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)

                # 1. Legitimate pending_error_retry False -> True -> False via record_tool_success
                c1.record_tool_error()
                self.assertTrue(c1.pending_error_retry)
                c1.record_tool_success()
                self.assertFalse(c1.pending_error_retry)

                # 2. Legitimate pre-call reservation -> full release back to 0 (MUST NOT trigger non-monotonicity!)
                res_release = c1.precheck_and_reserve_model_call(pricing=pricing, prompt_bytes=100, message_count=1)
                self.assertGreater(c1.reserved_tokens, 0)
                self.assertGreater(c1.reserved_usd, 0.0)
                c1.release_reservation(res_release)
                self.assertEqual(c1.reserved_tokens, 0)
                self.assertEqual(c1.reserved_usd, 0.0)

                # 3. Legitimate pre-call reservation -> actual settlement lower than reservation
                res_settle = c1.precheck_and_reserve_model_call(pricing=pricing, prompt_bytes=120, message_count=1)
                c1.reconcile_model_call(
                    res_settle, actual_prompt_tokens=80, actual_completion_tokens=40, pricing=pricing
                )
                self.assertEqual(c1.reserved_tokens, 0)
                self.assertEqual(c1.tokens_used, 120)
                self.assertEqual(c1.actual_settled_tokens, 120)

                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                c1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                # Segment 2 faithfully carries ALL cumulative counters (steps, retrievals, failed_attempts, tokens, cost, settled)
                c2.steps_used = c1.steps_used
                c2.retrieve_evidence_steps_used = c1.retrieve_evidence_steps_used
                c2.failed_attempts_used = c1.failed_attempts_used
                c2.retries_used = c1.retries_used
                c2.tokens_used = c1.tokens_used
                c2.cost_usd_used = c1.cost_usd_used
                c2.actual_settled_tokens = c1.actual_settled_tokens
                c2.actual_settled_usd = c1.actual_settled_usd
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)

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
            self.assertTrue(rep["valid"], msg=f"Releasable/settlement positive failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)


if __name__ == "__main__":
    unittest.main()
