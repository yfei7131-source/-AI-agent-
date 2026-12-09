"""P05-IC01-R3-IF02-A05-R9: Finite Migration Authority Uniqueness Tests (NC-19 / IF02-R8-GPT-01).

Covers:
  - NC-19 exact reproduction & rejection (`retired_retry_then_active_retry`) vs `active_only` OFFICIAL_LIVE positive control
  - Real A02 retired-controller operations classification (CONSUMED_OR_MUTATED, AUTHORITY_GRANTED_NO_MUTATION,
    NO_OP_FALSE, REJECTED_BY_A02_NO_EFFECT) without double-counting into active controller
  - Multi-hop controller handoffs (`c1 -> c2 -> c3`), stale re-attachment (`c1 -> c2 -> c1`), duplicate active re-attach (`c1 -> c1`)
  - Legitimate read-only access on retired controllers & completely unrelated controller isolation (zero blanket rejection)
  - Post-finalize Phase 1 & Phase 2 retired-controller mutations, retired `expected_controller`, abort/invalidation cleanup,
    and retention of R8 delayed post-finalize time regression guard
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import time
import unittest
from typing import Any

from omega_agent.security.budget import (
    BudgetExceededError,
    TRUSTED_MODEL_PRICING,
    TaskBudgetController,
)
from omega_agent.verification import (
    audit_non_m_reg_context_events,
    commit_live_observation_session_consumption,
    create_production_budget_observer,
    invalidate_observation_session,
    verify_live_observation_session,
)
from test_ic01_r3_a05_r1_real_read_and_atomic_session import (
    _bo_dict,
    _make_cm_with_doc,
    _make_task,
    _md_event,
    _success_trace_event,
)


def _perform_real_read(
    obs: Any,
    ctrl: TaskBudgetController,
    cm: Any,
    task: Any,
    eid: str,
    step_idx: int,
    events: list[dict[str, Any]],
) -> None:
    dec_id = f"d{step_idx}"
    sb = ctrl.steps_used
    rb = ctrl.retrieve_evidence_steps_used
    obs.on_model_decision(
        task_id=task.task_id,
        decision_id=dec_id,
        action="RETRIEVE_EVIDENCE",
        evidence_id=eid,
        operation="fetch_lines",
    )
    ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
    sl = cm.retrieve_evidence(
        "fetch_lines",
        eid,
        supports_context_packet=True,
        request_task_id=task.task_id,
        budget_controller=None,
        security_policy=None,
        require_budget_controller=False,
        max_bytes=256,
        start_line=1,
        end_line=2,
        decision_id=dec_id,
        emit_trace=False,
    )
    obs.on_retrieve_evidence_finished(
        task_id=task.task_id,
        decision_id=dec_id,
        read_succeeded=True,
        cancelled=False,
    )
    sa = ctrl.steps_used
    ra = ctrl.retrieve_evidence_steps_used
    bo = _bo_dict(
        task_id=task.task_id,
        decision_id=dec_id,
        evidence_id=eid,
        operation="fetch_lines",
        sb=sb,
        sa=sa,
        rb=rb,
        ra=ra,
        consumption_attempted=True,
        consumption_outcome="CONSUMED_AND_READ_OK",
        retrieval_outcome="SUCCESS",
    )
    seq_base = len(events) + 1
    events.extend(
        [
            _md_event(seq_base, task.task_id, dec_id, "RETRIEVE_EVIDENCE", bo),
            _success_trace_event(
                seq_base + 1,
                bo,
                source_sha256=sl.source_sha256,
                excerpt_sha256=sl.excerpt_sha256,
                byte_length=sl.byte_count,
                locator=sl.locator,
            ),
        ]
    )


def _handoff_controller(task: Any, old_ctrl: TaskBudgetController) -> TaskBudgetController:
    ck = old_ctrl.to_checkpoint()
    ck.pop("max_retries", None)
    return TaskBudgetController.from_budget(task.budget, **ck)


class TestIC01R3IF02A05R9RetiredAuthorityUniqueness(unittest.TestCase):
    """P05-IC01-R3-IF02-A05-R9: Finite migration authority uniqueness tests."""

    def tearDown(self) -> None:
        self.assertIsNone(sys.getprofile(), "Profiler leaked after test!")

    def test_r9_01_nc19_retired_retry_then_active_retry_rejected_and_active_only_official_pass(self) -> None:
        """NC-19 exact negative control rejected while active_only positive control remains OFFICIAL_LIVE."""
        # Case A: NC-19 negative control — retired c1 and active c2 both consume inherited pending retry (max_retries=1)
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-NC19-NEG", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events: list[dict[str, Any]] = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                c1.record_tool_error()
                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                old_consumed = c1.consume_retry_if_pending()
                active_consumed = c2.consume_retry_if_pending()
                _perform_real_read(obs, c2, cm, task, eid, 2, events)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(old_consumed)
            self.assertTrue(active_consumed)
            self.assertEqual(c1.retries_used, 1)
            self.assertEqual(c2.retries_used, 1)
            self.assertFalse(env["channel_trusted"])
            self.assertEqual(env["retired_controllers_count"], 1)
            self.assertEqual(len(env["retired_controller_events"]), 1)
            ev0 = env["retired_controller_events"][0]
            self.assertEqual(ev0["method_name"], "consume_retry_if_pending")
            self.assertEqual(ev0["retired_segment_index"], 0)
            self.assertTrue(ev0["state_changed"])
            self.assertEqual(ev0["authority_effect"], "CONSUMED_OR_MUTATED")
            self.assertIn("retries_used", ev0["changed_fields"])
            self.assertIn("pending_error_retry", ev0["changed_fields"])

            rep = audit_non_m_reg_context_events(
                events=events,
                task_id=task.task_id,
                tool_outcomes=[],
                independent_budget_observations=env,
                require_independent_budget_observation=True,
                budget_observation_session=obs,
                expected_controller=c2,
                expected_context_manager=cm,
                consume_observation_session=True,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])
            self.assertTrue(
                any("CF07_BUDGET_RETIRED_CONTROLLER_AUTHORITY_VIOLATION" in e for e in rep["errors"]),
                msg=f"Missing retired violation error: {rep['errors']}",
            )
            self.assertIsNone(sys.getprofile())

        # Case B: active_only legitimate positive control — only active c2 consumes once
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-NC19-POS", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                c1.record_tool_error()
                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                self.assertTrue(c1.pending_error_retry)
                self.assertTrue(c2.pending_error_retry)
                self.assertTrue(c2.consume_retry_if_pending())
                _perform_real_read(obs, c2, cm, task, eid, 2, events)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"])
            self.assertEqual(env["retired_controllers_count"], 1)
            self.assertEqual(env["retired_controller_events"], [])
            rep = audit_non_m_reg_context_events(
                events=events,
                task_id=task.task_id,
                tool_outcomes=[],
                independent_budget_observations=env,
                require_independent_budget_observation=True,
                budget_observation_session=obs,
                expected_controller=c2,
                expected_context_manager=cm,
                consume_observation_session=True,
            )
            self.assertTrue(rep["valid"], msg=f"active_only failed: {rep['errors']}")
            self.assertTrue(rep["official_real_runtime_budget_verified"])

    def test_r9_02_retired_controller_mutating_and_authority_operations_classified_vs_rejected(self) -> None:
        """Distinguish CONSUMED_OR_MUTATED, AUTHORITY_GRANTED_NO_MUTATION, NO_OP_FALSE, and REJECTED_BY_A02_NO_EFFECT."""
        pricing = TRUSTED_MODEL_PRICING["loopback-protocol-test"]

        # Sub-case A: record_tool_error + reserve + reconcile + precheck_tool_call + consume_retrieve_evidence_step on retired c1
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-OPS-MUT", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events: list[dict[str, Any]] = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)

                c1.record_tool_error()
                resv = c1.precheck_and_reserve_model_call(pricing=pricing, prompt_bytes=128)
                c1.reconcile_model_call(resv, actual_prompt_tokens=64, actual_completion_tokens=32, pricing=pricing)
                timeout_granted = c1.precheck_tool_call(requested_timeout_sec=5.0)
                c1.consume_retrieve_evidence_step(requested_slice_bytes=64)

                # Active c2 counters MUST NOT be polluted/double-counted by c1's illegal calls
                self.assertEqual(c2.steps_used, 1)
                self.assertEqual(c2.tokens_used, 0)
                self.assertEqual(c2.failed_attempts_used, 0)
                self.assertGreater(timeout_granted, 0.0)

                _perform_real_read(obs, c2, cm, task, eid, 2, events)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            by_method = {e["method_name"]: e for e in env["retired_controller_events"]}
            self.assertEqual(by_method["record_tool_error"]["authority_effect"], "CONSUMED_OR_MUTATED")
            self.assertTrue(by_method["record_tool_error"]["state_changed"])
            self.assertEqual(by_method["precheck_and_reserve_model_call"]["authority_effect"], "CONSUMED_OR_MUTATED")
            self.assertEqual(by_method["reconcile_model_call"]["authority_effect"], "CONSUMED_OR_MUTATED")
            self.assertEqual(by_method["precheck_tool_call"]["authority_effect"], "AUTHORITY_GRANTED_NO_MUTATION")
            self.assertFalse(by_method["precheck_tool_call"]["state_changed"])
            self.assertEqual(by_method["consume_retrieve_evidence_step"]["authority_effect"], "CONSUMED_OR_MUTATED")
            self.assertEqual(len(env["shadow_controller_invocations"]), 1)
            self.assertTrue(env["shadow_controller_invocations"][0]["is_retired_same_task_controller"])

            rep = audit_non_m_reg_context_events(
                events=events,
                task_id=task.task_id,
                tool_outcomes=[],
                independent_budget_observations=env,
                require_independent_budget_observation=True,
                budget_observation_session=obs,
                expected_controller=c2,
                expected_context_manager=cm,
                consume_observation_session=True,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

        # Sub-case B: REJECTED_BY_A02_NO_EFFECT (A02 raises MAX_RETRIES_EXCEEDED) & NO_OP_FALSE on retired c1
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-OPS-REJ", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                # Exhaust retry cap on c1, then record another error so pending_error_retry=True with retries_used==max_retries
                c1.record_tool_error()
                self.assertTrue(c1.consume_retry_if_pending())
                c1.record_tool_error()
                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)

                with self.assertRaises(BudgetExceededError) as ctx_exc:
                    c1.consume_retry_if_pending()
                self.assertEqual(ctx_exc.exception.code, "MAX_RETRIES_EXCEEDED")

                _perform_real_read(obs, c2, cm, task, eid, 2, events)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertEqual(len(env["retired_controller_events"]), 1)
            rej_ev = env["retired_controller_events"][0]
            self.assertEqual(rej_ev["authority_effect"], "REJECTED_BY_A02_NO_EFFECT")
            self.assertTrue(rej_ev["rejected_via_exception"])
            self.assertEqual(rej_ev["observed_error_code"], "MAX_RETRIES_EXCEEDED")
            self.assertFalse(rej_ev["state_changed"])
            self.assertTrue(
                any("RETIRED_CONTROLLER_STALE_AUTHORITY_ATTEMPT_REJECTED:consume_retry_if_pending" in v for v in env["integrity_violations"]),
                msg=f"Unexpected violations: {env['integrity_violations']}",
            )

        # Sub-case C: NO_OP_FALSE (consume_retry_if_pending returns False on retired c1 with pending=False)
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-OPS-NOOP", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)

                self.assertFalse(c1.consume_retry_if_pending())
                _perform_real_read(obs, c2, cm, task, eid, 2, events)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertEqual(len(env["retired_controller_events"]), 1)
            noop_ev = env["retired_controller_events"][0]
            self.assertEqual(noop_ev["authority_effect"], "NO_OP_FALSE")
            self.assertFalse(noop_ev["state_changed"])
            self.assertFalse(noop_ev["rejected_via_exception"])
            self.assertTrue(
                any("RETIRED_CONTROLLER_STALE_AUTHORITY_ATTEMPT:consume_retry_if_pending:NO_OP_FALSE:seg=0" in v for v in env["integrity_violations"])
            )

    def test_r9_03_multi_hop_handoff_stale_reattach_and_same_active_reattach_rejected(self) -> None:
        """Multi-hop c1->c2->c3 positive control, multi-hop retired calls (seg 0 & seg 1), and stale/duplicate reattach rejection."""
        pricing = TRUSTED_MODEL_PRICING["loopback-protocol-test"]

        # Sub-case A: Legitimate 3-segment handoff with non-zero initial baseline, reserve/release/reconcile & pending clear -> OFFICIAL_LIVE
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-MULTI-POS", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(
                task.budget,
                steps_used=1,
                retrieve_evidence_steps_used=0,
                prior_elapsed_sec=1.25,
            )
            events: list[dict[str, Any]] = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                r_tmp = c1.precheck_and_reserve_model_call(pricing=pricing, prompt_bytes=128)
                c1.release_reservation(r_tmp)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                c1.record_tool_error()

                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                r_settle = c2.precheck_and_reserve_model_call(pricing=pricing, prompt_bytes=128)
                c2.reconcile_model_call(r_settle, actual_prompt_tokens=64, actual_completion_tokens=16, pricing=pricing)
                _perform_real_read(obs, c2, cm, task, eid, 2, events)

                c3 = _handoff_controller(task, c2)
                obs.attach_controller(task_id=task.task_id, controller=c3, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                self.assertTrue(c3.consume_retry_if_pending())
                _perform_real_read(obs, c3, cm, task, eid, 3, events)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"])
            self.assertEqual(env["retired_controllers_count"], 2)
            self.assertEqual(env["retired_controller_events"], [])
            self.assertEqual(c3.tokens_used, 80)
            self.assertEqual(c3.retries_used, 1)
            rep = audit_non_m_reg_context_events(
                events=events,
                task_id=task.task_id,
                tool_outcomes=[],
                independent_budget_observations=env,
                require_independent_budget_observation=True,
                budget_observation_session=obs,
                expected_controller=c3,
                expected_context_manager=cm,
                consume_observation_session=True,
            )
            self.assertTrue(rep["valid"], msg=f"3-segment positive control failed: {rep['errors']}")
            self.assertTrue(rep["official_real_runtime_budget_verified"])

        # Sub-case B: Multi-hop retired invocation on seg 0 (c1) AND seg 1 (c2) after c3 is active
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-MULTI-RET", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                c2.record_tool_error()
                c3 = _handoff_controller(task, c2)
                obs.attach_controller(task_id=task.task_id, controller=c3, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)

                c1.record_tool_error()
                self.assertTrue(c2.consume_retry_if_pending())
                _perform_real_read(obs, c3, cm, task, eid, 2, events)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            segs = [e["retired_segment_index"] for e in env["retired_controller_events"]]
            self.assertEqual(segs, [0, 1])

        # Sub-case C: Stale re-attachment (c1 -> c2 -> c1) & duplicate active re-attachment (c1 -> c1) rejected
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-REATTACH", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                with self.assertRaises(RuntimeError) as exc_same:
                    obs.attach_controller(task_id=task.task_id, controller=c1, resumed=True)
                self.assertIn("DUPLICATE_ACTIVE_CONTROLLER_REATTACH_ON_RESUME", str(exc_same.exception))
                obs.abort_observation(reason="TEST_CLEANUP")
            self.assertIsNone(sys.getprofile())

            c1b = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs2:
                obs2.attach_controller(task_id=task.task_id, controller=c1b, resumed=False)
                _perform_real_read(obs2, c1b, cm, task, eid, 1, events)
                c2b = _handoff_controller(task, c1b)
                obs2.attach_controller(task_id=task.task_id, controller=c2b, resumed=True)
                obs2.bind_context_manager(context_manager=cm, resumed=True)
                with self.assertRaises(RuntimeError) as exc_ret:
                    obs2.attach_controller(task_id=task.task_id, controller=c1b, resumed=True)
                self.assertIn("RETIRED_CONTROLLER_REATTACHMENT_FORBIDDEN:seg=0", str(exc_ret.exception))
                # Even if caller catches the RuntimeError and finalizes, official certification MUST FAIL!
                env2 = obs2.finalize_observations(task_id=task.task_id)

            self.assertFalse(env2["channel_trusted"])
            rep2 = audit_non_m_reg_context_events(
                events=events,
                task_id=task.task_id,
                tool_outcomes=[],
                independent_budget_observations=env2,
                require_independent_budget_observation=True,
                budget_observation_session=obs2,
                expected_controller=c2b,
                expected_context_manager=cm,
                consume_observation_session=True,
            )
            self.assertFalse(rep2["valid"])
            self.assertFalse(rep2["official_real_runtime_budget_verified"])
            self.assertTrue(
                any("RETIRED_CONTROLLER_REATTACHMENT_FORBIDDEN:seg=0" in e for e in rep2["errors"])
            )

    def test_r9_04_retired_readonly_access_and_unrelated_controller_isolation_preserved(self) -> None:
        """Legitimate read-only access on retired c1 and unrelated task controller calls MUST NOT cause false positives."""
        pricing = TRUSTED_MODEL_PRICING["loopback-protocol-test"]
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-ISO-MAIN", root, max_steps=10)
            other_task = _make_task("R9-ISO-OTHER", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            c_other = TaskBudgetController.from_budget(other_task.budget)
            events: list[dict[str, Any]] = []

            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                c1.record_tool_error()
                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)

                # 1. All legitimate read-only operations on retired c1
                _ = c1.elapsed_sec()
                _ = c1.remaining_sec()
                _ = c1.remaining_steps()
                _ = c1.remaining_tokens()
                _ = c1.remaining_usd()
                _ = c1.remaining_retries()
                _ = c1.effective_input_byte_cap(pricing=pricing)
                _ = c1.metering_summary()
                _ = c1.to_checkpoint()
                _ = c1.pending_error_retry
                _ = c1.retries_used

                # 2. Completely unrelated controller c_other executing real A02 authority operations
                c_other.record_tool_error()
                self.assertTrue(c_other.consume_retry_if_pending())
                c_other.record_tool_success()
                c_other.check_time_and_steps()
                _ = c_other.precheck_tool_call(requested_timeout_sec=5.0)
                r_o = c_other.precheck_and_reserve_model_call(pricing=pricing, prompt_bytes=128)
                c_other.release_reservation(r_o)
                r_o2 = c_other.precheck_and_reserve_model_call(pricing=pricing, prompt_bytes=128)
                c_other.reconcile_model_call(r_o2, actual_prompt_tokens=32, actual_completion_tokens=16, pricing=pricing)

                # 3. Active c2 completes cleanly
                c2.record_tool_success()
                _perform_real_read(obs, c2, cm, task, eid, 2, events)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"])
            self.assertEqual(env["retired_controller_events"], [])
            self.assertEqual(env["integrity_violations"], [])
            rep = audit_non_m_reg_context_events(
                events=events,
                task_id=task.task_id,
                tool_outcomes=[],
                independent_budget_observations=env,
                require_independent_budget_observation=True,
                budget_observation_session=obs,
                expected_controller=c2,
                expected_context_manager=cm,
                consume_observation_session=True,
            )
            self.assertTrue(rep["valid"], msg=f"Read-only + unrelated isolation failed: {rep['errors']}")
            self.assertTrue(rep["official_real_runtime_budget_verified"])

    def test_r9_05_post_finalize_retired_mutation_retired_expected_controller_and_abort_cleanup(self) -> None:
        """Catch post-finalize Phase 1/2 retired mutations, retired expected_controller, abort cleanup, and delayed time reset."""
        # Sub-case A: Post-finalize Phase 1 retired controller mutation (after profiler is off)
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-POSTFIN-P1", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events: list[dict[str, Any]] = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                c1.record_tool_error()
                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                self.assertTrue(c2.consume_retry_if_pending())
                _perform_real_read(obs, c2, cm, task, eid, 2, events)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"])
            # Late mutation on retired c1 AFTER finalize_observations (profiler off!)
            self.assertTrue(c1.consume_retry_if_pending())
            rep = audit_non_m_reg_context_events(
                events=events,
                task_id=task.task_id,
                tool_outcomes=[],
                independent_budget_observations=env,
                require_independent_budget_observation=True,
                budget_observation_session=obs,
                expected_controller=c2,
                expected_context_manager=cm,
                consume_observation_session=True,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])
            self.assertTrue(
                any("CF07_BUDGET_RETIRED_CONTROLLER_POST_FINALIZE_MUTATION:verify_live_session:seg=0" in e for e in rep["errors"]),
                msg=f"Missing Phase 1 post-finalize retired mutation error: {rep['errors']}",
            )

        # Sub-case B: Post-finalize Phase 2 commit-time retired mutation + retired expected_controller check
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-POSTFIN-P2", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                _perform_real_read(obs, c1, cm, task, eid, 1, events)
                c2 = _handoff_controller(task, c1)
                obs.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                _perform_real_read(obs, c2, cm, task, eid, 2, events)
                env = obs.finalize_observations(task_id=task.task_id)

            # Non-consuming check with retired c1 as expected_controller MUST identify it as retired
            bad_exp = verify_live_observation_session(
                session_or_observer=obs,
                task_id=task.task_id,
                expected_controller=c1,
                expected_context_manager=cm,
                envelope=env,
                consume_session=False,
            )
            self.assertFalse(bad_exp["valid"])
            self.assertTrue(any("CF07_BUDGET_EXPECTED_CONTROLLER_IS_RETIRED:seg=0" in e for e in bad_exp["errors"]))

            # Acquire clean Phase 1 reservation with active c2, then mutate retired c1 BEFORE Phase 2 commit
            p1 = verify_live_observation_session(
                session_or_observer=obs,
                task_id=task.task_id,
                expected_controller=c2,
                expected_context_manager=cm,
                envelope=env,
                consume_session=True,
                atomic_two_phase=True,
            )
            self.assertTrue(p1["valid"], msg=f"Phase 1 failed unexpectedly: {p1['errors']}")
            res_tok = p1["meta"]["reservation_token"]
            c1.record_tool_error()
            p2 = commit_live_observation_session_consumption(
                session_or_observer=obs,
                reservation_token=res_tok,
                audit_succeeded=True,
                expected_controller=c2,
                expected_context_manager=cm,
            )
            self.assertFalse(p2["official_consumption_granted"])
            self.assertTrue(
                any("CF07_BUDGET_RETIRED_CONTROLLER_POST_FINALIZE_MUTATION:commit_time:seg=0" in e for e in p2["errors"]),
                msg=f"Missing Phase 2 commit-time retired mutation error: {p2['errors']}",
            )
            self.assertTrue(invalidate_observation_session(obs))

        # Sub-case C: Abort cleanup releases retired references & delayed post-finalize time regression guard retained
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            task = _make_task("R9-ABORT-TIME", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            c1 = TaskBudgetController.from_budget(task.budget)
            events = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs_ab:
                obs_ab.attach_controller(task_id=task.task_id, controller=c1, resumed=False)
                c2 = _handoff_controller(task, c1)
                obs_ab.attach_controller(task_id=task.task_id, controller=c2, resumed=True)
                self.assertEqual(len(obs_ab._retired_controllers), 1)
                obs_ab.abort_observation(reason="TEST_ABORT_CLEANUP")
                self.assertEqual(len(obs_ab._retired_controllers), 0)
            self.assertIsNone(sys.getprofile())

            # Retained R8 delayed post-finalize elapsed-time reset rejection
            c_t1 = TaskBudgetController.from_budget(task.budget, prior_elapsed_sec=2.0)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs_t:
                obs_t.attach_controller(task_id=task.task_id, controller=c_t1, resumed=False)
                _perform_real_read(obs_t, c_t1, cm, task, eid, 1, events)
                env_t = obs_t.finalize_observations(task_id=task.task_id)
            c_t1.prior_elapsed_sec = 0.0
            c_t1.started_epoch_sec = time.time() + 10.0
            rep_t = audit_non_m_reg_context_events(
                events=events,
                task_id=task.task_id,
                tool_outcomes=[],
                independent_budget_observations=env_t,
                require_independent_budget_observation=True,
                budget_observation_session=obs_t,
                expected_controller=c_t1,
                expected_context_manager=cm,
                consume_observation_session=True,
            )
            self.assertFalse(rep_t["valid"])
            self.assertFalse(rep_t["official_real_runtime_budget_verified"])
            self.assertTrue(
                any("CF07_BUDGET_POST_FINALIZE_ELAPSED_TIME_RESET" in e or "CF07_BUDGET_POST_FINALIZE_STARTED_EPOCH_ADVANCED" in e for e in rep_t["errors"])
            )


if __name__ == "__main__":
    unittest.main()
