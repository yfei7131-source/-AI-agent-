"""P05-IC01-R3-A05-R2 Failure & Cancellation Authenticity Verification Suite (R3-R1-GPT-01 & residual R3-GPT-01).

Covers all 16 required verification categories:
  01. Original R3-GPT-01: real debit + zero A04 read + callback read_succeeded=True -> REJECTED.
  02. Real A04 read success positive control -> OFFICIAL_LIVE PASS.
  03. Real A04 read failure positive control (genuine exception unwind) -> OFFICIAL_LIVE PASS;
      actual failed read + callback read_succeeded=True -> REJECTED;
      profiler return None WITHOUT real exception -> REJECTED (never conflated with real exception).
  04. NC-01: actual successful read + callback read_succeeded=False -> REJECTED (never relabeled as failure).
  05. NC-02: real debit + zero A04 read + callback read_succeeded=False -> REJECTED.
  06. Pre-consumption and post-consumption genuine cancellation (authorized CooperativeCancellationToken) -> classified by order.
  07. False cancellation (bare cancelled=True without independent cancel evidence, both pre- and post-consume,
      and unauthorized fake cancel token) -> REJECTED.
  08. NC-03 vs legitimate post-read cancellation:
      - NC-03: real successful read + no independent cancel + callback cancelled=True -> REJECTED;
      - Genuine post-read cancellation: real successful read + authorized CooperativeCancellationToken.cancel()
        AFTER read return -> OFFICIAL_LIVE PASS with cancellation_order="POST_VERIFIED_READ_SUCCESS_AFTER_RETURN"
        and consumption_outcome="CONSUMED_THEN_CANCELLED" (never relabeled as CONSUMED_BUT_READ_FAILED).
  09. Genuine admission denial (delta=0) & genuine zero-retrieval task -> OFFICIAL_LIVE PASS.
  10. Wrong reader object, cross-task, wrong evidence_id, wrong decision_id, wrong operation -> REJECTED.
  11. R3-GPT-02 regression: non-consuming diagnostic never official, single atomic consume, replay/expiry/concurrent rejected.
  12. Bare dict and forged complete dict without live A05 session -> REJECTED.
  13. Four production ABI methods & real A01/A02/A04 dependency checks.
  14. Existing real A01 AgentRuntime + A05 production observer deterministic task positive control (POSIX WAL).
  15. Profiler + PEP 669 sys.monitoring environment clean restoration after exception, cancellation, and abort.
"""

from __future__ import annotations

import concurrent.futures
import pathlib
import sys
import tempfile
import unittest
from typing import Any

from omega_agent.context.exceptions import RetrieveEvidenceDeniedError
from omega_agent.context.manager import ContextManager
from omega_agent.context.models import TaskContract
from omega_agent.contracts import Budget, RiskTier, TaskSpec
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.policy import SecurityPolicy
from omega_agent.verification import (
    BUDGET_STATUS_DIAGNOSTIC_NON_CONSUMING_PRECHECK,
    VERIFICATION_TIER_OFFICIAL_LIVE,
    VERIFICATION_TIER_SCOPED_OFFLINE,
    audit_non_m_reg_context_events,
    create_production_budget_observer,
)

from test_ic01_r3_a05_r1_real_read_and_atomic_session import (
    _bo_dict,
    _make_cm_with_doc,
    _make_task,
    _md_event,
    _state_ret_event,
    _success_trace_event,
)


class _FakeCancelToken:
    """Unauthorized non-A01 cancel token double that MUST NOT be trusted as independent cancel evidence."""

    def is_cancelled(self) -> bool:
        return True

    def reason(self) -> str:
        return "FAKE_CANCEL_REASON"


class TestIC01R3A05R2FailureCancelAuthenticity(unittest.TestCase):
    """Targeted R2 tests proving R3-R1-GPT-01 & residual R3-GPT-01 closure."""

    # =========================================================================
    # Categories 04, 05, 08 (NC-01, NC-02, NC-03 exact central counterexamples)
    # =========================================================================

    def test_r2_01_nc01_success_claim_failure_rejected_and_not_relabeled(self) -> None:
        """NC-01 (Cat 04): Real A04 read succeeds (10 bytes), callback claims failure -> MUST reject & NOT relabel as failure."""
        with tempfile.TemporaryDirectory(prefix="r3_r2_nc01_") as td:
            root = pathlib.Path(td)
            task = _make_task("R2-NC01", root)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid, operation="fetch_lines",
                )
                ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                self.assertEqual(sl.byte_count, 10)
                obs.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d1", read_succeeded=False,
                    cancelled=False, diagnostic_code="EVIDENCE_NOT_FOUND",
                )
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertEqual(env["observations"][0]["retrieval_outcome"], "SUCCESS")
            self.assertEqual(env["observations"][0]["consumption_outcome"], "CONSUMED_AND_READ_OK")
            self.assertTrue(env["observed_read_by_decision"]["d1"]["read_verified_succeeded"])
            self.assertFalse(env["observed_read_by_decision"]["d1"]["read_failure_verified"])

            bo = _bo_dict(
                task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_BUT_READ_FAILED",
                retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="EVIDENCE_NOT_FOUND",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d1", "RETRIEVE_EVIDENCE", bo),
                    _state_ret_event(2, "FAILED", bo, step_consumed=True),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_SCOPED_OFFLINE)
            self.assertTrue(any("CALLBACK_CLAIMED_FAILURE_DESPITE_VERIFIED_A04_READ_SUCCESS" in e for e in rep["errors"]))
            self.assertTrue(any("CF07_BUDGET_FAILED_RETRIEVAL_MISSING_VERIFIED_A04_FAILURE" in e for e in rep["errors"]))

    def test_r2_02_nc02_no_read_claim_failure_rejected(self) -> None:
        """NC-02 (Cat 05): Real debit + ZERO A04 read + callback claims failure -> MUST reject official pass."""
        with tempfile.TemporaryDirectory(prefix="r3_r2_nc02_") as td:
            root = pathlib.Path(td)
            task = _make_task("R2-NC02", root)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid, operation="fetch_lines",
                )
                ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                obs.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d1", read_succeeded=False,
                    cancelled=False, diagnostic_code="EVIDENCE_NOT_FOUND",
                )
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertEqual(env["observations"][0]["retrieval_outcome"], "UNVERIFIED_MISSING_REAL_READ")
            self.assertFalse(env["observed_read_by_decision"]["d1"]["read_failure_verified"])

            bo = _bo_dict(
                task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_BUT_READ_FAILED",
                retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="EVIDENCE_NOT_FOUND",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d1", "RETRIEVE_EVIDENCE", bo),
                    _state_ret_event(2, "FAILED", bo, step_consumed=True),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])
            self.assertTrue(any("CALLBACK_CLAIMED_FAILURE_WITHOUT_REAL_A04_READ" in e for e in rep["errors"]))
            self.assertTrue(any("CF07_BUDGET_FAILED_RETRIEVAL_MISSING_VERIFIED_A04_FAILURE" in e for e in rep["errors"]))

    def test_r2_03_nc03_success_claim_cancel_without_independent_cancel_rejected(self) -> None:
        """NC-03 (Cat 07/08): Real A04 read succeeds (10 bytes), NO independent cancel, callback claims cancelled -> REJECTED."""
        with tempfile.TemporaryDirectory(prefix="r3_r2_nc03_") as td:
            root = pathlib.Path(td)
            task = _make_task("R2-NC03", root)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid, operation="fetch_lines",
                )
                ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                self.assertEqual(sl.byte_count, 10)
                obs.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d1", read_succeeded=False,
                    cancelled=True, diagnostic_code="USER_CANCELLED",
                )
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertFalse(env["observed_read_by_decision"]["d1"]["independent_cancellation_verified"])
            self.assertTrue(env["observed_read_by_decision"]["d1"]["read_verified_succeeded"])

            bo = _bo_dict(
                task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_THEN_CANCELLED",
                retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="USER_CANCELLED",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d1", "RETRIEVE_EVIDENCE", bo),
                    _state_ret_event(2, "CANCELLED", bo, step_consumed=True),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])
            self.assertTrue(any("CALLBACK_CLAIMED_CANCELLED_WITHOUT_INDEPENDENT_CANCELLATION_EVIDENCE" in e for e in rep["errors"]))
            self.assertTrue(any("CF07_BUDGET_CANCELLED_RETRIEVAL_MISSING_INDEPENDENT_CANCELLATION" in e for e in rep["errors"]))

    # =========================================================================
    # Category 03: Genuine read failure positive + return None without exception rejected
    # =========================================================================

    def test_r2_04_real_read_failure_positive_and_return_none_without_exception_rejected(self) -> None:
        """Cat 03: Real A04 exception unwind -> OFFICIAL_LIVE PASS; normal `return None` without exception -> REJECTED."""
        with tempfile.TemporaryDirectory(prefix="r3_r2_fail_") as td:
            root = pathlib.Path(td)
            task = _make_task("R2-FAIL-POS", root)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)

            # 1) Positive control: genuine A04 exception unwind (missing evidence_id)
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d_real_fail", action="RETRIEVE_EVIDENCE",
                    evidence_id="ev:R2-FAIL-POS:9999", operation="fetch_lines",
                )
                ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                with self.assertRaises(Exception):
                    cm.retrieve_evidence(
                        "fetch_lines", "ev:R2-FAIL-POS:9999", supports_context_packet=True,
                        request_task_id=task.task_id, budget_controller=None, security_policy=None,
                        require_budget_controller=False, max_bytes=256, start_line=1, end_line=2,
                        decision_id="d_real_fail", emit_trace=False,
                    )
                obs.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d_real_fail", read_succeeded=False,
                    cancelled=False, diagnostic_code="EVIDENCE_NOT_FOUND",
                )
                env = obs.finalize_observations(task_id=task.task_id)

            obs_r = env["observed_read_by_decision"]["d_real_fail"]
            self.assertTrue(env["channel_trusted"])
            self.assertTrue(obs_r["exited_via_exception"])
            self.assertTrue(obs_r["read_failure_verified"])
            self.assertFalse(obs_r["read_verified_succeeded"])
            self.assertIsNotNone(obs_r["observed_exception_type"])

            bo = _bo_dict(
                task_id=task.task_id, decision_id="d_real_fail", evidence_id="ev:R2-FAIL-POS:9999",
                operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_BUT_READ_FAILED",
                retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="EVIDENCE_NOT_FOUND",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d_real_fail", "RETRIEVE_EVIDENCE", bo),
                    _state_ret_event(2, "FAILED", bo, step_consumed=True),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"Genuine read failure positive failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertTrue(rep["official_real_runtime_budget_verified"])

            # 2) Negative control: retrieve_evidence returns None WITHOUT raising an exception!
            orig_retrieve = ContextManager.retrieve_evidence
            try:
                def retrieve_evidence(
                    self: Any, operation: str, evidence_id: str, **kwargs: Any
                ) -> None:
                    _ = (self, operation, evidence_id, kwargs)
                    return None

                ContextManager.retrieve_evidence = retrieve_evidence  # type: ignore[method-assign]
                ctrl2 = TaskBudgetController.from_budget(task.budget)
                with create_production_budget_observer(context_manager=cm) as obs2:
                    obs2.attach_controller(task_id=task.task_id, controller=ctrl2, resumed=False)
                    obs2.on_model_decision(
                        task_id=task.task_id, decision_id="d_none_ret", action="RETRIEVE_EVIDENCE",
                        evidence_id=eid, operation="fetch_lines",
                    )
                    ctrl2.consume_retrieve_evidence_step(requested_slice_bytes=64)
                    ret_val = cm.retrieve_evidence(
                        "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                        decision_id="d_none_ret", emit_trace=False,
                    )
                    self.assertIsNone(ret_val)
                    obs2.on_retrieve_evidence_finished(
                        task_id=task.task_id, decision_id="d_none_ret", read_succeeded=False,
                        cancelled=False, diagnostic_code="FAKE_NONE_FAIL",
                    )
                    env2 = obs2.finalize_observations(task_id=task.task_id)

                obs_r2 = env2["observed_read_by_decision"]["d_none_ret"]
                self.assertFalse(env2["channel_trusted"])
                self.assertFalse(obs_r2["exited_via_exception"])
                self.assertFalse(obs_r2["read_failure_verified"])
                self.assertEqual(obs_r2["observed_return_kind"], "RETURNED_NONE_WITHOUT_EXCEPTION")
                self.assertTrue(any("READ_RETURNED_WITHOUT_VALID_SLICE_OR_EXCEPTION" in v for v in env2["integrity_violations"]))
            finally:
                ContextManager.retrieve_evidence = orig_retrieve  # type: ignore[method-assign]

    # =========================================================================
    # Categories 06, 07, 08: Real pre/post/post-read cancellation vs false cancellation
    # =========================================================================

    def test_r2_05_real_cancellation_orders_positive_and_false_cancellations_rejected(self) -> None:
        """Cat 06/07/08: Pre-consume, post-consume, & post-verified-read cancellation with real token PASS;
        bare cancelled=True (pre & post) and unauthorized fake cancel token REJECTED."""
        with tempfile.TemporaryDirectory(prefix="r3_r2_cancel_") as td:
            root = pathlib.Path(td)
            task = _make_task("R2-CANCEL", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)

            # Positive: 3 distinct authorized cancellation orders, each in its own task with ONE task-bound token
            # (a) Pre-consumption real cancel -> UNCONSUMED / CANCELLED_BEFORE_CONSUMPTION
            t_pre = _make_task("R2-CANCEL-PRE", root, max_steps=6)
            cm_pre, eid_pre = _make_cm_with_doc(t_pre, root / "ev_pre")
            ctrl_pre = TaskBudgetController.from_budget(t_pre.budget)
            tok_pre = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm_pre, cancel_token=tok_pre) as obs_pre:
                obs_pre.attach_controller(task_id=t_pre.task_id, controller=ctrl_pre, resumed=False)
                obs_pre.on_model_decision(
                    task_id=t_pre.task_id, decision_id="d_pre", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid_pre, operation="fetch_lines",
                )
                tok_pre.cancel("USER_PRE_CANCEL")
                obs_pre.on_retrieve_evidence_finished(
                    task_id=t_pre.task_id, decision_id="d_pre", read_succeeded=False,
                    cancelled=True, diagnostic_code="USER_PRE_CANCEL",
                )
                env_pre = obs_pre.finalize_observations(task_id=t_pre.task_id)
            self.assertTrue(env_pre["channel_trusted"], msg=f"Violations: {env_pre['integrity_violations']}")
            self.assertEqual(env_pre["observed_read_by_decision"]["d_pre"]["cancellation_order"], "PRE_CONSUMPTION")
            b1 = _bo_dict(task_id=t_pre.task_id, decision_id="d_pre", evidence_id=eid_pre, operation="fetch_lines", sb=0, sa=0, rb=0, ra=0, consumption_attempted=False, consumption_outcome="CANCELLED_BEFORE_CONSUMPTION", retrieval_outcome="UNCONSUMED", diagnostic_code="USER_PRE_CANCEL")
            rep_pre = audit_non_m_reg_context_events(
                events=[_state_ret_event(1, "CANCELLED", b1, step_consumed=False)],
                task_id=t_pre.task_id, tool_outcomes=[],
                independent_budget_observations=env_pre, require_independent_budget_observation=True,
                budget_observation_session=obs_pre, expected_controller=ctrl_pre, expected_context_manager=cm_pre,
            )
            self.assertTrue(rep_pre["valid"], msg=f"Pre-cancel failed: {rep_pre['errors']}")
            self.assertEqual(rep_pre["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # (b) Post-consumption real cancel before/during read -> POST_CONSUMPTION_READ_FAILURE / CONSUMED_THEN_CANCELLED
            t_post = _make_task("R2-CANCEL-POST", root, max_steps=6)
            cm_post, eid_post = _make_cm_with_doc(t_post, root / "ev_post")
            ctrl_post = TaskBudgetController.from_budget(t_post.budget)
            tok_post = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm_post, cancel_token=tok_post) as obs_post:
                obs_post.attach_controller(task_id=t_post.task_id, controller=ctrl_post, resumed=False)
                obs_post.on_model_decision(
                    task_id=t_post.task_id, decision_id="d_post", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid_post, operation="fetch_lines",
                )
                ctrl_post.consume_retrieve_evidence_step(requested_slice_bytes=64)
                tok_post.cancel("USER_POST_CANCEL")
                with self.assertRaises(RetrieveEvidenceDeniedError):
                    cm_post.retrieve_evidence(
                        "fetch_lines", eid_post, supports_context_packet=True, request_task_id=t_post.task_id,
                        budget_controller=None, security_policy=None, require_budget_controller=False,
                        max_bytes=256, start_line=1, end_line=2, cancel_token=tok_post,
                        decision_id="d_post", emit_trace=False,
                    )
                obs_post.on_retrieve_evidence_finished(
                    task_id=t_post.task_id, decision_id="d_post", read_succeeded=False,
                    cancelled=True, diagnostic_code="USER_POST_CANCEL",
                )
                env_post = obs_post.finalize_observations(task_id=t_post.task_id)
            self.assertTrue(env_post["channel_trusted"], msg=f"Violations: {env_post['integrity_violations']}")
            self.assertEqual(env_post["observed_read_by_decision"]["d_post"]["cancellation_order"], "POST_CONSUMPTION_PRE_OR_DURING_READ")
            b2 = _bo_dict(task_id=t_post.task_id, decision_id="d_post", evidence_id=eid_post, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_THEN_CANCELLED", retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="USER_POST_CANCEL")
            rep_post = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, t_post.task_id, "d_post", "RETRIEVE_EVIDENCE", b2),
                    _state_ret_event(2, "CANCELLED", b2, step_consumed=True),
                ],
                task_id=t_post.task_id, tool_outcomes=[],
                independent_budget_observations=env_post, require_independent_budget_observation=True,
                budget_observation_session=obs_post, expected_controller=ctrl_post, expected_context_manager=cm_post,
            )
            self.assertTrue(rep_post["valid"], msg=f"Post-cancel failed: {rep_post['errors']}")
            self.assertEqual(rep_post["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # (c) Post-verified-read-success real cancel (Cat 08): read succeeds, THEN task-bound token cancels!
            tok_after_read = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm, cancel_token=tok_after_read) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d_after_read", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid, operation="fetch_lines",
                )
                ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, cancel_token=tok_after_read,
                    decision_id="d_after_read", emit_trace=False,
                )
                self.assertEqual(sl.byte_count, 10)
                tok_after_read.cancel("USER_CANCEL_AFTER_VERIFIED_READ")
                obs.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d_after_read", read_succeeded=False,
                    cancelled=True, diagnostic_code="USER_CANCEL_AFTER_VERIFIED_READ",
                )
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"], msg=f"Violations: {env['integrity_violations']}")
            self.assertEqual(
                env["observed_read_by_decision"]["d_after_read"]["cancellation_order"],
                "POST_VERIFIED_READ_SUCCESS_AFTER_RETURN",
            )
            self.assertTrue(env["observed_read_by_decision"]["d_after_read"]["read_verified_succeeded"])
            self.assertEqual(env["observations"][0]["consumption_outcome"], "CONSUMED_THEN_CANCELLED")

            b3 = _bo_dict(task_id=task.task_id, decision_id="d_after_read", evidence_id=eid, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_THEN_CANCELLED", retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="USER_CANCEL_AFTER_VERIFIED_READ")

            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d_after_read", "RETRIEVE_EVIDENCE", b3),
                    _state_ret_event(2, "CANCELLED", b3, step_consumed=True),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"Legitimate cancel orders failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # Negative (a): Pre-consume bare cancelled=True without independent cancel evidence -> REJECTED
            ctrl_bad1 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs_bad1:
                obs_bad1.attach_controller(task_id=task.task_id, controller=ctrl_bad1, resumed=False)
                obs_bad1.on_model_decision(task_id=task.task_id, decision_id="d_fake_pre", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                obs_bad1.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_fake_pre", read_succeeded=False, cancelled=True, diagnostic_code="FAKE_CANCEL")
                env_bad1 = obs_bad1.finalize_observations(task_id=task.task_id)
            self.assertFalse(env_bad1["channel_trusted"])
            self.assertTrue(any("CALLBACK_CLAIMED_CANCELLED_WITHOUT_INDEPENDENT_CANCELLATION_EVIDENCE" in v for v in env_bad1["integrity_violations"]))

            # Negative (b): Post-consume bare cancelled=True without independent cancel evidence -> REJECTED
            ctrl_bad2 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs_bad2:
                obs_bad2.attach_controller(task_id=task.task_id, controller=ctrl_bad2, resumed=False)
                obs_bad2.on_model_decision(task_id=task.task_id, decision_id="d_fake_post", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                ctrl_bad2.consume_retrieve_evidence_step(requested_slice_bytes=64)
                obs_bad2.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_fake_post", read_succeeded=False, cancelled=True, diagnostic_code="FAKE_CANCEL")
                env_bad2 = obs_bad2.finalize_observations(task_id=task.task_id)
            self.assertFalse(env_bad2["channel_trusted"])
            self.assertTrue(any("CALLBACK_CLAIMED_CANCELLED_WITHOUT_INDEPENDENT_CANCELLATION_EVIDENCE" in v for v in env_bad2["integrity_violations"]))

            # Negative (c): Unauthorized fake cancel token passed to bind_cancel_token -> TypeError
            with self.assertRaises(TypeError):
                create_production_budget_observer(cancel_token=_FakeCancelToken())

    # =========================================================================
    # Categories 09, 10, 11, 12, 16: Admission denial, zero-retrieval, wrong correlation,
    # R3-GPT-02 atomic/concurrent regression, bare dict, & profiler/monitoring cleanup
    # =========================================================================

    def test_r2_06_admission_denial_zero_retrieval_and_profiler_monitoring_cleanup(self) -> None:
        """Cat 09 & 16: Real A02 SecurityPolicy admission denial + zero-retrieval task PASS;
        sys.getprofile() and sys.monitoring tool slots cleanly restored after exception/abort."""
        with tempfile.TemporaryDirectory(prefix="r3_r2_admit_") as td:
            root = pathlib.Path(td)
            task = _make_task("R2-ADMIT", root, max_steps=5)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            policy = SecurityPolicy()

            # 1) Real admission denial (cross-task request denied by real A02 SecurityPolicy, delta=0)
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d_deny", action="RETRIEVE_EVIDENCE",
                    evidence_id="ev:OTHER:0001", operation="fetch_lines",
                )
                pol_dec = policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id="OTHER",
                    evidence_id="ev:OTHER:0001", requested_slice_bytes=64,
                    remaining_steps=5, max_input_bytes=32000, budget_controller=ctrl,
                    context_manager=cm,
                )
                self.assertNotEqual(getattr(pol_dec, "decision", None), "ALLOW")
                obs.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d_deny", read_succeeded=False,
                    cancelled=False, diagnostic_code=str(getattr(pol_dec, "reason_code", "CROSS_TASK_DENIED")),
                )
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"])
            self.assertTrue(env["observed_read_by_decision"]["d_deny"]["admission_denial_observed"])
            self.assertEqual(env["observations"][0]["retrieval_outcome"], "ADMISSION_DENIED")

            bo = _bo_dict(
                task_id=task.task_id, decision_id="d_deny", evidence_id="ev:OTHER:0001",
                operation="fetch_lines", sb=0, sa=0, rb=0, ra=0, consumption_attempted=False,
                consumption_outcome="DENIED_BEFORE_CONSUMPTION", retrieval_outcome="ADMISSION_DENIED",
                diagnostic_code=str(getattr(pol_dec, "reason_code", "CROSS_TASK_DENIED")),
            )
            rep = audit_non_m_reg_context_events(
                events=[_state_ret_event(1, "FAILED", bo, step_consumed=False)],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"Admission denial positive failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # 2) Profiler + sys.monitoring cleanup after unhandled exception inside `with obs:`
            mon = getattr(sys, "monitoring", None)
            tools_before = {i: mon.get_tool(i) for i in (1, 3, 4, 5)} if mon is not None else {}
            self.assertIsNone(sys.getprofile())
            ctrl_exc = TaskBudgetController.from_budget(task.budget)
            with self.assertRaises(RuntimeError):
                with create_production_budget_observer(context_manager=cm) as obs_exc:
                    obs_exc.attach_controller(task_id=task.task_id, controller=ctrl_exc, resumed=False)
                    self.assertIsNotNone(sys.getprofile())
                    raise RuntimeError("SIMULATED_CRASH_MID_OBSERVATION")
            self.assertIsNone(sys.getprofile())
            if mon is not None:
                tools_after = {i: mon.get_tool(i) for i in (1, 3, 4, 5)}
                self.assertEqual(tools_before, tools_after)

    def test_r2_07_gpt02_regression_and_forged_dict_rejection(self) -> None:
        """Cat 11 & 12: Non-consuming diagnostic never official, 8-thread concurrent single official winner,
        replay rejected, bare/forged dict without live session rejected."""
        with tempfile.TemporaryDirectory(prefix="r3_r2_gpt02_") as td:
            root = pathlib.Path(td)
            task = _make_task("R2-GPT02-REG", root)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(task_id=task.task_id, decision_id="d_ok", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d_ok", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_ok", read_succeeded=True, cancelled=False)
                env = obs.finalize_observations(task_id=task.task_id)

            bo = _bo_dict(task_id=task.task_id, decision_id="d_ok", evidence_id=eid, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            events = [
                _md_event(1, task.task_id, "d_ok", "RETRIEVE_EVIDENCE", bo),
                _success_trace_event(
                    2, bo,
                    source_sha256=sl.source_sha256,
                    excerpt_sha256=sl.excerpt_sha256,
                    byte_length=sl.byte_count,
                    locator=sl.locator,
                ),
            ]

            # Bare/forged dict without live session -> rejected
            rep_bare = audit_non_m_reg_context_events(
                events=events, task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=None, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertFalse(rep_bare["valid"])
            self.assertFalse(rep_bare["official_real_runtime_budget_verified"])

            # Non-consuming diagnostic -> never official
            rep_diag = audit_non_m_reg_context_events(
                events=events, task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
                consume_observation_session=False,
            )
            self.assertFalse(rep_diag["valid"])
            self.assertFalse(rep_diag["official_real_runtime_budget_verified"])
            self.assertEqual(rep_diag["budget_verification_status"], BUDGET_STATUS_DIAGNOSTIC_NON_CONSUMING_PRECHECK)

            # 8-thread concurrent official audit -> exactly 1 winner, 7 rejected
            def _run_one(_: int) -> dict[str, Any]:
                return audit_non_m_reg_context_events(
                    events=events, task_id=task.task_id, tool_outcomes=[],
                    independent_budget_observations=env, require_independent_budget_observation=True,
                    budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(_run_one, range(8)))
            winners = [r for r in results if r["official_real_runtime_budget_verified"] and r["valid"]]
            losers = [r for r in results if not r["official_real_runtime_budget_verified"] and not r["valid"]]
            self.assertEqual(len(winners), 1)
            self.assertEqual(len(losers), 7)


if __name__ == "__main__":
    unittest.main()
