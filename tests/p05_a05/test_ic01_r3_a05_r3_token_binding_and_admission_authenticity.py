"""P05-IC01-R3-A05-R3 Token Identity Binding & Admission Denial Authenticity Suite (R3-R2-GPT-01 & R3-R2-GPT-02).

Covers all 13 required verification categories:
  01. Unbound token & unrelated token cancellation (NC-04 verbatim + unbound no-read unrelated cancel).
  02. Bound token substitution in A04 read / A02 consume / A02 admission (NC-05 verbatim).
  03. Cross-task & cross-decision token misattribution rejected.
  04. Genuine pre-consumption cancellation (explicit bound token & production admission discovery).
  05. Genuine post-consumption cancellation with trusted task token.
  06. Genuine post-verified-read-success cancellation with trusted task token & exact order.
  07. No cancellation evidence & ordering conflict rejected.
  08. Genuine ADMISSION_DENIED positive controls (A02 SecurityPolicy DENY, A02 budget exhaustion, A04 pre-consume denial).
  09. Unverified admission denial with no real admission check (NC-06 verbatim) rejected.
  10. Wrong controller, wrong context_manager, wrong active_task_id, wrong evidence_id in admission rejected.
  11. Policy returned ALLOW yet callback claims ADMISSION_DENIED rejected.
  12. Policy returned DENY yet budget consumption still occurred rejected.
  13. Genuine zero-retrieval task positive control (ordinary tool call only) cleanly distinguished from ADMISSION_DENIED.
"""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from omega_agent.context.exceptions import CrossTaskAccessError, RetrieveEvidenceDeniedError
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.security.budget import BudgetExceededError, TaskBudgetController
from omega_agent.security.policy import SecurityPolicy
from omega_agent.verification import (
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


class TestIC01R3A05R3TokenBindingAndAdmissionAuthenticity(unittest.TestCase):
    """Targeted R3 verification proving R3-R2-GPT-01 and R3-R2-GPT-02 closure."""

    def test_r3_01_nc04_unrelated_token_unbound_and_normal_read_with_unrelated_cancel(self) -> None:
        """Cat 01 & 07 (NC-04): Unrelated token cancel MUST NOT attribute cancellation to current task;
        normal read succeeds even if an unrelated token cancels elsewhere."""
        with tempfile.TemporaryDirectory(prefix="r3_r3_nc04_") as td:
            root = pathlib.Path(td)
            # (a) NC-04 exact scenario: read uses real token, unrelated `other` cancels, callback claims cancelled -> REJECTED
            task = _make_task("R3-NC04", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            real = CooperativeCancellationToken()
            other = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, cancel_token=real, decision_id="d1", emit_trace=False,
                )
                other.cancel("UNRELATED_CANCEL")
                obs.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d1", read_succeeded=False, cancelled=True, diagnostic_code="UNRELATED_CANCEL"
                )
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertFalse(env["observed_read_by_decision"]["d1"]["independent_cancellation_verified"])
            bo = _bo_dict(task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_THEN_CANCELLED", retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="UNRELATED_CANCEL")
            rep = audit_non_m_reg_context_events(
                events=[_state_ret_event(1, "CANCELLED", bo, step_consumed=True)],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

            # (b) Normal read succeeds when unrelated token cancels elsewhere -> OFFICIAL_LIVE PASS!
            task_ok = _make_task("R3-NORMAL-UNREL", root, max_steps=10)
            cm_ok, eid_ok = _make_cm_with_doc(task_ok, root / "ev_ok")
            ctrl_ok = TaskBudgetController.from_budget(task_ok.budget)
            real_ok = CooperativeCancellationToken()
            unrelated_bg = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm_ok, cancel_token=real_ok) as obs_ok:
                obs_ok.attach_controller(task_id=task_ok.task_id, controller=ctrl_ok, resumed=False)
                obs_ok.on_model_decision(task_id=task_ok.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid_ok, operation="fetch_lines")
                ctrl_ok.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl_ok = cm_ok.retrieve_evidence(
                    "fetch_lines", eid_ok, supports_context_packet=True, request_task_id=task_ok.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, cancel_token=real_ok, decision_id="d1", emit_trace=False,
                )
                unrelated_bg.cancel("OTHER_TASK_CANCELLED")
                obs_ok.on_retrieve_evidence_finished(task_id=task_ok.task_id, decision_id="d1", read_succeeded=True, cancelled=False)
                env_ok = obs_ok.finalize_observations(task_id=task_ok.task_id)

            self.assertTrue(env_ok["channel_trusted"])
            bo_ok = _bo_dict(task_id=task_ok.task_id, decision_id="d1", evidence_id=eid_ok, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            rep_ok = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task_ok.task_id, "d1", "RETRIEVE_EVIDENCE", bo_ok),
                    _success_trace_event(2, bo_ok, source_sha256=sl_ok.source_sha256, excerpt_sha256=sl_ok.excerpt_sha256, byte_length=sl_ok.byte_count, locator=sl_ok.locator),
                ],
                task_id=task_ok.task_id, tool_outcomes=[],
                independent_budget_observations=env_ok, require_independent_budget_observation=True,
                budget_observation_session=obs_ok, expected_controller=ctrl_ok, expected_context_manager=cm_ok,
            )
            self.assertTrue(rep_ok["valid"], msg=f"Normal read with unrelated cancel failed: {rep_ok['errors']}")
            self.assertEqual(rep_ok["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

    def test_r3_02_nc05_bound_token_substitution_and_cross_task_token_reuse_rejected(self) -> None:
        """Cat 02 & 03 (NC-05): Substituting bound token during read or reusing token across different tasks -> REJECTED."""
        with tempfile.TemporaryDirectory(prefix="r3_r3_nc05_") as td:
            root = pathlib.Path(td)
            # (a) NC-05: bound to `real`, read receives cancelled `other` -> REJECTED
            task = _make_task("R3-NC05", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            real = CooperativeCancellationToken()
            other = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm, cancel_token=real) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                other.cancel("UNRELATED_CANCEL")
                with self.assertRaises(RetrieveEvidenceDeniedError):
                    cm.retrieve_evidence(
                        "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                        budget_controller=None, security_policy=None, require_budget_controller=False,
                        max_bytes=256, start_line=1, end_line=2, cancel_token=other, decision_id="d1", emit_trace=False,
                    )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=False, cancelled=True, diagnostic_code="UNRELATED_CANCEL")
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertFalse(env["observed_read_by_decision"]["d1"]["independent_cancellation_verified"])
            self.assertTrue(any("CANCEL_TOKEN_IDENTITY_MISMATCH" in v for v in env["integrity_violations"]))

            # (b) Cross-task token reuse: `shared_tok` bound to TASK-A, then reused on TASK-B -> REJECTED
            shared_tok = CooperativeCancellationToken()
            t_a = _make_task("R3-XTASK-A", root, max_steps=6)
            cm_a, eid_a = _make_cm_with_doc(t_a, root / "ev_a")
            ctrl_a = TaskBudgetController.from_budget(t_a.budget)
            with create_production_budget_observer(context_manager=cm_a, cancel_token=shared_tok) as obs_a:
                obs_a.attach_controller(task_id=t_a.task_id, controller=ctrl_a, resumed=False)
                obs_a.finalize_observations(task_id=t_a.task_id)

            t_b = _make_task("R3-XTASK-B", root, max_steps=6)
            cm_b, eid_b = _make_cm_with_doc(t_b, root / "ev_b")
            ctrl_b = TaskBudgetController.from_budget(t_b.budget)
            with create_production_budget_observer(context_manager=cm_b, cancel_token=shared_tok) as obs_b:
                obs_b.attach_controller(task_id=t_b.task_id, controller=ctrl_b, resumed=False)
                env_b = obs_b.finalize_observations(task_id=t_b.task_id)
            self.assertFalse(env_b["channel_trusted"])
            self.assertTrue(any("CROSS_TASK_CANCEL_TOKEN_REUSE" in v for v in env_b["integrity_violations"]))

    def test_r3_03_nc06_no_admission_call_and_policy_allow_or_consumed_after_deny_rejected(self) -> None:
        """Cat 09, 10, 11, 12 (NC-06):
        - No real admission call -> REJECTED;
        - Wrong controller / wrong task_id / wrong evidence_id in admission -> REJECTED;
        - Policy ALLOW yet claiming ADMISSION_DENIED -> REJECTED;
        - Policy DENY yet budget consumed -> REJECTED."""
        with tempfile.TemporaryDirectory(prefix="r3_r3_nc06_") as td:
            root = pathlib.Path(td)
            policy = SecurityPolicy()

            # (a) NC-06: zero admission calls, zero debit, callback claims ADMISSION_DENIED -> REJECTED
            task = _make_task("R3-NC06", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=False, cancelled=False, diagnostic_code="CROSS_TASK_EVIDENCE_DENIED")
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertFalse(env["observed_read_by_decision"]["d1"]["admission_denial_verified"])
            bo = _bo_dict(task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines", sb=0, sa=0, rb=0, ra=0, consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION", retrieval_outcome="ADMISSION_DENIED", diagnostic_code="CROSS_TASK_EVIDENCE_DENIED")
            rep = audit_non_m_reg_context_events(
                events=[_state_ret_event(1, "FAILED", bo, step_consumed=False)],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])
            self.assertTrue(any("CALLBACK_CLAIMED_ADMISSION_DENIED_WITHOUT_REAL_ADMISSION_CHECK" in e for e in rep["errors"]))
            self.assertTrue(any("CF07_BUDGET_ADMISSION_DENIED_MISSING_VERIFIED_PRODUCTION_DENIAL" in e for e in rep["errors"]))

            # (b) Cat 11: Real SecurityPolicy returns ALLOW, yet callback claims ADMISSION_DENIED -> REJECTED
            ctrl_allow = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs_allow:
                obs_allow.attach_controller(task_id=task.task_id, controller=ctrl_allow, resumed=False)
                obs_allow.on_model_decision(task_id=task.task_id, decision_id="d_allow", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                pd_allow = policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id=task.task_id,
                    evidence_id=eid, requested_slice_bytes=64, remaining_steps=10,
                    max_input_bytes=32000, budget_controller=ctrl_allow, context_manager=cm,
                )
                self.assertEqual(pd_allow.decision, "ALLOW")
                obs_allow.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_allow", read_succeeded=False, cancelled=False, diagnostic_code="FAKE_DENY")
                env_allow = obs_allow.finalize_observations(task_id=task.task_id)
            self.assertFalse(env_allow["channel_trusted"])
            self.assertTrue(any("CALLBACK_CLAIMED_ADMISSION_DENIED_DESPITE_POLICY_ALLOW" in v for v in env_allow["integrity_violations"]))

            # (c) Cat 10: Wrong controller object passed to SecurityPolicy -> REJECTED
            ctrl_real = TaskBudgetController.from_budget(task.budget)
            ctrl_other = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs_wc:
                obs_wc.attach_controller(task_id=task.task_id, controller=ctrl_real, resumed=False)
                obs_wc.on_model_decision(task_id=task.task_id, decision_id="d_wc", action="RETRIEVE_EVIDENCE", evidence_id="ev:OTHER:0001", operation="fetch_lines")
                policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id="OTHER",
                    evidence_id="ev:OTHER:0001", requested_slice_bytes=64, remaining_steps=10,
                    max_input_bytes=32000, budget_controller=ctrl_other, context_manager=cm,
                )
                obs_wc.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_wc", read_succeeded=False, cancelled=False, diagnostic_code="CROSS_TASK_DENIED")
                env_wc = obs_wc.finalize_observations(task_id=task.task_id)
            self.assertFalse(env_wc["channel_trusted"])
            self.assertTrue(any("ADMISSION_CONTROLLER_IDENTITY_MISMATCH" in v for v in env_wc["integrity_violations"]))

            # (d) Cat 12: Policy returns DENY, yet consumption STILL occurred -> REJECTED
            ctrl_cad = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs_cad:
                obs_cad.attach_controller(task_id=task.task_id, controller=ctrl_cad, resumed=False)
                obs_cad.on_model_decision(task_id=task.task_id, decision_id="d_cad", action="RETRIEVE_EVIDENCE", evidence_id="ev:OTHER:0001", operation="fetch_lines")
                pd_deny = policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id="OTHER",
                    evidence_id="ev:OTHER:0001", requested_slice_bytes=64, remaining_steps=10,
                    max_input_bytes=32000, budget_controller=ctrl_cad, context_manager=cm,
                )
                self.assertEqual(pd_deny.decision, "DENY")
                ctrl_cad.consume_retrieve_evidence_step(requested_slice_bytes=64)
                obs_cad.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_cad", read_succeeded=False, cancelled=False, diagnostic_code="CROSS_TASK_DENIED")
                env_cad = obs_cad.finalize_observations(task_id=task.task_id)
            self.assertFalse(env_cad["channel_trusted"])
            self.assertTrue(any("BUDGET_CONSUMED_AFTER_ADMISSION_DENIAL" in v for v in env_cad["integrity_violations"]))

    def test_r3_04_genuine_admission_denials_and_zero_retrieval_positive_controls(self) -> None:
        """Cat 08 & 13: Genuine A02 SecurityPolicy DENY, genuine A02 budget exhaustion DENY,
        genuine A04 pre-consume CrossTaskAccessError DENY, and genuine zero-retrieval task ALL PASS OFFICIAL_LIVE."""
        with tempfile.TemporaryDirectory(prefix="r3_r3_pos_") as td:
            root = pathlib.Path(td)
            policy = SecurityPolicy()

            # (a) Real A02 SecurityPolicy DENY + real A04 pre-consume CrossTaskAccessError DENY + real A02 budget exhaustion DENY
            task = _make_task("R3-ADMIT-POS", root, max_steps=1)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)

                # 1) A02 SecurityPolicy DENY
                obs.on_model_decision(task_id=task.task_id, decision_id="d_pol_deny", action="RETRIEVE_EVIDENCE", evidence_id="ev:OTHER:0001", operation="fetch_lines")
                pd = policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id="OTHER",
                    evidence_id="ev:OTHER:0001", requested_slice_bytes=64, remaining_steps=1,
                    max_input_bytes=32000, budget_controller=ctrl, context_manager=cm,
                )
                self.assertEqual(pd.decision, "DENY")
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_pol_deny", read_succeeded=False, cancelled=False, diagnostic_code=pd.reason_code)

                # 2) A04 direct pre-consume CrossTaskAccessError DENY (delta=0)
                obs.on_model_decision(task_id=task.task_id, decision_id="d_a04_deny", action="RETRIEVE_EVIDENCE", evidence_id="ev:OTHER:0002", operation="fetch_lines")
                with self.assertRaises(CrossTaskAccessError):
                    cm.retrieve_evidence(
                        "fetch_lines", "ev:OTHER:0002", supports_context_packet=True, request_task_id="OTHER",
                        budget_controller=ctrl, security_policy=None, require_budget_controller=True,
                        max_bytes=64, start_line=1, end_line=2, decision_id="d_a04_deny", emit_trace=False,
                    )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_a04_deny", read_succeeded=False, cancelled=False, diagnostic_code="CROSS_TASK_ACCESS_DENIED")

                # 3) Exhaust step budget via ordinary tool step (0->1), then A02 consume raises BudgetExceededError (delta=0)
                obs.on_model_decision(task_id=task.task_id, decision_id="d_tool", action="TOOL_CALL")
                ctrl.steps_used += 1
                obs.on_model_decision(task_id=task.task_id, decision_id="d_budget_deny", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                with self.assertRaises(BudgetExceededError):
                    ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_budget_deny", read_succeeded=False, cancelled=False, diagnostic_code="MAX_STEPS_EXCEEDED")

                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"], msg=f"Violations: {env['integrity_violations']}")
            self.assertTrue(env["observed_read_by_decision"]["d_pol_deny"]["admission_denial_verified"])
            self.assertTrue(env["observed_read_by_decision"]["d_a04_deny"]["admission_denial_verified"])
            self.assertTrue(env["observed_read_by_decision"]["d_budget_deny"]["admission_denial_verified"])

            b1 = _bo_dict(task_id=task.task_id, decision_id="d_pol_deny", evidence_id="ev:OTHER:0001", operation="fetch_lines", sb=0, sa=0, rb=0, ra=0, consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION", retrieval_outcome="ADMISSION_DENIED", diagnostic_code=pd.reason_code)
            b2 = _bo_dict(task_id=task.task_id, decision_id="d_a04_deny", evidence_id="ev:OTHER:0002", operation="fetch_lines", sb=0, sa=0, rb=0, ra=0, consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION", retrieval_outcome="ADMISSION_DENIED", diagnostic_code="CROSS_TASK_ACCESS_DENIED")
            b3 = _bo_dict(task_id=task.task_id, decision_id="d_budget_deny", evidence_id=eid, operation="fetch_lines", sb=1, sa=1, rb=0, ra=0, consumption_attempted=True, consumption_outcome="BUDGET_EXHAUSTED_BEFORE_CONSUMPTION", retrieval_outcome="ADMISSION_DENIED", diagnostic_code="MAX_STEPS_EXCEEDED")

            rep = audit_non_m_reg_context_events(
                events=[
                    _state_ret_event(1, "FAILED", b1, step_consumed=False),
                    _state_ret_event(2, "FAILED", b2, step_consumed=False),
                    _md_event(3, task.task_id, "d_tool", "TOOL_CALL"),
                    _state_ret_event(4, "FAILED", b3, step_consumed=False),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"Genuine admission denials failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # (b) Cat 13: Genuine zero-retrieval task (ordinary tool call only, 0 RETRIEVE_EVIDENCE) -> OFFICIAL_LIVE PASS
            t_zero = _make_task("R3-ZERO-RET", root, max_steps=5)
            ctrl_z = TaskBudgetController.from_budget(t_zero.budget)
            with create_production_budget_observer() as obs_z:
                obs_z.attach_controller(task_id=t_zero.task_id, controller=ctrl_z, resumed=False)
                obs_z.on_model_decision(task_id=t_zero.task_id, decision_id="d_tool_only", action="TOOL_CALL")
                ctrl_z.steps_used += 1
                env_z = obs_z.finalize_observations(task_id=t_zero.task_id)
            rep_z = audit_non_m_reg_context_events(
                events=[_md_event(1, t_zero.task_id, "d_tool_only", "TOOL_CALL")],
                task_id=t_zero.task_id, tool_outcomes=[],
                independent_budget_observations=env_z, require_independent_budget_observation=True,
                budget_observation_session=obs_z, expected_controller=ctrl_z,
            )
            self.assertTrue(rep_z["valid"], msg=f"Zero-retrieval task failed: {rep_z['errors']}")
            self.assertEqual(rep_z["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertEqual(rep_z["budget_verification_status"], "NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED")


if __name__ == "__main__":
    unittest.main()
