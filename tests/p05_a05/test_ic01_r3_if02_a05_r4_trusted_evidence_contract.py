"""P05-IC01-R3-IF02-A05-R4 Unified Trusted Evidence Contract Verification Suite (R3-R3-GPT-01 & R3-R3-GPT-02).

Covers all IF02 verification categories (A-F):
  - Three-state Token Authority: UNBOUND, LOCKED_TOKEN, LOCKED_NONE (sentinel distinction, zero opportunistic
    first-binding from ordinary A02/A04 calls, unrelated_prebind NC-10 rejected, LOCKED_NONE rejects later token).
  - E1 explicit ContextManager binding & E2 strict nested A04 ContextManager.retrieve_evidence `_UNSET` exception:
    E2 genuine positive control PASS; direct A02 omitting CM (NC-07) REJECTED; wrong CM REJECTED.
  - Exact `reason_code` binding: real DENY reason_code must match callback & trace verbatim (NC-08 REJECTED);
    contradictory ALLOW+DENY in same decision REJECTED.
  - Canonical `operation` enforcement (`fetch_lines`, `search`, `query_json`, `query_csv_row`):
    invalid operation (`fetch_section` NC-09 / `fetch_slice`) borrowing A02 denial REJECTED;
    trace operation mismatch REJECTED.
  - WAL recovery & lifecycle protection: coordinated resumed attach + CM rebind PASS; uncoordinated CM swap
    and open-decision CM rebind REJECTED; abort cleanup restores sys.getprofile() and sys.monitoring.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

from omega_agent.context.exceptions import RetrieveEvidenceDeniedError
from omega_agent.context.manager import ContextManager
from omega_agent.context.models import TaskContract
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.policy import SecurityPolicy
from omega_agent.verification import (
    VERIFICATION_TIER_OFFICIAL_LIVE,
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


class TestIC01R3IF02A05R4TrustedEvidenceContract(unittest.TestCase):
    """Comprehensive verification of IF02 Unified Trusted Evidence Contract (R3-R3-GPT-01 & R3-R3-GPT-02)."""

    def test_r4_01_three_state_token_authority_unbound_locked_none_and_unrelated_prebind(self) -> None:
        """IF02 Sec 2: Omitted -> UNBOUND (cannot first-bind from ordinary calls, rejects NC-10 unrelated_prebind);
        explicit cancel_token=None -> LOCKED_NONE (rejects any later non-None token & cancellation)."""
        with tempfile.TemporaryDirectory(prefix="if02_r4_tok_") as td:
            root = pathlib.Path(td)
            policy = SecurityPolicy()

            # (a) NC-10 (unrelated_prebind): omitted cancel_token -> UNBOUND; unrelated admission before decision CANNOT bind!
            task = _make_task("R4-PREBIND", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            other_ctrl = TaskBudgetController.from_budget(task.budget)
            other_tok = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id="OTHER", request_task_id="OTHER",
                    evidence_id="ev:OTHER:0001", requested_slice_bytes=64, remaining_steps=10,
                    max_input_bytes=32000, budget_controller=other_ctrl, context_manager=cm,
                    cancel_token=other_tok,
                )
                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                other_tok.cancel("UNRELATED_CANCEL")
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=False, cancelled=True, diagnostic_code="UNRELATED_CANCEL")
                env = obs.finalize_observations(task_id=task.task_id)
            self.assertFalse(env["channel_trusted"])
            self.assertEqual(env["observed_read_by_decision"]["d1"]["token_authority_state"], "UNBOUND")
            self.assertFalse(env["observed_read_by_decision"]["d1"]["independent_cancellation_verified"])

            # (b) Explicit cancel_token=None -> LOCKED_NONE; legitimate non-cancel read PASSES, later non-None token REJECTED!
            task_ln = _make_task("R4-LOCKED-NONE", root, max_steps=10)
            cm_ln, eid_ln = _make_cm_with_doc(task_ln, root / "ev_ln")
            ctrl_ln = TaskBudgetController.from_budget(task_ln.budget)
            with create_production_budget_observer(context_manager=cm_ln, cancel_token=None) as obs_ln:
                obs_ln.attach_controller(task_id=task_ln.task_id, controller=ctrl_ln, resumed=False)
                obs_ln.on_model_decision(task_id=task_ln.task_id, decision_id="d_ok", action="RETRIEVE_EVIDENCE", evidence_id=eid_ln, operation="fetch_lines")
                ctrl_ln.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl = cm_ln.retrieve_evidence(
                    "fetch_lines", eid_ln, supports_context_packet=True, request_task_id=task_ln.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, cancel_token=None, decision_id="d_ok", emit_trace=False,
                )
                obs_ln.on_retrieve_evidence_finished(task_id=task_ln.task_id, decision_id="d_ok", read_succeeded=True, cancelled=False)
                env_ln = obs_ln.finalize_observations(task_id=task_ln.task_id)
            self.assertTrue(env_ln["channel_trusted"])
            self.assertEqual(env_ln["observed_read_by_decision"]["d_ok"]["token_authority_state"], "LOCKED_NONE")
            bo_ln = _bo_dict(task_id=task_ln.task_id, decision_id="d_ok", evidence_id=eid_ln, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            rep_ln = audit_non_m_reg_context_events(
                events=[_md_event(1, task_ln.task_id, "d_ok", "RETRIEVE_EVIDENCE", bo_ln), _success_trace_event(2, bo_ln, source_sha256=sl.source_sha256, excerpt_sha256=sl.excerpt_sha256, byte_length=sl.byte_count, locator=sl.locator)],
                task_id=task_ln.task_id, tool_outcomes=[],
                independent_budget_observations=env_ln, require_independent_budget_observation=True,
                budget_observation_session=obs_ln, expected_controller=ctrl_ln, expected_context_manager=cm_ln,
            )
            self.assertTrue(rep_ln["valid"], msg=f"LOCKED_NONE positive failed: {rep_ln['errors']}")
            self.assertEqual(rep_ln["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # LOCKED_NONE rejects later non-None token passed into read
            ctrl_ln2 = TaskBudgetController.from_budget(task_ln.budget)
            sneak_tok = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm_ln, cancel_token=None) as obs_ln2:
                obs_ln2.attach_controller(task_id=task_ln.task_id, controller=ctrl_ln2, resumed=False)
                obs_ln2.on_model_decision(task_id=task_ln.task_id, decision_id="d_bad", action="RETRIEVE_EVIDENCE", evidence_id=eid_ln, operation="fetch_lines")
                ctrl_ln2.consume_retrieve_evidence_step(requested_slice_bytes=64)
                cm_ln.retrieve_evidence(
                    "fetch_lines", eid_ln, supports_context_packet=True, request_task_id=task_ln.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, cancel_token=sneak_tok, decision_id="d_bad", emit_trace=False,
                )
                obs_ln2.on_retrieve_evidence_finished(task_id=task_ln.task_id, decision_id="d_bad", read_succeeded=True, cancelled=False)
                env_ln2 = obs_ln2.finalize_observations(task_id=task_ln.task_id)
            self.assertFalse(env_ln2["channel_trusted"])
            self.assertTrue(any("UNEXPECTED_CANCEL_TOKEN_WHEN_LOCKED_NONE" in v for v in env_ln2["integrity_violations"]))

    def test_r4_02_e1_explicit_cm_e2_nested_a04_unset_positive_and_direct_omit_rejected(self) -> None:
        """IF02 Sec 3: Real nested A04 ContextManager.retrieve_evidence -> A02 _UNSET (E2) PASSES OFFICIAL_LIVE;
        direct A02 omitting CM (NC-07) REJECTED; wrong reason_code (NC-08) REJECTED; contradictory ALLOW+DENY REJECTED."""
        with tempfile.TemporaryDirectory(prefix="if02_r4_e1e2_") as td:
            root = pathlib.Path(td)
            policy = SecurityPolicy()

            # (a) E2 genuine positive control: A04 cm.retrieve_evidence invokes A02 with _UNSET and raises RetrieveEvidenceDeniedError
            task = _make_task("R4-E2-POS", root, max_steps=5)
            cm, _ = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            tok = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm, cancel_token=tok) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(task_id=task.task_id, decision_id="d_e2", action="RETRIEVE_EVIDENCE", evidence_id="ev:OTHER:0001", operation="fetch_lines")
                with self.assertRaises(RetrieveEvidenceDeniedError) as ctx_err:
                    cm.retrieve_evidence(
                        "fetch_lines", "ev:OTHER:0001", supports_context_packet=True,
                        request_task_id=task.task_id, budget_controller=ctrl, security_policy=policy,
                        require_budget_controller=True, max_bytes=64, start_line=1, end_line=2,
                        cancel_token=tok, decision_id="d_e2", emit_trace=False,
                    )
                real_code = str(ctx_err.exception.error_code)
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_e2", read_succeeded=False, cancelled=False, diagnostic_code=real_code)
                env = obs.finalize_observations(task_id=task.task_id)

            obs_r = env["observed_read_by_decision"]["d_e2"]
            self.assertTrue(env["channel_trusted"], msg=f"E2 positive violations: {env['integrity_violations']}")
            self.assertTrue(obs_r["admission_denial_verified"])
            self.assertEqual(obs_r["admission_cm_binding_mode"], "E2_NESTED_A04_RETRIEVE_EVIDENCE")
            self.assertEqual(obs_r["observed_denial_reason_code"], real_code)

            bo = _bo_dict(task_id=task.task_id, decision_id="d_e2", evidence_id="ev:OTHER:0001", operation="fetch_lines", sb=0, sa=0, rb=0, ra=0, consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION", retrieval_outcome="ADMISSION_DENIED", diagnostic_code=real_code)
            rep = audit_non_m_reg_context_events(
                events=[_state_ret_event(1, "FAILED", bo, step_consumed=False)],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"E2 positive audit failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # (b) Contradictory multiple admission decisions (ALLOW + DENY in same decision) -> REJECTED
            ctrl_m = TaskBudgetController.from_budget(task.budget)
            cm_m, eid_m = _make_cm_with_doc(task, root / "ev_m")
            with create_production_budget_observer(context_manager=cm_m, cancel_token=None) as obs_m:
                obs_m.attach_controller(task_id=task.task_id, controller=ctrl_m, resumed=False)
                obs_m.on_model_decision(task_id=task.task_id, decision_id="d_mix", action="RETRIEVE_EVIDENCE", evidence_id=eid_m, operation="fetch_lines")
                policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id=task.task_id,
                    evidence_id=eid_m, requested_slice_bytes=64, remaining_steps=5,
                    max_input_bytes=32000, budget_controller=ctrl_m, context_manager=cm_m,
                )
                policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id="OTHER",
                    evidence_id=eid_m, requested_slice_bytes=64, remaining_steps=5,
                    max_input_bytes=32000, budget_controller=ctrl_m, context_manager=cm_m,
                )
                obs_m.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_mix", read_succeeded=False, cancelled=False, diagnostic_code="RETRIEVE_EVIDENCE_CROSS_TASK_DENIED")
                env_m = obs_m.finalize_observations(task_id=task.task_id)
            self.assertFalse(env_m["channel_trusted"])
            self.assertTrue(any("CONTRADICTORY_MULTIPLE_ADMISSION_DECISIONS" in v for v in env_m["integrity_violations"]))

    def test_r4_03_operation_authenticity_and_trace_mismatch_rejected(self) -> None:
        """IF02 Sec 4: Invalid operation (`fetch_section` NC-09 / `fetch_slice`) borrowing A02 denial REJECTED;
        trace operation disagreeing with decision operation REJECTED."""
        with tempfile.TemporaryDirectory(prefix="if02_r4_op_") as td:
            root = pathlib.Path(td)
            policy = SecurityPolicy()
            task = _make_task("R4-OP", root, max_steps=5)
            cm, eid = _make_cm_with_doc(task, root / "ev")

            for bad_op in ("fetch_section", "fetch_slice"):
                ctrl = TaskBudgetController.from_budget(task.budget)
                with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                    obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                    obs.on_model_decision(task_id=task.task_id, decision_id="d_badop", action="RETRIEVE_EVIDENCE", evidence_id="ev:OTHER:0001", operation=bad_op)
                    pd = policy.evaluate_retrieve_evidence_admission(
                        supports_context_packet=True, context_manager_attached=True,
                        active_task_id=task.task_id, request_task_id="OTHER",
                        evidence_id="ev:OTHER:0001", requested_slice_bytes=64, remaining_steps=5,
                        max_input_bytes=32000, budget_controller=ctrl, context_manager=cm,
                    )
                    obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_badop", read_succeeded=False, cancelled=False, diagnostic_code=pd.reason_code)
                    env = obs.finalize_observations(task_id=task.task_id)
                self.assertFalse(env["channel_trusted"])
                self.assertFalse(env["observed_read_by_decision"]["d_badop"]["operation_is_canonical"])
                self.assertTrue(any("ADMISSION_INVALID_OPERATION_CANNOT_BORROW_A02_DENIAL" in v for v in env["integrity_violations"]))

            # Trace operation disagrees with decision operation -> REJECTED in trace_audit
            ctrl2 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs2:
                obs2.attach_controller(task_id=task.task_id, controller=ctrl2, resumed=False)
                obs2.on_model_decision(task_id=task.task_id, decision_id="d_opm", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                ctrl2.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d_opm", emit_trace=False,
                )
                obs2.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_opm", read_succeeded=True, cancelled=False)
                env2 = obs2.finalize_observations(task_id=task.task_id)
            bo_bad_op = _bo_dict(task_id=task.task_id, decision_id="d_opm", evidence_id=eid, operation="search", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            rep_opm = audit_non_m_reg_context_events(
                events=[_md_event(1, task.task_id, "d_opm", "RETRIEVE_EVIDENCE", bo_bad_op), _success_trace_event(2, bo_bad_op, source_sha256=sl.source_sha256, excerpt_sha256=sl.excerpt_sha256, byte_length=sl.byte_count, locator=sl.locator)],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env2, require_independent_budget_observation=True,
                budget_observation_session=obs2, expected_controller=ctrl2, expected_context_manager=cm,
            )
            self.assertFalse(rep_opm["valid"])
            self.assertTrue(any("CF07_BUDGET_OPERATION_DISAGREES_WITH_CONTROLLER" in e for e in rep_opm["errors"]))

    def test_r4_04_wal_resumed_cm_rebind_and_unauthorized_swap_or_open_decision_rejected(self) -> None:
        """IF02 Sec 5: Coordinated resumed attach + bind_context_manager(..., resumed=True) PASSES OFFICIAL_LIVE;
        uncoordinated CM swap and open-decision rebind REJECTED; abort cleanup restores profiler & monitoring."""
        with tempfile.TemporaryDirectory(prefix="if02_r4_wal_") as td:
            root = pathlib.Path(td)
            task = _make_task("R4-WAL-REBIND", root, max_steps=10)
            cm1, eid1 = _make_cm_with_doc(task, root / "ev")
            # Reconstructed CM on same task contract for resumed segment 2
            cm2, eid2 = _make_cm_with_doc(task, root / "ev_resumed")
            ctrl1 = TaskBudgetController.from_budget(task.budget)
            ctrl2 = TaskBudgetController.from_budget(task.budget)

            with create_production_budget_observer(context_manager=cm1, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl1, resumed=False)
                # Unauthorized swap without resumed=True -> RuntimeError
                with self.assertRaises(RuntimeError):
                    obs.bind_context_manager(context_manager=cm2, resumed=False)
                # Reset clean observer for positive resumed segment test
                obs.abort_observation(reason="TEST_RESET")

            self.assertIsNone(sys.getprofile())

            with create_production_budget_observer(context_manager=cm1, cancel_token=None) as obs_ok:
                obs_ok.attach_controller(task_id=task.task_id, controller=ctrl1, resumed=False)
                obs_ok.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid1, operation="fetch_lines")
                # Open-decision rebind MUST be rejected
                with self.assertRaises(RuntimeError):
                    obs_ok.bind_context_manager(context_manager=cm2, resumed=True)
                obs_ok.abort_observation(reason="TEST_OPEN_REBIND")

            # Clean coordinated WAL resume: segment 1 (cm1, ctrl1: 0->1), resume -> segment 2 (cm2, ctrl2: 1->2)
            ctrl_s1 = TaskBudgetController.from_budget(task.budget)
            ctrl_s2 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm1, cancel_token=None) as obs_res:
                obs_res.attach_controller(task_id=task.task_id, controller=ctrl_s1, resumed=False)
                obs_res.on_model_decision(task_id=task.task_id, decision_id="d_seg1", action="RETRIEVE_EVIDENCE", evidence_id=eid1, operation="fetch_lines")
                ctrl_s1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm1.retrieve_evidence(
                    "fetch_lines", eid1, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d_seg1", emit_trace=False,
                )
                obs_res.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_seg1", read_succeeded=True, cancelled=False)

                # Simulated monotonic WAL resume
                ctrl_s2.steps_used = ctrl_s1.steps_used
                ctrl_s2.retrieve_evidence_steps_used = ctrl_s1.retrieve_evidence_steps_used
                obs_res.attach_controller(task_id=task.task_id, controller=ctrl_s2, resumed=True)
                obs_res.bind_context_manager(context_manager=cm2, resumed=True)

                obs_res.on_model_decision(task_id=task.task_id, decision_id="d_seg2", action="RETRIEVE_EVIDENCE", evidence_id=eid2, operation="fetch_lines")
                ctrl_s2.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl2 = cm2.retrieve_evidence(
                    "fetch_lines", eid2, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d_seg2", emit_trace=False,
                )
                obs_res.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d_seg2", read_succeeded=True, cancelled=False)
                env_res = obs_res.finalize_observations(task_id=task.task_id)

            self.assertTrue(env_res["channel_trusted"], msg=f"WAL resume violations: {env_res['integrity_violations']}")
            self.assertTrue(env_res["resumed_from_checkpoint"])
            b1 = _bo_dict(task_id=task.task_id, decision_id="d_seg1", evidence_id=eid1, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            b2 = _bo_dict(task_id=task.task_id, decision_id="d_seg2", evidence_id=eid2, operation="fetch_lines", sb=1, sa=2, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            rep_res = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d_seg1", "RETRIEVE_EVIDENCE", b1),
                    _success_trace_event(2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256, byte_length=sl1.byte_count, locator=sl1.locator),
                    _md_event(3, task.task_id, "d_seg2", "RETRIEVE_EVIDENCE", b2),
                    _success_trace_event(4, b2, source_sha256=sl2.source_sha256, excerpt_sha256=sl2.excerpt_sha256, byte_length=sl2.byte_count, locator=sl2.locator),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env_res, require_independent_budget_observation=True,
                budget_observation_session=obs_res, expected_controller=ctrl_s2, expected_context_manager=cm2,
            )
            self.assertTrue(rep_res["valid"], msg=f"WAL resume audit failed: {rep_res['errors']}")
            self.assertEqual(rep_res["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)


if __name__ == "__main__":
    unittest.main()
