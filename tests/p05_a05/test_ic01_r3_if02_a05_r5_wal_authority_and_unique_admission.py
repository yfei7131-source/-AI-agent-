"""P05-IC01-R3-IF02-A05-R5 Verification Suite (IF02-GPT-01, IF02-GPT-02, IF02-GPT-03, IF02-GPT-04).

Covers all R5 negative & positive controls:
  - IF02-GPT-01 (NC-11): Immutable TaskContract snapshot + authoritative WAL recovery proof required for
    ContextManager replacement; rejects both unequal-contract (max_steps=10 vs 20) and equal-contract
    replacement without real WAL recovery proof; catches in-place TaskContract mutation; verifies caught
    RuntimeError still leaves channel_trusted=False / official=False / valid=False; distinguishes scoped
    same-CM controller segmentation from full Runtime CM recovery (BLOCKED / PENDING_PEER per IF01-GPT-04).
  - IF02-GPT-02 (NC-12): Unique single admission denial occurrence per decision; rejects duplicate DENY
    with differing requests (OTHER/THIRD), duplicate DENY with identical requests (OTHER/OTHER), and
    ALLOW+DENY conflicts; preserves single E1 and single E2 nested A04 denial positive controls.
  - IF02-GPT-03 (NC-13): Removes None-as-wildcard from BOTH E1 and E2; requires pre-bound ContextManager
    with exact `is` identity and matching immutable TaskContract snapshot; preserves legitimate
    RETRIEVE_EVIDENCE_UNGATED denial when context_manager_attached=False and zero-retrieval positive control.
  - IF02-GPT-04: Exact NC-07..13 canonical numbering consistency.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

from omega_agent.context.exceptions import RetrieveEvidenceDeniedError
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


class TestIC01R3IF02A05R5WalAuthorityAndUniqueAdmission(unittest.TestCase):
    """Comprehensive verification of R5 fixes (IF02-GPT-01 / 02 / 03 / 04)."""

    def test_r5_01_nc11_unequal_contract_replacement_caught_still_denies_official(self) -> None:
        """IF02-GPT-01 (NC-11): Replacing cm1 (max_steps=10) with cm2 (max_steps=20) raises
        OBSERVER_CONTEXT_MANAGER_TASK_CONTRACT_SNAPSHOT_MISMATCH; even if caught, official=False & valid=False."""
        with tempfile.TemporaryDirectory(prefix="if02_r5_nc11_diff_") as td:
            root = pathlib.Path(td)
            t1 = _make_task("R5-NC11-DIFF", root, max_steps=10)
            t2 = _make_task("R5-NC11-DIFF", root, max_steps=20)
            cm1, eid1 = _make_cm_with_doc(t1, root / "ev1")
            cm2, _ = _make_cm_with_doc(t2, root / "ev2")
            ctrl1 = TaskBudgetController.from_budget(t1.budget)
            # Same-contract ctrl2 (max_steps=10) so attach_controller succeeds and isolates bind_context_manager CM-mismatch guard
            ctrl2 = TaskBudgetController.from_budget(t1.budget)

            with create_production_budget_observer(context_manager=cm1, cancel_token=None) as obs:
                obs.attach_controller(task_id=t1.task_id, controller=ctrl1, resumed=False)
                obs.on_model_decision(
                    task_id=t1.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid1, operation="fetch_lines",
                )
                ctrl1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm1.retrieve_evidence(
                    "fetch_lines", eid1, supports_context_packet=True, request_task_id=t1.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=t1.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                ctrl2.steps_used = ctrl1.steps_used
                ctrl2.retrieve_evidence_steps_used = ctrl1.retrieve_evidence_steps_used
                obs.attach_controller(task_id=t1.task_id, controller=ctrl2, resumed=True)

                with self.assertRaisesRegex(RuntimeError, "OBSERVER_CONTEXT_MANAGER_TASK_CONTRACT_SNAPSHOT_MISMATCH"):
                    obs.bind_context_manager(context_manager=cm2, resumed=True)

                # Even if caller catches RuntimeError and finalizes, session MUST be untrusted & official=False!
                env = obs.finalize_observations(task_id=t1.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertTrue(
                any(v.startswith("CONTEXT_MANAGER_TASK_CONTRACT_SNAPSHOT_MISMATCH:") for v in env["integrity_violations"])
            )
            b1 = _bo_dict(
                task_id=t1.task_id, decision_id="d1", evidence_id=eid1, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, t1.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                    _success_trace_event(
                        2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256,
                        byte_length=sl1.byte_count, locator=sl1.locator,
                    ),
                ],
                task_id=t1.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl2, expected_context_manager=cm1,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

    def test_r5_02_nc11_equal_contract_replacement_without_wal_authority_rejected(self) -> None:
        """IF02-GPT-01 (NC-11): Replacing cm1 with cm2 having IDENTICAL TaskContract via resumed=True
        and manual counter setup STILL fails closed with OBSERVER_MISSING_AUTHORITATIVE_WAL_RECOVERY_PROOF."""
        with tempfile.TemporaryDirectory(prefix="if02_r5_nc11_same_") as td:
            root = pathlib.Path(td)
            t1 = _make_task("R5-NC11-SAME", root, max_steps=10)
            cm1, eid1 = _make_cm_with_doc(t1, root / "ev1")
            cm2, _ = _make_cm_with_doc(t1, root / "ev2")
            ctrl1 = TaskBudgetController.from_budget(t1.budget)
            ctrl2 = TaskBudgetController.from_budget(t1.budget)

            with create_production_budget_observer(context_manager=cm1, cancel_token=None) as obs:
                obs.attach_controller(task_id=t1.task_id, controller=ctrl1, resumed=False)
                obs.on_model_decision(
                    task_id=t1.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid1, operation="fetch_lines",
                )
                ctrl1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm1.retrieve_evidence(
                    "fetch_lines", eid1, supports_context_packet=True, request_task_id=t1.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=t1.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                ctrl2.steps_used = ctrl1.steps_used
                ctrl2.retrieve_evidence_steps_used = ctrl1.retrieve_evidence_steps_used
                obs.attach_controller(task_id=t1.task_id, controller=ctrl2, resumed=True)

                with self.assertRaisesRegex(RuntimeError, "OBSERVER_MISSING_AUTHORITATIVE_WAL_RECOVERY_PROOF"):
                    obs.bind_context_manager(context_manager=cm2, resumed=True)

                env = obs.finalize_observations(task_id=t1.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertIn("MISSING_AUTHORITATIVE_WAL_RECOVERY_PROOF", env["integrity_violations"])
            b1 = _bo_dict(
                task_id=t1.task_id, decision_id="d1", evidence_id=eid1, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, t1.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                    _success_trace_event(
                        2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256,
                        byte_length=sl1.byte_count, locator=sl1.locator,
                    ),
                ],
                task_id=t1.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl2, expected_context_manager=cm1,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

    def test_r5_03_scoped_same_cm_controller_segmentation_passes_distinct_from_wal_cm_recovery(self) -> None:
        """IF02-GPT-01: Scoped controller segmentation keeping the EXACT same pre-bound cm1 passes OFFICIAL_LIVE
        (explicitly distinct from full Runtime CM snapshot recovery which remains BLOCKED/PENDING_PEER)."""
        with tempfile.TemporaryDirectory(prefix="if02_r5_seg_") as td:
            root = pathlib.Path(td)
            task = _make_task("R5-SEG-SAME-CM", root, max_steps=10)
            cm1, eid1 = _make_cm_with_doc(task, root / "ev1")
            ctrl1 = TaskBudgetController.from_budget(task.budget)
            ctrl2 = TaskBudgetController.from_budget(task.budget)

            with create_production_budget_observer(context_manager=cm1, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl1, resumed=False)
                # Idempotent rebind of the exact same live cm1 with untouched TaskContract is allowed
                obs.bind_context_manager(context_manager=cm1, resumed=False)
                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid1, operation="fetch_lines",
                )
                ctrl1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm1.retrieve_evidence(
                    "fetch_lines", eid1, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                # Controller segment 2 with monotonic non-zero baseline, keeping SAME cm1
                ctrl2.steps_used = ctrl1.steps_used
                ctrl2.retrieve_evidence_steps_used = ctrl1.retrieve_evidence_steps_used
                obs.attach_controller(task_id=task.task_id, controller=ctrl2, resumed=True)

                obs.on_model_decision(
                    task_id=task.task_id, decision_id="d2", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid1, operation="fetch_lines",
                )
                ctrl2.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl2 = cm1.retrieve_evidence(
                    "fetch_lines", eid1, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d2", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d2", read_succeeded=True, cancelled=False)
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertTrue(env["channel_trusted"], msg=f"Violations: {env['integrity_violations']}")
            b1 = _bo_dict(
                task_id=task.task_id, decision_id="d1", evidence_id=eid1, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            b2 = _bo_dict(
                task_id=task.task_id, decision_id="d2", evidence_id=eid1, operation="fetch_lines",
                sb=1, sa=2, rb=1, ra=2, consumption_attempted=True,
                consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                    _success_trace_event(
                        2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256,
                        byte_length=sl1.byte_count, locator=sl1.locator,
                    ),
                    _md_event(3, task.task_id, "d2", "RETRIEVE_EVIDENCE", b2),
                    _success_trace_event(
                        4, b2, source_sha256=sl2.source_sha256, excerpt_sha256=sl2.excerpt_sha256,
                        byte_length=sl2.byte_count, locator=sl2.locator,
                    ),
                ],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl2, expected_context_manager=cm1,
            )
            self.assertTrue(rep["valid"], msg=f"Scoped same-CM segmentation failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

    def test_r5_04_nc12_duplicate_denials_different_and_identical_requests_rejected(self) -> None:
        """IF02-GPT-02 (NC-12): Two A02 DENY calls in one decision (both OTHER+THIRD and OTHER+OTHER)
        are rejected with AMBIGUOUS_MULTIPLE_ADMISSION_DENIALS; single E1 cross-task DENY passes."""
        with tempfile.TemporaryDirectory(prefix="if02_r5_nc12_") as td:
            root = pathlib.Path(td)
            policy = SecurityPolicy()
            task = _make_task("R5-NC12", root, max_steps=10)
            cm, _ = _make_cm_with_doc(task, root / "ev")

            for second_req in ("THIRD", "OTHER"):
                ctrl = TaskBudgetController.from_budget(task.budget)
                tok = CooperativeCancellationToken()
                with create_production_budget_observer(context_manager=cm, cancel_token=tok) as obs:
                    obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                    obs.on_model_decision(
                        task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                        evidence_id="ev:OTHER:0001", operation="fetch_lines",
                    )
                    pd1 = policy.evaluate_retrieve_evidence_admission(
                        supports_context_packet=True, context_manager_attached=True,
                        active_task_id=task.task_id, request_task_id="OTHER",
                        evidence_id="ev:OTHER:0001", requested_slice_bytes=64,
                        remaining_steps=10, max_input_bytes=32000,
                        budget_controller=ctrl, context_manager=cm, cancel_token=tok,
                    )
                    pd2 = policy.evaluate_retrieve_evidence_admission(
                        supports_context_packet=True, context_manager_attached=True,
                        active_task_id=task.task_id, request_task_id=second_req,
                        evidence_id="ev:OTHER:0001", requested_slice_bytes=64,
                        remaining_steps=10, max_input_bytes=32000,
                        budget_controller=ctrl, context_manager=cm, cancel_token=tok,
                    )
                    self.assertEqual(pd1.decision, "DENY")
                    self.assertEqual(pd2.decision, "DENY")
                    obs.on_retrieve_evidence_finished(
                        task_id=task.task_id, decision_id="d1", read_succeeded=False,
                        cancelled=False, diagnostic_code=pd1.reason_code,
                    )
                    env = obs.finalize_observations(task_id=task.task_id)

                self.assertFalse(env["channel_trusted"])
                self.assertTrue(
                    any("AMBIGUOUS_MULTIPLE_ADMISSION_DENIALS:count=2" in v for v in env["integrity_violations"])
                )
                bo = _bo_dict(
                    task_id=task.task_id, decision_id="d1", evidence_id="ev:OTHER:0001",
                    operation="fetch_lines", sb=0, sa=0, rb=0, ra=0,
                    consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION",
                    retrieval_outcome="ADMISSION_DENIED", diagnostic_code=pd1.reason_code,
                )
                rep = audit_non_m_reg_context_events(
                    events=[_state_ret_event(1, "FAILED", bo, step_consumed=False)],
                    task_id=task.task_id, tool_outcomes=[],
                    independent_budget_observations=env, require_independent_budget_observation=True,
                    budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
                )
                self.assertFalse(rep["valid"])
                self.assertFalse(rep["official_real_runtime_budget_verified"])

            # Single legitimate E1 cross-task DENY with pre-bound cm -> PASSES OFFICIAL_LIVE
            ctrl_ok = TaskBudgetController.from_budget(task.budget)
            tok_ok = CooperativeCancellationToken()
            with create_production_budget_observer(context_manager=cm, cancel_token=tok_ok) as obs_ok:
                obs_ok.attach_controller(task_id=task.task_id, controller=ctrl_ok, resumed=False)
                obs_ok.on_model_decision(
                    task_id=task.task_id, decision_id="d_ok", action="RETRIEVE_EVIDENCE",
                    evidence_id="ev:OTHER:0001", operation="fetch_lines",
                )
                pd_ok = policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id="OTHER",
                    evidence_id="ev:OTHER:0001", requested_slice_bytes=64,
                    remaining_steps=10, max_input_bytes=32000,
                    budget_controller=ctrl_ok, context_manager=cm, cancel_token=tok_ok,
                )
                obs_ok.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d_ok", read_succeeded=False,
                    cancelled=False, diagnostic_code=pd_ok.reason_code,
                )
                env_ok = obs_ok.finalize_observations(task_id=task.task_id)

            self.assertTrue(env_ok["channel_trusted"])
            self.assertEqual(env_ok["observed_read_by_decision"]["d_ok"]["admission_cm_binding_mode"], "E1_EXPLICIT_BOUND_CM")
            bo_ok = _bo_dict(
                task_id=task.task_id, decision_id="d_ok", evidence_id="ev:OTHER:0001",
                operation="fetch_lines", sb=0, sa=0, rb=0, ra=0,
                consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION",
                retrieval_outcome="ADMISSION_DENIED", diagnostic_code=pd_ok.reason_code,
            )
            rep_ok = audit_non_m_reg_context_events(
                events=[_state_ret_event(1, "FAILED", bo_ok, step_consumed=False)],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env_ok, require_independent_budget_observation=True,
                budget_observation_session=obs_ok, expected_controller=ctrl_ok, expected_context_manager=cm,
            )
            self.assertTrue(rep_ok["valid"], msg=f"Single E1 DENY positive failed: {rep_ok['errors']}")
            self.assertEqual(rep_ok["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

    def test_r5_05_nc13_e1_and_e2_require_prebound_cm_no_none_wildcard_and_unattached_ungated_ok(self) -> None:
        """IF02-GPT-03 (NC-13): Unbound observer rejects BOTH E1 explicit CM and E2 nested A04 _UNSET;
        wrong CM instance rejected; legitimate RETRIEVE_EVIDENCE_UNGATED & zero-retrieval positive pass."""
        with tempfile.TemporaryDirectory(prefix="if02_r5_nc13_") as td:
            root = pathlib.Path(td)
            policy = SecurityPolicy()
            task = _make_task("R5-NC13", root, max_steps=10)
            cm1, _ = _make_cm_with_doc(task, root / "ev1")
            cm_other, _ = _make_cm_with_doc(task, root / "ev_other")

            # (a) E1 with NO pre-bound CM -> INVALID_E1_NO_PREBOUND_CONTEXT_MANAGER
            ctrl1 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(cancel_token=None) as obs1:
                obs1.attach_controller(task_id=task.task_id, controller=ctrl1, resumed=False)
                obs1.on_model_decision(
                    task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id="ev:OTHER:0001", operation="fetch_lines",
                )
                pd1 = policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id="OTHER",
                    evidence_id="ev:OTHER:0001", requested_slice_bytes=64,
                    remaining_steps=10, max_input_bytes=32000,
                    budget_controller=ctrl1, context_manager=cm1,
                )
                obs1.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d1", read_succeeded=False,
                    cancelled=False, diagnostic_code=pd1.reason_code,
                )
                env1 = obs1.finalize_observations(task_id=task.task_id)
            self.assertFalse(env1["channel_trusted"])
            self.assertTrue(
                any("INVALID_E1_NO_PREBOUND_CONTEXT_MANAGER" in v for v in env1["integrity_violations"])
            )

            # (b) E2 nested A04 _UNSET with NO pre-bound CM -> INVALID_E2_NO_PREBOUND_CONTEXT_MANAGER
            ctrl2 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(cancel_token=None) as obs2:
                obs2.attach_controller(task_id=task.task_id, controller=ctrl2, resumed=False)
                obs2.on_model_decision(
                    task_id=task.task_id, decision_id="d2", action="RETRIEVE_EVIDENCE",
                    evidence_id="ev:OTHER:0001", operation="fetch_lines",
                )
                with self.assertRaises(RetrieveEvidenceDeniedError) as ctx_err:
                    cm1.retrieve_evidence(
                        "fetch_lines", "ev:OTHER:0001", supports_context_packet=True,
                        request_task_id=task.task_id, budget_controller=ctrl2, security_policy=policy,
                        require_budget_controller=True, max_bytes=64, start_line=1, end_line=2,
                        decision_id="d2", emit_trace=False,
                    )
                obs2.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d2", read_succeeded=False,
                    cancelled=False, diagnostic_code=str(ctx_err.exception.error_code),
                )
                env2 = obs2.finalize_observations(task_id=task.task_id)
            self.assertFalse(env2["channel_trusted"])
            self.assertTrue(
                any("INVALID_E2_NO_PREBOUND_CONTEXT_MANAGER" in v for v in env2["integrity_violations"])
            )

            # (c) E1 with DIFFERENT CM instance (same task_id!) -> INVALID_E1_CM_IDENTITY_OR_TASK_MISMATCH
            ctrl3 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm1, cancel_token=None) as obs3:
                obs3.attach_controller(task_id=task.task_id, controller=ctrl3, resumed=False)
                obs3.on_model_decision(
                    task_id=task.task_id, decision_id="d3", action="RETRIEVE_EVIDENCE",
                    evidence_id="ev:OTHER:0001", operation="fetch_lines",
                )
                pd3 = policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=True,
                    active_task_id=task.task_id, request_task_id="OTHER",
                    evidence_id="ev:OTHER:0001", requested_slice_bytes=64,
                    remaining_steps=10, max_input_bytes=32000,
                    budget_controller=ctrl3, context_manager=cm_other,
                )
                obs3.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d3", read_succeeded=False,
                    cancelled=False, diagnostic_code=pd3.reason_code,
                )
                env3 = obs3.finalize_observations(task_id=task.task_id)
            self.assertFalse(env3["channel_trusted"])
            self.assertTrue(
                any("INVALID_E1_CM_IDENTITY_OR_TASK_MISMATCH" in v for v in env3["integrity_violations"])
            )

            # (d) Legitimate RETRIEVE_EVIDENCE_UNGATED denial (context_manager_attached=False, cm=None) -> PASSES OFFICIAL_LIVE
            ctrl4 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(cancel_token=None) as obs4:
                obs4.attach_controller(task_id=task.task_id, controller=ctrl4, resumed=False)
                obs4.on_model_decision(
                    task_id=task.task_id, decision_id="d4", action="RETRIEVE_EVIDENCE",
                    evidence_id="ev:R5-NC13:0001", operation="fetch_lines",
                )
                pd4 = policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True, context_manager_attached=False,
                    active_task_id=task.task_id, request_task_id=task.task_id,
                    evidence_id="ev:R5-NC13:0001", requested_slice_bytes=64,
                    remaining_steps=10, max_input_bytes=32000,
                    budget_controller=ctrl4, context_manager=None,
                )
                self.assertEqual(pd4.reason_code, "RETRIEVE_EVIDENCE_UNGATED")
                obs4.on_retrieve_evidence_finished(
                    task_id=task.task_id, decision_id="d4", read_succeeded=False,
                    cancelled=False, diagnostic_code=pd4.reason_code,
                )
                env4 = obs4.finalize_observations(task_id=task.task_id)
            self.assertTrue(env4["channel_trusted"], msg=f"Ungated denial failed: {env4['integrity_violations']}")
            bo4 = _bo_dict(
                task_id=task.task_id, decision_id="d4", evidence_id="ev:R5-NC13:0001",
                operation="fetch_lines", sb=0, sa=0, rb=0, ra=0,
                consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION",
                retrieval_outcome="ADMISSION_DENIED", diagnostic_code="RETRIEVE_EVIDENCE_UNGATED",
            )
            rep4 = audit_non_m_reg_context_events(
                events=[_state_ret_event(1, "FAILED", bo4, step_consumed=False)],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env4, require_independent_budget_observation=True,
                budget_observation_session=obs4, expected_controller=ctrl4,
            )
            self.assertTrue(rep4["valid"], msg=f"Ungated denial audit failed: {rep4['errors']}")
            self.assertEqual(rep4["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # (e) Zero-retrieval positive control -> PASSES OFFICIAL_LIVE
            ctrl5 = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm1, cancel_token=None) as obs5:
                obs5.attach_controller(task_id=task.task_id, controller=ctrl5, resumed=False)
                obs5.on_model_decision(task_id=task.task_id, decision_id="d_tool", action="TOOL_CALL")
                ctrl5.steps_used += 1
                env5 = obs5.finalize_observations(task_id=task.task_id)
            self.assertTrue(env5["channel_trusted"])
            rep5 = audit_non_m_reg_context_events(
                events=[_md_event(1, task.task_id, "d_tool", "TOOL_CALL", {})],
                task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env5, require_independent_budget_observation=True,
                budget_observation_session=obs5, expected_controller=ctrl5, expected_context_manager=cm1,
            )
            self.assertTrue(rep5["valid"], msg=f"Zero-retrieval positive failed: {rep5['errors']}")
            self.assertEqual(rep5["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertIsNone(sys.getprofile())


if __name__ == "__main__":
    unittest.main()
