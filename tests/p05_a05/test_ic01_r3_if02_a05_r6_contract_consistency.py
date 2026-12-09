"""P05-IC01-R3-IF02-A05-R6 Contract Consistency Verification Suite (IF02-R5-GPT-01 & IF02-R5-GPT-02).

Covers all R6 negative & positive controls:
  - IF02-R5-GPT-01 (NC-14): Effective A02 controller budget vs trusted TaskContract at initial attach,
    resumed segment attach (with and without CM), in-place controller mutation, actual cap exceeded,
    and post-finalize controller budget drift.
  - IF02-R5-GPT-02 (NC-15): Same-CM immutable TaskContract snapshot integrity before read, during/transient
    read drift with revert, post-finalize before official audit, Phase 2 commit-time drift, and refusal
    to let expected_context_manager retroactively ratify an inconsistent/drifted contract.
  - Positive controls: legitimate normalized budgets (int/float timeout, default L2 ceilings, L2 clamp),
    legitimate narrower constraints, same-contract non-zero controller segmentation, legal no-CM paths,
    atomic single-use replay/concurrency protection, and clean profiler/monitoring restoration.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import threading
import unittest

from omega_agent.context.manager import ContextManager
from omega_agent.context.models import TaskContract
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.policy import SecurityPolicy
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
    _state_ret_event,
    _success_trace_event,
)


class TestIC01R3IF02A05R6ContractConsistency(unittest.TestCase):
    """Comprehensive verification of R6 fixes (IF02-R5-GPT-01 / IF02-R5-GPT-02)."""

    def test_r6_01_initial_attach_controller_budget_mismatch_rejected_across_dimensions(self) -> None:
        """IF02-R5-GPT-01: Initial attach_controller rejects any controller dimension exceeding TaskContract."""
        with tempfile.TemporaryDirectory(prefix="if02_r6_init_") as td:
            root = pathlib.Path(td)
            task = _make_task("R6-INIT", root, max_steps=10)
            cm, _ = _make_cm_with_doc(task, root / "ev")
            # Tighten contract limits explicitly to test every dimension
            cm.task_contract.budget_limits["max_steps"] = 10
            cm.task_contract.budget_limits["timeout_sec"] = 60
            cm.task_contract.budget_limits["max_tokens"] = 50_000
            cm.task_contract.budget_limits["max_cost_usd"] = 0.25
            cm.task_contract.budget_limits["max_retries"] = 2
            cm.task_contract.budget_limits["max_input_bytes"] = 16_000

            bad_controllers = [
                ("max_steps", TaskBudgetController(max_steps=11, timeout_sec=60.0, max_tokens=50_000, max_cost_usd=0.25, max_retries=2, max_input_bytes=16_000)),
                ("timeout_sec", TaskBudgetController(max_steps=10, timeout_sec=90.0, max_tokens=50_000, max_cost_usd=0.25, max_retries=2, max_input_bytes=16_000)),
                ("max_tokens", TaskBudgetController(max_steps=10, timeout_sec=60.0, max_tokens=60_000, max_cost_usd=0.25, max_retries=2, max_input_bytes=16_000)),
                ("max_cost_usd", TaskBudgetController(max_steps=10, timeout_sec=60.0, max_tokens=50_000, max_cost_usd=0.30, max_retries=2, max_input_bytes=16_000)),
                ("max_retries", TaskBudgetController(max_steps=10, timeout_sec=60.0, max_tokens=50_000, max_cost_usd=0.25, max_retries=3, max_input_bytes=16_000)),
                ("effective_input_byte_cap", TaskBudgetController(max_steps=10, timeout_sec=60.0, max_tokens=50_000, max_cost_usd=0.25, max_retries=2, max_input_bytes=24_000)),
            ]
            for dim, bad_ctrl in bad_controllers:
                with self.subTest(dimension=dim):
                    obs = create_production_budget_observer(context_manager=cm, cancel_token=None)
                    with self.assertRaisesRegex(
                        RuntimeError,
                        f"OBSERVER_CONTROLLER_EFFECTIVE_BUDGET_CONTRACT_MISMATCH:.*:{dim}:",
                    ):
                        with obs:
                            obs.attach_controller(task_id=task.task_id, controller=bad_ctrl, resumed=False)
                    self.assertTrue(obs.aborted)
                    self.assertFalse(obs.active)
                    self.assertIsNone(obs.completed_session)
                    self.assertIsNone(sys.getprofile())

    def test_r6_02_nc14_resumed_controller_expansion_caught_and_no_cm_expansion_rejected(self) -> None:
        """IF02-R5-GPT-01 (NC-14): Resumed controller expanding max_steps 10->20 raises targeted guard;
        even if caught, session stays untrusted & official=False; no-CM controller expansion also rejected."""
        with tempfile.TemporaryDirectory(prefix="if02_r6_nc14_") as td:
            root = pathlib.Path(td)
            t10 = _make_task("R6-NC14", root, max_steps=10)
            t20 = _make_task("R6-NC14", root, max_steps=20)
            cm, eid = _make_cm_with_doc(t10, root / "ev")
            c1 = TaskBudgetController.from_budget(t10.budget)
            c2 = TaskBudgetController.from_budget(t20.budget)

            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=t10.task_id, controller=c1, resumed=False)
                obs.on_model_decision(
                    task_id=t10.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid, operation="fetch_lines",
                )
                c1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=t10.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=t10.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                c2.steps_used = c1.steps_used
                c2.retrieve_evidence_steps_used = c1.retrieve_evidence_steps_used
                with self.assertRaisesRegex(
                    RuntimeError,
                    "OBSERVER_CONTROLLER_EFFECTIVE_BUDGET_CONTRACT_MISMATCH:.*max_steps:ctrl=20>ceiling=10",
                ):
                    obs.attach_controller(task_id=t10.task_id, controller=c2, resumed=True)

                # Even if caller catches RuntimeError and finalizes with c1, session MUST stay untrusted!
                env = obs.finalize_observations(task_id=t10.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertIsNone(sys.getprofile())
            b1 = _bo_dict(
                task_id=t10.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, t10.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                    _success_trace_event(
                        2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256,
                        byte_length=sl1.byte_count, locator=sl1.locator,
                    ),
                ],
                task_id=t10.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=c1, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

            # Without CM bound, resumed controller still cannot expand beyond initial controller ceiling!
            c_a = TaskBudgetController.from_budget(t10.budget)
            c_b = TaskBudgetController.from_budget(t20.budget)
            with create_production_budget_observer(cancel_token=None) as obs_nocm:
                obs_nocm.attach_controller(task_id="R6-NOCM", controller=c_a, resumed=False)
                with self.assertRaisesRegex(
                    RuntimeError,
                    "OBSERVER_CONTROLLER_EFFECTIVE_BUDGET_CONTRACT_MISMATCH:.*max_steps:ctrl=20>ceiling=10",
                ):
                    obs_nocm.attach_controller(task_id="R6-NOCM", controller=c_b, resumed=True)
            self.assertIsNone(sys.getprofile())

    def test_r6_03_in_place_controller_drift_and_actual_cap_exceeded_rejected(self) -> None:
        """IF02-R5-GPT-01: Mutating c1.max_steps in-place (10->20) and exceeding 10 steps is rejected."""
        with tempfile.TemporaryDirectory(prefix="if02_r6_inplace_") as td:
            root = pathlib.Path(td)
            task = _make_task("R6-INPLACE", root, max_steps=2)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            events = []
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                # Mutate controller cap in-place from 2 -> 5 and execute 3 reads (exceeds trusted cap 2!)
                ctrl.max_steps = 5
                for i in range(1, 4):
                    dec = f"d{i}"
                    obs.on_model_decision(
                        task_id=task.task_id, decision_id=dec, action="RETRIEVE_EVIDENCE",
                        evidence_id=eid, operation="fetch_lines",
                    )
                    ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                    sl = cm.retrieve_evidence(
                        "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                        budget_controller=None, security_policy=None, require_budget_controller=False,
                        max_bytes=256, start_line=1, end_line=2, decision_id=dec, emit_trace=False,
                    )
                    obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id=dec, read_succeeded=True, cancelled=False)
                    b = _bo_dict(
                        task_id=task.task_id, decision_id=dec, evidence_id=eid, operation="fetch_lines",
                        sb=i - 1, sa=i, rb=i - 1, ra=i, consumption_attempted=True,
                        consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
                    )
                    events += [
                        _md_event(2 * i - 1, task.task_id, dec, "RETRIEVE_EVIDENCE", b),
                        _success_trace_event(
                            2 * i, b, source_sha256=sl.source_sha256, excerpt_sha256=sl.excerpt_sha256,
                            byte_length=sl.byte_count, locator=sl.locator,
                        ),
                    ]
                env = obs.finalize_observations(task_id=task.task_id)

            self.assertFalse(env["channel_trusted"])
            self.assertTrue(
                any("CONTROLLER_EFFECTIVE_BUDGET_EXCEEDS_TRUSTED_CONTRACT" in v for v in env["integrity_violations"])
            )
            self.assertTrue(
                any("CONTROLLER_USAGE_EXCEEDS_TRUSTED_CONTRACT_CAP" in v for v in env["integrity_violations"])
            )
            rep = audit_non_m_reg_context_events(
                events=events, task_id=task.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
            )
            self.assertFalse(rep["valid"])
            self.assertFalse(rep["official_real_runtime_budget_verified"])

    def test_r6_04_nc15_cm_drift_transient_revert_post_finalize_and_commit_time_rejected(self) -> None:
        """IF02-R5-GPT-02 (NC-15): Transient CM contract drift + revert before finalize, post-finalize CM/controller
        drift, Phase 2 commit-time CM drift, and retroactive expected_context_manager ratification are ALL rejected."""
        with tempfile.TemporaryDirectory(prefix="if02_r6_nc15_") as td:
            root = pathlib.Path(td)

            # (a) Transient drift during active run, reverted back to 10 before finalize -> STILL REJECTED!
            task_a = _make_task("R6-NC15-REVERT", root, max_steps=10)
            cm_a, eid_a = _make_cm_with_doc(task_a, root / "ev_a")
            ctrl_a = TaskBudgetController.from_budget(task_a.budget)
            with create_production_budget_observer(context_manager=cm_a, cancel_token=None) as obs_a:
                obs_a.attach_controller(task_id=task_a.task_id, controller=ctrl_a, resumed=False)
                obs_a.on_model_decision(
                    task_id=task_a.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE",
                    evidence_id=eid_a, operation="fetch_lines",
                )
                ctrl_a.consume_retrieve_evidence_step(requested_slice_bytes=64)
                # Mutate BEFORE read, then revert AFTER read before finalize!
                cm_a.task_contract.budget_limits["max_steps"] = 20
                sl_a = cm_a.retrieve_evidence(
                    "fetch_lines", eid_a, supports_context_packet=True, request_task_id=task_a.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                cm_a.task_contract.budget_limits["max_steps"] = 10
                obs_a.on_retrieve_evidence_finished(task_id=task_a.task_id, decision_id="d1", read_succeeded=True, cancelled=False)
                env_a = obs_a.finalize_observations(task_id=task_a.task_id)
            self.assertFalse(env_a["channel_trusted"])
            self.assertTrue(
                any("CONTEXT_MANAGER_TASK_CONTRACT_DRIFT:retrieve_evidence_call" in v for v in env_a["integrity_violations"])
            )
            ba = _bo_dict(
                task_id=task_a.task_id, decision_id="d1", evidence_id=eid_a, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep_a = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task_a.task_id, "d1", "RETRIEVE_EVIDENCE", ba),
                    _success_trace_event(2, ba, source_sha256=sl_a.source_sha256, excerpt_sha256=sl_a.excerpt_sha256, byte_length=sl_a.byte_count, locator=sl_a.locator),
                ],
                task_id=task_a.task_id, tool_outcomes=[],
                independent_budget_observations=env_a, require_independent_budget_observation=True,
                budget_observation_session=obs_a, expected_controller=ctrl_a, expected_context_manager=cm_a,
            )
            self.assertFalse(rep_a["valid"])
            self.assertFalse(rep_a["official_real_runtime_budget_verified"])

            # (b) Post-finalize CM drift right before official audit -> REJECTED!
            task_b = _make_task("R6-NC15-POSTFIN", root, max_steps=10)
            cm_b, eid_b = _make_cm_with_doc(task_b, root / "ev_b")
            ctrl_b = TaskBudgetController.from_budget(task_b.budget)
            with create_production_budget_observer(context_manager=cm_b, cancel_token=None) as obs_b:
                obs_b.attach_controller(task_id=task_b.task_id, controller=ctrl_b, resumed=False)
                obs_b.on_model_decision(task_id=task_b.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid_b, operation="fetch_lines")
                ctrl_b.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl_b = cm_b.retrieve_evidence(
                    "fetch_lines", eid_b, supports_context_packet=True, request_task_id=task_b.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs_b.on_retrieve_evidence_finished(task_id=task_b.task_id, decision_id="d1", read_succeeded=True, cancelled=False)
                env_b = obs_b.finalize_observations(task_id=task_b.task_id)
            self.assertTrue(env_b["channel_trusted"])
            # Mutate CM contract AFTER finalize, BEFORE audit!
            cm_b.task_contract.budget_limits["max_steps"] = 25
            bb = _bo_dict(
                task_id=task_b.task_id, decision_id="d1", evidence_id=eid_b, operation="fetch_lines",
                sb=0, sa=1, rb=0, ra=1, consumption_attempted=True,
                consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS",
            )
            rep_b = audit_non_m_reg_context_events(
                events=[
                    _md_event(1, task_b.task_id, "d1", "RETRIEVE_EVIDENCE", bb),
                    _success_trace_event(2, bb, source_sha256=sl_b.source_sha256, excerpt_sha256=sl_b.excerpt_sha256, byte_length=sl_b.byte_count, locator=sl_b.locator),
                ],
                task_id=task_b.task_id, tool_outcomes=[],
                independent_budget_observations=env_b, require_independent_budget_observation=True,
                budget_observation_session=obs_b, expected_controller=ctrl_b, expected_context_manager=cm_b,
            )
            self.assertFalse(rep_b["valid"])
            self.assertFalse(rep_b["official_real_runtime_budget_verified"])
            self.assertTrue(any("CF07_BUDGET_POST_FINALIZE_CM_CONTRACT_DRIFT" in e for e in rep_b["errors"]))

            # (c) Phase 2 commit-time CM drift (between reserve and commit!) -> REJECTED!
            task_c = _make_task("R6-NC15-COMMIT", root, max_steps=10)
            cm_c, eid_c = _make_cm_with_doc(task_c, root / "ev_c")
            ctrl_c = TaskBudgetController.from_budget(task_c.budget)
            with create_production_budget_observer(context_manager=cm_c, cancel_token=None) as obs_c:
                obs_c.attach_controller(task_id=task_c.task_id, controller=ctrl_c, resumed=False)
                obs_c.on_model_decision(task_id=task_c.task_id, decision_id="d1", action="TOOL_CALL")
                ctrl_c.steps_used += 1
                env_c = obs_c.finalize_observations(task_id=task_c.task_id)
            res_p1 = verify_live_observation_session(
                session_or_observer=obs_c, task_id=task_c.task_id,
                expected_controller=ctrl_c, expected_context_manager=cm_c,
                envelope=env_c, require_production_lifecycle=True,
                consume_session=True, atomic_two_phase=True,
            )
            self.assertTrue(res_p1["valid"])
            rtok = res_p1["meta"]["reservation_token"]
            # Mutate CM right before Phase 2 commit!
            cm_c.task_contract.budget_limits["max_steps"] = 99
            res_p2 = commit_live_observation_session_consumption(
                session_or_observer=obs_c, reservation_token=rtok, audit_succeeded=True,
                expected_controller=ctrl_c, expected_context_manager=cm_c,
            )
            self.assertFalse(res_p2["official_consumption_granted"])
            self.assertTrue(any("CF07_BUDGET_POST_FINALIZE_CM_CONTRACT_DRIFT:commit_time" in e for e in res_p2["errors"]))

            # (d) Unbound observer cannot be retroactively ratified by expected_context_manager when controller > CM contract!
            task_d5 = _make_task("R6-RETRO", root, max_steps=5)
            task_d20 = _make_task("R6-RETRO", root, max_steps=20)
            cm_d5, eid_d5 = _make_cm_with_doc(task_d5, root / "ev_d")
            ctrl_d20 = TaskBudgetController.from_budget(task_d20.budget)
            with create_production_budget_observer(cancel_token=None) as obs_d:
                obs_d.attach_controller(task_id=task_d5.task_id, controller=ctrl_d20, resumed=False)
                obs_d.on_model_decision(task_id=task_d5.task_id, decision_id="d1", action="TOOL_CALL")
                ctrl_d20.steps_used += 1
                env_d = obs_d.finalize_observations(task_id=task_d5.task_id)
            rep_d = audit_non_m_reg_context_events(
                events=[_md_event(1, task_d5.task_id, "d1", "TOOL_CALL", {})],
                task_id=task_d5.task_id, tool_outcomes=[],
                independent_budget_observations=env_d, require_independent_budget_observation=True,
                budget_observation_session=obs_d, expected_controller=ctrl_d20, expected_context_manager=cm_d5,
            )
            self.assertFalse(rep_d["valid"])
            self.assertFalse(rep_d["official_real_runtime_budget_verified"])
            self.assertTrue(any("CF07_BUDGET_CONTROLLER_EXCEEDS_EXPECTED_CM_CONTRACT" in e for e in rep_d["errors"]))

    def test_r6_05_legitimate_normalized_budgets_narrower_constraints_and_nonzero_segment_pass(self) -> None:
        """Positive Controls: Normalized int/float/default/L2-clamped budgets, legitimate narrower constraints,
        and non-zero same-contract controller segmentation ALL PASS OFFICIAL_LIVE."""
        with tempfile.TemporaryDirectory(prefix="if02_r6_pos_") as td:
            root = pathlib.Path(td)
            # Default TaskContract omits max_tokens/max_cost_usd & uses int timeout_sec=600 clamped to L2 300.0
            tc = TaskContract(
                task_id="R6-NORM-POS",
                title="Normalized Budget Positive",
                goal="Verify normalized limits & narrower constraints pass",
                risk_tier="R0_READONLY",
                sandbox_mount_mode="READ_ONLY",
                constraints=(),
                allowed_tools=("read_file",),
                budget_limits={
                    "max_steps": 10,
                    "timeout_sec": 600,  # int > L2 300.0 -> effective 300.0
                    "max_retries": 3,
                    "l2_max_tokens": 100_000,
                    "l2_max_cost_usd": 0.50,
                    "l2_max_timeout_sec": 300.0,
                },
            )
            cm = ContextManager(tc, root / "ev")
            rec, _ = cm.evidence_store.put_raw(
                step=1, call_id="c1", tool_name="read_file", source_ref="doc.txt", payload="line1\nline2\n"
            )
            eid = rec.evidence_id

            # Segment 1: controller has float timeout_sec=300.0 and legitimately narrower tokens/cost/retries/bytes
            c1 = TaskBudgetController(
                max_steps=10, timeout_sec=300.0, max_tokens=50_000, max_cost_usd=0.25,
                max_retries=2, max_input_bytes=16_000, steps_used=2, retrieve_evidence_steps_used=1,
            )
            # Segment 2: resumed controller with non-zero monotonic baseline & equal-or-narrower max_steps=8
            c2 = TaskBudgetController(
                max_steps=8, timeout_sec=120.0, max_tokens=40_000, max_cost_usd=0.20,
                max_retries=1, max_input_bytes=16_000, steps_used=3, retrieve_evidence_steps_used=2,
            )

            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=tc.task_id, controller=c1, resumed=False)
                obs.on_model_decision(task_id=tc.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                c1.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl1 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=tc.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=tc.task_id, decision_id="d1", read_succeeded=True, cancelled=False)

                obs.attach_controller(task_id=tc.task_id, controller=c2, resumed=True)
                obs.bind_context_manager(context_manager=cm, resumed=True)
                obs.on_model_decision(task_id=tc.task_id, decision_id="d2", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                c2.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl2 = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=tc.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d2", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=tc.task_id, decision_id="d2", read_succeeded=True, cancelled=False)
                env = obs.finalize_observations(task_id=tc.task_id)

            self.assertTrue(env["channel_trusted"], msg=f"Normalized positive violations: {env['integrity_violations']}")
            b1 = _bo_dict(task_id=tc.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines", sb=2, sa=3, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            b2 = _bo_dict(task_id=tc.task_id, decision_id="d2", evidence_id=eid, operation="fetch_lines", sb=3, sa=4, rb=2, ra=3, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            events = [
                _md_event(1, tc.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                _success_trace_event(2, b1, source_sha256=sl1.source_sha256, excerpt_sha256=sl1.excerpt_sha256, byte_length=sl1.byte_count, locator=sl1.locator),
                _md_event(3, tc.task_id, "d2", "RETRIEVE_EVIDENCE", b2),
                _success_trace_event(4, b2, source_sha256=sl2.source_sha256, excerpt_sha256=sl2.excerpt_sha256, byte_length=sl2.byte_count, locator=sl2.locator),
            ]
            rep = audit_non_m_reg_context_events(
                events=events, task_id=tc.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=c2, expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"Normalized positive audit failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)

            # Replay on same consumed session MUST fail!
            rep_replay = audit_non_m_reg_context_events(
                events=events, task_id=tc.task_id, tool_outcomes=[],
                independent_budget_observations=env, require_independent_budget_observation=True,
                budget_observation_session=obs, expected_controller=c2, expected_context_manager=cm,
            )
            self.assertFalse(rep_replay["valid"])
            self.assertFalse(rep_replay["official_real_runtime_budget_verified"])
            self.assertTrue(any("CF07_BUDGET_OBSERVATION_SESSION_REUSED" in e for e in rep_replay["errors"]))

    def test_r6_06_concurrent_official_audit_allows_at_most_one_winner(self) -> None:
        """Concurrency control: Two threads competing to consume one valid R6 session yield exactly 1 OFFICIAL_LIVE."""
        with tempfile.TemporaryDirectory(prefix="if02_r6_conc_") as td:
            root = pathlib.Path(td)
            task = _make_task("R6-CONC", root, max_steps=10)
            cm, eid = _make_cm_with_doc(task, root / "ev")
            ctrl = TaskBudgetController.from_budget(task.budget)
            with create_production_budget_observer(context_manager=cm, cancel_token=None) as obs:
                obs.attach_controller(task_id=task.task_id, controller=ctrl, resumed=False)
                obs.on_model_decision(task_id=task.task_id, decision_id="d1", action="RETRIEVE_EVIDENCE", evidence_id=eid, operation="fetch_lines")
                ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
                sl = cm.retrieve_evidence(
                    "fetch_lines", eid, supports_context_packet=True, request_task_id=task.task_id,
                    budget_controller=None, security_policy=None, require_budget_controller=False,
                    max_bytes=256, start_line=1, end_line=2, decision_id="d1", emit_trace=False,
                )
                obs.on_retrieve_evidence_finished(task_id=task.task_id, decision_id="d1", read_succeeded=True, cancelled=False)
                env = obs.finalize_observations(task_id=task.task_id)

            b1 = _bo_dict(task_id=task.task_id, decision_id="d1", evidence_id=eid, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS")
            events = [
                _md_event(1, task.task_id, "d1", "RETRIEVE_EVIDENCE", b1),
                _success_trace_event(2, b1, source_sha256=sl.source_sha256, excerpt_sha256=sl.excerpt_sha256, byte_length=sl.byte_count, locator=sl.locator),
            ]
            barrier = threading.Barrier(2)
            results: list[dict] = []

            def worker() -> None:
                barrier.wait()
                r = audit_non_m_reg_context_events(
                    events=events, task_id=task.task_id, tool_outcomes=[],
                    independent_budget_observations=env, require_independent_budget_observation=True,
                    budget_observation_session=obs, expected_controller=ctrl, expected_context_manager=cm,
                )
                results.append(r)

            t1 = threading.Thread(target=worker)
            t2 = threading.Thread(target=worker)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            winners = [r for r in results if r.get("official_real_runtime_budget_verified")]
            self.assertEqual(len(winners), 1)
            self.assertEqual(len([r for r in results if not r["valid"]]), 1)


if __name__ == "__main__":
    unittest.main()
