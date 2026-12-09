"""P05-IC01-R3-A05 Tests: Production Observer ABI (R2-GPT-01), A05-Owned Live Session Proof &
Three-Tier Verification (R2-GPT-02), All 16 Mandatory Counterexamples, & Read-Only G-R3 A01 Wiring.

Covers all 16 mandatory Section 7 scenarios plus read-only real G-R3 A01/A02/A04 compatibility:
  1. Exact 4-method keyword-only ABI matching A01 IndependentBudgetObserverProtocol verbatim.
  2. Real A05 production observer instance passes REAL A01 `_validate_required_methods` & Protocol check.
  3. Bare dict (empty observations + zero initial/final counters) REJECTED for OFFICIAL_LIVE.
  4. Fully forged dict (all plausible provenance/channel/id/trusted/counter fields) REJECTED for OFFICIAL_LIVE.
  5. Missing / unfinalized / aborted / forged observation session REJECTED for OFFICIAL_LIVE.
  6. Idle bound controller while shadow controller is called REJECTED.
  7. Different controller object (`is` identity) & cross-task session/record REJECTED.
  8. Expired & reused/replayed observation session REJECTED.
  9. TEST_ONLY probe & legacy direct observe() masquerading as production proof REJECTED for OFFICIAL_LIVE.
 10. Hidden, missing, duplicate, and extra decisions REJECTED.
 11. Genuine no-retrieval vs hidden-retrieval pair cleanly distinguished.
 12. All 4 real retrieval phases (SUCCESS, POST_CONSUMPTION_READ_FAILURE, ADMISSION_DENIED, UNCONSUMED).
 13. Pre-consumption & post-consumption cancellation through production 4-method ABI.
 14. Non-zero WAL recovery baseline, spanning crash->resume segments, & multiple consumptions.
 15. Exception/cancellation abort, incompatible existing profiler fail-closed, & profiler cleanup/restoration.
 16. Uncovered worker thread & bypassed/incomplete call chain -> fail-closed BLOCKED.
 17. Read-only real G-R3 A01 Runtime live compatibility check (WSL2 Linux POSIX).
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

try:
    from ._helpers import build_clean_task_artifacts
except ImportError:
    from _helpers import build_clean_task_artifacts

from omega_agent.verification import (
    BUDGET_STATUS_BLOCKED_OBSERVATION_BOUNDARY,
    BUDGET_STATUS_OFFICIAL_LIVE_VERIFIED,
    BUDGET_STATUS_OFFICIAL_NO_RETRIEVAL_CONFIRMED,
    BUDGET_STATUS_SCOPED_OFFLINE_NO_RETRIEVAL,
    BUDGET_STATUS_SCOPED_OFFLINE_RECONCILED,
    Budget,
    CompletedBudgetObservationSession,
    IN_PROCESS_OBSERVER_THREAT_MODEL,
    IndependentAuditor,
    IndependentBudgetControllerObserver,
    RiskTier,
    TaskSpec,
    VERIFICATION_TIER_OFFICIAL_LIVE,
    VERIFICATION_TIER_SCOPED_OFFLINE,
    VERIFICATION_TIER_STRUCTURAL,
    audit_non_m_reg_context_events,
    create_production_budget_observer,
    invalidate_observation_session,
)

IS_POSIX = sys.platform != "win32" and os.name == "posix"

try:
    from omega_agent.runtime.engine import _validate_required_methods as a01_validate_required_methods
    from omega_agent.runtime.exceptions import MissingDependencyError as A01MissingDependencyError
    from omega_agent.runtime.protocols import IndependentBudgetObserverProtocol as A01BudgetObserverProtocol
    from omega_agent.security.budget import TaskBudgetController as RealA02TaskBudgetController
    from omega_agent.contracts import Budget as A01Budget

    HAS_REAL_A01_A02 = True
except Exception:
    HAS_REAL_A01_A02 = False


class _StdlibBudgetController:
    """Pure-stdlib budget controller mirroring A02 TaskBudgetController counter contract for standalone runs."""

    def __init__(self, *, max_steps: int = 10, steps_used: int = 0, retrieve_evidence_steps_used: int = 0) -> None:
        self.max_steps = max_steps
        self.steps_used = steps_used
        self.retrieve_evidence_steps_used = retrieve_evidence_steps_used

    def consume_retrieve_evidence_step(
        self,
        *,
        requested_slice_bytes: int = 128,
        pricing: Any | None = None,
        max_input_bytes: int | None = None,
        cancel_token: Any | None = None,
    ) -> int:
        del requested_slice_bytes, pricing, max_input_bytes, cancel_token
        if self.steps_used >= self.max_steps:
            raise RuntimeError("MAX_STEPS_EXCEEDED")
        self.steps_used += 1
        self.retrieve_evidence_steps_used += 1
        return 32_000

    def consume_ordinary_step(self) -> None:
        if self.steps_used >= self.max_steps:
            raise RuntimeError("MAX_STEPS_EXCEEDED")
        self.steps_used += 1


def _make_controller(
    *,
    max_steps: int = 10,
    steps_used: int = 0,
    retrieve_evidence_steps_used: int = 0,
    prior_elapsed_sec: float = 0.0,
    started_epoch_sec: float | None = None,
) -> Any:
    if HAS_REAL_A01_A02:
        return RealA02TaskBudgetController.from_budget(
            A01Budget(max_steps=max_steps, max_retries=1, max_tokens=50_000, max_cost_usd=0.25, timeout_sec=60.0),
            steps_used=steps_used,
            retrieve_evidence_steps_used=retrieve_evidence_steps_used,
            prior_elapsed_sec=prior_elapsed_sec,
            started_epoch_sec=started_epoch_sec,
        )
    return _StdlibBudgetController(
        max_steps=max_steps,
        steps_used=steps_used,
        retrieve_evidence_steps_used=retrieve_evidence_steps_used,
    )


def _bo(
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
    controller_class: str = "omega_agent.security.budget.TaskBudgetController",
) -> dict[str, Any]:
    return {
        "task_id": task_id,
        "decision_id": decision_id,
        "evidence_id": evidence_id,
        "operation": operation,
        "controller_class": controller_class,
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


def _ev_success(seq: int, bo: dict[str, Any]) -> dict[str, Any]:
    return {
        "seq": seq,
        "task_id": bo["task_id"],
        "event_type": "evidence_retrieval",
        "data": {
            "task_id": bo["task_id"],
            "decision_id": bo["decision_id"],
            "evidence_id": bo["evidence_id"],
            "operation": bo["operation"],
            "locator": "lines:1-4",
            "source_sha256": hashlib.sha256(b"r3_source_doc").hexdigest(),
            "excerpt_sha256": hashlib.sha256(f"r3_ex:{seq}".encode("utf-8")).hexdigest(),
            "source_byte_length": 2048,
            "byte_length": 96,
            "effective_hard_cap_bytes": 32000,
            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
            "step_consumed": True,
            "untrusted_data_tagged": True,
            "counts_toward_m_reg": False,
            "forged_external_tool_outcome": False,
            "budget_observation": bo,
        },
    }


def _ev_state_ret(seq: int, state: str, bo: dict[str, Any], *, step_consumed: bool) -> dict[str, Any]:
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


def _ev_md(seq: int, task_id: str, decision_id: str, action: str, bo: dict[str, Any] | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {"action": action, "decision_id": decision_id}
    if bo is not None:
        d["budget_observation"] = dict(bo)
    return {"seq": seq, "task_id": task_id, "event_type": "model_decision", "data": d}


class TestIC01R3ObserverABIAndOfficialLive(unittest.TestCase):
    def tearDown(self) -> None:
        # Ensure every test leaves sys.getprofile() completely clean
        self.assertIsNone(sys.getprofile(), "sys.setprofile hook leaked after test!")

    # =========================================================================
    # Counterexamples 1 & 2: Exact 4-Method Production ABI + Real A01 Validation
    # =========================================================================

    def test_c01_c02_production_observer_exact_abi_and_real_a01_dependency_validation(self) -> None:
        """CE #1 & #2: Production A05 observer matches exact 4 keyword-only ABI methods & passes REAL A01 validator."""
        prod_obs = create_production_budget_observer()
        zero_arg_obs = IndependentBudgetControllerObserver()
        ctrl = _make_controller(max_steps=5)
        prebound_obs = IndependentBudgetControllerObserver(task_id="T-ABI", controller=ctrl)

        expected_sigs: dict[str, tuple[tuple[str, Any], ...]] = {
            "attach_controller": (
                ("task_id", inspect.Parameter.empty),
                ("controller", inspect.Parameter.empty),
                ("resumed", False),
            ),
            "on_model_decision": (
                ("task_id", inspect.Parameter.empty),
                ("decision_id", inspect.Parameter.empty),
                ("action", inspect.Parameter.empty),
                ("evidence_id", None),
                ("operation", None),
            ),
            "on_retrieve_evidence_finished": (
                ("task_id", inspect.Parameter.empty),
                ("decision_id", inspect.Parameter.empty),
                ("read_succeeded", inspect.Parameter.empty),
                ("cancelled", False),
                ("diagnostic_code", None),
            ),
            "finalize_observations": (("task_id", inspect.Parameter.empty),),
        }

        for obs in (prod_obs, zero_arg_obs, prebound_obs):
            self.assertFalse(obs.is_test_only_probe)
            for method_name, expected_params in expected_sigs.items():
                fn = getattr(obs, method_name, None)
                self.assertTrue(callable(fn), f"Missing callable {method_name}")
                sig = inspect.signature(fn)
                params = list(sig.parameters.values())
                self.assertEqual(len(params), len(expected_params), f"Param count mismatch on {method_name}")
                for p, (exp_name, exp_def) in zip(params, expected_params):
                    self.assertEqual(p.kind, inspect.Parameter.KEYWORD_ONLY, f"{method_name}.{p.name} must be keyword-only")
                    self.assertEqual(p.name, exp_name)
                    self.assertEqual(p.default, exp_def)

        if HAS_REAL_A01_A02:
            # Real A01 dependency validation & runtime_checkable Protocol check against REAL A05 production object!
            for obs in (prod_obs, zero_arg_obs, prebound_obs):
                self.assertIsInstance(obs, A01BudgetObserverProtocol)
                a01_validate_required_methods(
                    obs,
                    "budget_observer",
                    ("attach_controller", "on_model_decision", "on_retrieve_evidence_finished", "finalize_observations"),
                )
            # Negative control (CE #1): an object missing the 4 ABI methods MUST fail real A01 validation with MissingDependencyError
            class _LegacyMissingABIObserver:
                def observe(self) -> None:
                    pass

            with self.assertRaises(A01MissingDependencyError) as cm:
                a01_validate_required_methods(
                    _LegacyMissingABIObserver(),
                    "budget_observer",
                    ("attach_controller", "on_model_decision", "on_retrieve_evidence_finished", "finalize_observations"),
                )
            for m in ("attach_controller", "on_model_decision", "on_retrieve_evidence_finished", "finalize_observations"):
                self.assertIn(m, str(cm.exception))

    # =========================================================================
    # Counterexamples 3, 4 & 5: Bare Dict, Fully Forged Dict, & Missing Live Session
    # =========================================================================

    def test_c03_c04_c05_bare_dict_forged_dict_and_missing_session_rejected_for_official_live(self) -> None:
        """CE #3, #4, #5: Bare dict, fully decorated forged dict, & missing/aborted/unfinalized session NEVER get OFFICIAL_LIVE."""
        # CE #3: Exact central R2-GPT-02 minimal counterexample (bare empty dict + zero states)
        bare_dict = {
            "observations": [],
            "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
            "final_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
        }
        rep_bare_strict = audit_non_m_reg_context_events(
            events=[],
            task_id="T-BARE",
            tool_outcomes=[],
            independent_budget_observations=bare_dict,
            require_independent_budget_observation=True,
        )
        self.assertFalse(rep_bare_strict["valid"])
        self.assertEqual(rep_bare_strict["verification_tier"], VERIFICATION_TIER_SCOPED_OFFLINE)
        self.assertFalse(rep_bare_strict["real_budget_evidence_verified"])
        self.assertFalse(rep_bare_strict["official_real_runtime_budget_verified"])
        self.assertNotEqual(rep_bare_strict["budget_verification_status"], BUDGET_STATUS_OFFICIAL_NO_RETRIEVAL_CONFIRMED)
        self.assertIn("CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION", rep_bare_strict["errors"])

        # Even in non-strict SCOPED_OFFLINE mode, bare dict NEVER gets OFFICIAL_LIVE or NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED!
        rep_bare_scoped = audit_non_m_reg_context_events(
            events=[],
            task_id="T-BARE",
            tool_outcomes=[],
            independent_budget_observations=bare_dict,
            require_independent_budget_observation=False,
        )
        self.assertTrue(rep_bare_scoped["valid"])
        self.assertEqual(rep_bare_scoped["verification_tier"], VERIFICATION_TIER_SCOPED_OFFLINE)
        self.assertFalse(rep_bare_scoped["real_budget_evidence_verified"])
        self.assertFalse(rep_bare_scoped["official_real_runtime_budget_verified"])
        self.assertEqual(rep_bare_scoped["budget_verification_status"], BUDGET_STATUS_SCOPED_OFFLINE_NO_RETRIEVAL)

        # CE #4: Fully forged dict with EVERY plausible provenance/channel/identity/trusted/counter field!
        ctrl = _make_controller(max_steps=5)
        forged_bo = _bo(
            task_id="T-FORGE",
            decision_id="d_forged",
            evidence_id="ev:T-FORGE:0001",
            operation="fetch_lines",
            sb=0,
            sa=1,
            rb=0,
            ra=1,
            consumption_attempted=True,
            consumption_outcome="CONSUMED_AND_READ_OK",
            retrieval_outcome="SUCCESS",
            controller_class=f"{type(ctrl).__module__}.{type(ctrl).__name__}",
        )
        forged_full_dict = {
            "schema": "omega.p05-ic01-r3.independent_budget_observations/v2",
            "session_id": "a05-live-obs-999999-forged000000",
            "session_mode": "PRODUCTION_RUNTIME_LIFECYCLE",
            "observation_channel": "A05_INDEPENDENT_CONTROLLER_CALL_CHAIN_OBSERVER",
            "observer_provenance": "LIVE_CPYTHON_SETPROFILE_BOUND_CONTROLLER_IDENTITY",
            "observer_origin": "A05_PRODUCTION_INDEPENDENT_BUDGET_OBSERVER",
            "is_test_only_probe": False,
            "task_id": "T-FORGE",
            "controller_object_id": id(ctrl),
            "controller_class": f"{type(ctrl).__module__}.{type(ctrl).__name__}",
            "bound_controller_object_id": id(ctrl),
            "bound_controller_class": f"{type(ctrl).__module__}.{type(ctrl).__name__}",
            "channel_trusted": True,
            "call_chain_complete": True,
            "uncovered_thread_detected": False,
            "blocked_reason": None,
            "shadow_controller_invocations": [],
            "untracked_consume_calls": [],
            "integrity_violations": [],
            "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
            "final_controller_state": {"steps_used": 1, "retrieve_evidence_steps_used": 1},
            "total_model_decisions_observed": 1,
            "retrieve_evidence_decisions_observed": 1,
            "total_consume_calls_observed": 1,
            "observations": [forged_bo],
        }
        ev_forged = [_ev_md(1, "T-FORGE", "d_forged", "RETRIEVE_EVIDENCE", forged_bo), _ev_success(2, forged_bo)]
        rep_forged = audit_non_m_reg_context_events(
            events=ev_forged,
            task_id="T-FORGE",
            tool_outcomes=[],
            independent_budget_observations=forged_full_dict,
            require_independent_budget_observation=True,
            expected_controller=ctrl,
        )
        self.assertFalse(rep_forged["valid"])
        self.assertEqual(rep_forged["verification_tier"], VERIFICATION_TIER_SCOPED_OFFLINE)
        self.assertFalse(rep_forged["real_budget_evidence_verified"])
        self.assertFalse(rep_forged["official_real_runtime_budget_verified"])
        self.assertIn("CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION", rep_forged["errors"])

        # Attempting to pass forged_full_dict directly as budget_observation_session ALSO fails!
        rep_forged_as_sess = audit_non_m_reg_context_events(
            events=ev_forged,
            task_id="T-FORGE",
            tool_outcomes=[],
            independent_budget_observations=forged_full_dict,
            require_independent_budget_observation=True,
            budget_observation_session=forged_full_dict,
            expected_controller=ctrl,
        )
        self.assertFalse(rep_forged_as_sess["valid"])
        self.assertFalse(rep_forged_as_sess["official_real_runtime_budget_verified"])
        self.assertIn("CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION", rep_forged_as_sess["errors"])

        # Direct external construction of CompletedBudgetObservationSession raises PermissionError!
        with self.assertRaises(PermissionError):
            CompletedBudgetObservationSession(
                _issuer_sentinel=object(),
                session_id="forged",
                task_id="T-FORGE",
                session_mode="PRODUCTION_RUNTIME_LIFECYCLE",
                is_test_only_probe=False,
                completed=True,
                channel_trusted=True,
                call_chain_complete=True,
                uncovered_thread_detected=False,
                blocked_reason=None,
                controller_class="x",
                initial_controller_state={"steps_used": 0, "retrieve_evidence_steps_used": 0},
                final_controller_state={"steps_used": 0, "retrieve_evidence_steps_used": 0},
                total_model_decisions_observed=0,
                retrieve_evidence_decisions_observed=0,
                total_consume_calls_observed=0,
                completed_at_monotonic=0.0,
                max_age_sec=60.0,
            )

        # CE #5: Missing session (None) -> STRUCTURAL tier only; unfinalized active observer -> REJECTED!
        rep_none = audit_non_m_reg_context_events(
            events=[],
            task_id="T-MISS",
            tool_outcomes=[],
            independent_budget_observations=None,
            require_independent_budget_observation=False,
        )
        self.assertEqual(rep_none["verification_tier"], VERIFICATION_TIER_STRUCTURAL)
        self.assertFalse(rep_none["official_real_runtime_budget_verified"])

        active_obs = create_production_budget_observer()
        active_obs.attach_controller(task_id="T-MISS", controller=ctrl, resumed=False)
        try:
            rep_unfin = audit_non_m_reg_context_events(
                events=[],
                task_id="T-MISS",
                tool_outcomes=[],
                require_independent_budget_observation=True,
                budget_observation_session=active_obs,
                expected_controller=ctrl,
            )
            self.assertFalse(rep_unfin["valid"])
            self.assertFalse(rep_unfin["official_real_runtime_budget_verified"])
            self.assertIn("CF07_BUDGET_OBSERVATION_SESSION_NOT_FINALIZED", rep_unfin["errors"])
        finally:
            active_obs.abort_observation(reason="TEST_CLEANUP")

        # Aborted observer -> REJECTED!
        rep_aborted = audit_non_m_reg_context_events(
            events=[],
            task_id="T-MISS",
            tool_outcomes=[],
            require_independent_budget_observation=True,
            budget_observation_session=active_obs,
            expected_controller=ctrl,
        )
        self.assertFalse(rep_aborted["valid"])
        self.assertIn("CF07_BUDGET_OBSERVATION_SESSION_ABORTED", rep_aborted["errors"])

    # =========================================================================
    # Counterexamples 6, 7 & 8: Shadow Controller, Wrong Identity/Cross-Task, Expired/Reused Session
    # =========================================================================

    def test_c06_c07_c08_shadow_controller_wrong_identity_cross_task_expired_and_reused_session(self) -> None:
        """CE #6, #7, #8: Idle bound vs shadow controller, wrong object identity, cross-task, expired & reused session."""
        # CE #6: Bound controller held idle while shadow controller is invoked
        bound_ctrl = _make_controller(max_steps=5)
        shadow_ctrl = _make_controller(max_steps=5)
        obs_sh = create_production_budget_observer()
        obs_sh.attach_controller(task_id="T-SH6", controller=bound_ctrl, resumed=False)
        obs_sh.on_model_decision(
            task_id="T-SH6", decision_id="d_sh6", action="RETRIEVE_EVIDENCE", evidence_id="ev:T-SH6:0001", operation="fetch_lines"
        )
        shadow_ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
        obs_sh.on_retrieve_evidence_finished(task_id="T-SH6", decision_id="d_sh6", read_succeeded=True)
        env_sh = obs_sh.finalize_observations(task_id="T-SH6")

        self.assertFalse(env_sh["channel_trusted"])
        self.assertEqual(len(env_sh["shadow_controller_invocations"]), 1)
        self.assertEqual(bound_ctrl.retrieve_evidence_steps_used, 0)
        self.assertEqual(shadow_ctrl.retrieve_evidence_steps_used, 1)

        bo_sh = _bo(
            task_id="T-SH6", decision_id="d_sh6", evidence_id="ev:T-SH6:0001", operation="fetch_lines",
            sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK",
            retrieval_outcome="SUCCESS",
        )
        rep_sh = audit_non_m_reg_context_events(
            events=[_ev_md(1, "T-SH6", "d_sh6", "RETRIEVE_EVIDENCE", bo_sh), _ev_success(2, bo_sh)],
            task_id="T-SH6",
            tool_outcomes=[],
            independent_budget_observations=env_sh,
            require_independent_budget_observation=True,
            budget_observation_session=obs_sh,
            expected_controller=bound_ctrl,
        )
        self.assertFalse(rep_sh["valid"])
        self.assertFalse(rep_sh["official_real_runtime_budget_verified"])
        self.assertTrue(any("CF07_BUDGET_SHADOW_CONTROLLER_INVOKED" in e for e in rep_sh["errors"]))

        # CE #7a: Different controller object (`expected_controller is not bound_controller`) even with identical counters!
        ctrl_a = _make_controller(max_steps=5)
        ctrl_b = _make_controller(max_steps=5)
        obs_id = create_production_budget_observer()
        obs_id.attach_controller(task_id="T-ID7", controller=ctrl_a, resumed=False)
        obs_id.on_model_decision(task_id="T-ID7", decision_id="d_id7", action="FINISH")
        ctrl_a.steps_used += 1
        ctrl_b.steps_used += 1  # Identical counter values, DIFFERENT Python object!
        env_id = obs_id.finalize_observations(task_id="T-ID7")
        ev_id = [_ev_md(1, "T-ID7", "d_id7", "FINISH")]

        rep_wrong_obj = audit_non_m_reg_context_events(
            events=ev_id,
            task_id="T-ID7",
            tool_outcomes=[],
            independent_budget_observations=env_id,
            require_independent_budget_observation=True,
            budget_observation_session=obs_id,
            expected_controller=ctrl_b,
            consume_observation_session=False,
        )
        self.assertFalse(rep_wrong_obj["valid"])
        self.assertFalse(rep_wrong_obj["official_real_runtime_budget_verified"])
        self.assertTrue(any("CF07_BUDGET_CONTROLLER_OBJECT_IDENTITY_MISMATCH" in e for e in rep_wrong_obj["errors"]))

        # CE #7b: Cross-task session used to audit a different task_id -> REJECTED!
        rep_xtask = audit_non_m_reg_context_events(
            events=[_ev_md(1, "T-OTHER", "d_id7", "FINISH")],
            task_id="T-OTHER",
            tool_outcomes=[],
            independent_budget_observations=env_id,
            require_independent_budget_observation=True,
            budget_observation_session=obs_id,
            expected_controller=ctrl_a,
            consume_observation_session=False,
        )
        self.assertFalse(rep_xtask["valid"])
        self.assertTrue(any("CF07_BUDGET_OBSERVATION_SESSION_TASK_MISMATCH" in e for e in rep_xtask["errors"]))

        # CE #8a: First genuine audit with correct task & bound controller PASSES OFFICIAL_LIVE and consumes session!
        rep_first = audit_non_m_reg_context_events(
            events=ev_id,
            task_id="T-ID7",
            tool_outcomes=[],
            independent_budget_observations=env_id,
            require_independent_budget_observation=True,
            budget_observation_session=obs_id,
            expected_controller=ctrl_a,
        )
        self.assertTrue(rep_first["valid"], msg=f"First genuine audit failed: {rep_first['errors']}")
        self.assertEqual(rep_first["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
        self.assertTrue(rep_first["official_real_runtime_budget_verified"])
        self.assertEqual(rep_first["budget_verification_status"], BUDGET_STATUS_OFFICIAL_NO_RETRIEVAL_CONFIRMED)

        # CE #8b: Reusing/replaying the EXACT SAME completed session a 2nd time -> REJECTED!
        rep_replay = audit_non_m_reg_context_events(
            events=ev_id,
            task_id="T-ID7",
            tool_outcomes=[],
            independent_budget_observations=env_id,
            require_independent_budget_observation=True,
            budget_observation_session=obs_id,
            expected_controller=ctrl_a,
        )
        self.assertFalse(rep_replay["valid"])
        self.assertFalse(rep_replay["official_real_runtime_budget_verified"])
        self.assertTrue(any("CF07_BUDGET_OBSERVATION_SESSION_REUSED" in e for e in rep_replay["errors"]))

        # CE #8c: Expired session (time past max_age_sec AND explicit invalidate_observation_session) -> REJECTED!
        ctrl_exp = _make_controller(max_steps=5)
        obs_exp = create_production_budget_observer(session_max_age_sec=10.0)
        obs_exp.attach_controller(task_id="T-EXP", controller=ctrl_exp, resumed=False)
        obs_exp.on_model_decision(task_id="T-EXP", decision_id="d_exp", action="FINISH")
        ctrl_exp.steps_used += 1
        env_exp = obs_exp.finalize_observations(task_id="T-EXP")
        sess_exp = obs_exp.completed_session
        assert sess_exp is not None
        rep_expired = audit_non_m_reg_context_events(
            events=[_ev_md(1, "T-EXP", "d_exp", "FINISH")],
            task_id="T-EXP",
            tool_outcomes=[],
            independent_budget_observations=env_exp,
            require_independent_budget_observation=True,
            budget_observation_session=sess_exp,
            expected_controller=ctrl_exp,
            session_now_monotonic=sess_exp.completed_at_monotonic + 15.0,
        )
        self.assertFalse(rep_expired["valid"])
        self.assertTrue(any("CF07_BUDGET_OBSERVATION_SESSION_EXPIRED" in e for e in rep_expired["errors"]))

        ctrl_inv = _make_controller(max_steps=5)
        obs_inv = create_production_budget_observer()
        obs_inv.attach_controller(task_id="T-INV", controller=ctrl_inv, resumed=False)
        obs_inv.on_model_decision(task_id="T-INV", decision_id="d_inv", action="FINISH")
        ctrl_inv.steps_used += 1
        env_inv = obs_inv.finalize_observations(task_id="T-INV")
        self.assertTrue(invalidate_observation_session(obs_inv))
        rep_inv = audit_non_m_reg_context_events(
            events=[_ev_md(1, "T-INV", "d_inv", "FINISH")],
            task_id="T-INV",
            tool_outcomes=[],
            independent_budget_observations=env_inv,
            require_independent_budget_observation=True,
            budget_observation_session=obs_inv,
            expected_controller=ctrl_inv,
        )
        self.assertFalse(rep_inv["valid"])
        self.assertTrue(any("CF07_BUDGET_OBSERVATION_SESSION_EXPIRED" in e for e in rep_inv["errors"]))

    # =========================================================================
    # Counterexample 9: TEST_ONLY & Direct observe() Masquerading as Production Proof
    # =========================================================================

    def test_c09_test_only_and_direct_observe_rejected_for_official_live(self) -> None:
        """CE #9: TEST_ONLY observer probe & legacy direct observe() CANNOT obtain OFFICIAL_LIVE."""
        ctrl_t = _make_controller(max_steps=5)
        obs_test_only = IndependentBudgetControllerObserver(is_test_only_probe=True)
        obs_test_only.attach_controller(task_id="T-TO9", controller=ctrl_t, resumed=False)
        obs_test_only.on_model_decision(task_id="T-TO9", decision_id="d_to9", action="FINISH")
        ctrl_t.steps_used += 1
        env_to = obs_test_only.finalize_observations(task_id="T-TO9")

        rep_to = audit_non_m_reg_context_events(
            events=[_ev_md(1, "T-TO9", "d_to9", "FINISH")],
            task_id="T-TO9",
            tool_outcomes=[],
            independent_budget_observations=env_to,
            require_independent_budget_observation=True,
            budget_observation_session=obs_test_only,
            expected_controller=ctrl_t,
        )
        self.assertFalse(rep_to["valid"])
        self.assertEqual(rep_to["verification_tier"], VERIFICATION_TIER_SCOPED_OFFLINE)
        self.assertFalse(rep_to["official_real_runtime_budget_verified"])
        self.assertIn("CF07_BUDGET_TEST_ONLY_OBSERVER_REJECTED_FOR_OFFICIAL_LIVE", rep_to["errors"])

        # Legacy direct observe() (even with is_test_only_probe=False!) CANNOT obtain OFFICIAL_LIVE!
        ctrl_d = _make_controller(max_steps=5)
        obs_direct = IndependentBudgetControllerObserver(task_id="T-DIR9", controller=ctrl_d, is_test_only_probe=False)
        with obs_direct.observe():
            ctrl_d.steps_used += 1
        env_dir = obs_direct.export_envelope()
        rep_dir = audit_non_m_reg_context_events(
            events=[],
            task_id="T-DIR9",
            tool_outcomes=[],
            independent_budget_observations=env_dir,
            require_independent_budget_observation=True,
            budget_observation_session=obs_direct,
            expected_controller=ctrl_d,
        )
        self.assertFalse(rep_dir["valid"])
        self.assertFalse(rep_dir["official_real_runtime_budget_verified"])
        self.assertTrue(any("CF07_BUDGET_DIRECT_OBSERVE_NOT_PRODUCTION_LIFECYCLE" in e for e in rep_dir["errors"]))

    # =========================================================================
    # Counterexamples 10 & 11: Hidden/Missing/Duplicate/Extra Decisions + Genuine vs Hidden No-Retrieval
    # =========================================================================

    def test_c10_c11_hidden_missing_duplicate_extra_decisions_and_no_retrieval_pair(self) -> None:
        """CE #10 & #11: Hidden, missing, duplicate, extra decisions rejected; genuine vs hidden no-retrieval contrasted."""
        # 10a. Duplicate decision_id in observer -> raises ValueError immediately & taints session
        ctrl_dup = _make_controller(max_steps=5)
        obs_dup = create_production_budget_observer()
        obs_dup.attach_controller(task_id="T-DUP10", controller=ctrl_dup, resumed=False)
        try:
            obs_dup.on_model_decision(task_id="T-DUP10", decision_id="d_same", action="TOOL_CALL")
            with self.assertRaises(ValueError):
                obs_dup.on_model_decision(task_id="T-DUP10", decision_id="d_same", action="FINISH")
        finally:
            env_dup = obs_dup.finalize_observations(task_id="T-DUP10")
        self.assertFalse(env_dup["channel_trusted"])
        self.assertTrue(any("DUPLICATE_DECISION_ID" in v for v in env_dup["integrity_violations"]))

        # 10b. Missing ordinary decision in trace (extra decision observed by session) -> REJECTED!
        ctrl_ex = _make_controller(max_steps=5)
        obs_ex = create_production_budget_observer()
        obs_ex.attach_controller(task_id="T-EX10", controller=ctrl_ex, resumed=False)
        obs_ex.on_model_decision(task_id="T-EX10", decision_id="d_1", action="TOOL_CALL")
        ctrl_ex.steps_used += 1
        obs_ex.on_model_decision(task_id="T-EX10", decision_id="d_extra_missing_in_trace", action="FINISH")
        ctrl_ex.steps_used += 1
        env_ex = obs_ex.finalize_observations(task_id="T-EX10")
        rep_missing_in_trace = audit_non_m_reg_context_events(
            events=[_ev_md(1, "T-EX10", "d_1", "TOOL_CALL")],
            task_id="T-EX10",
            tool_outcomes=[],
            independent_budget_observations=env_ex,
            require_independent_budget_observation=True,
            budget_observation_session=obs_ex,
            expected_controller=ctrl_ex,
        )
        self.assertFalse(rep_missing_in_trace["valid"])
        self.assertTrue(
            any("CF07_BUDGET_LIVE_SESSION_ORDINARY_DECISION_MISSING_IN_TRACE:d_extra_missing_in_trace" in e for e in rep_missing_in_trace["errors"])
        )

        # 10c. Extra decision in trace unobserved by live observer -> REJECTED!
        ctrl_unobs = _make_controller(max_steps=5)
        obs_unobs = create_production_budget_observer()
        obs_unobs.attach_controller(task_id="T-UNOBS10", controller=ctrl_unobs, resumed=False)
        obs_unobs.on_model_decision(task_id="T-UNOBS10", decision_id="d_1", action="FINISH")
        ctrl_unobs.steps_used += 1
        env_unobs = obs_unobs.finalize_observations(task_id="T-UNOBS10")
        rep_extra_in_trace = audit_non_m_reg_context_events(
            events=[
                _ev_md(1, "T-UNOBS10", "d_1", "FINISH"),
                _ev_md(2, "T-UNOBS10", "d_secret_trace_only", "TOOL_CALL"),
            ],
            task_id="T-UNOBS10",
            tool_outcomes=[],
            independent_budget_observations=env_unobs,
            require_independent_budget_observation=True,
            budget_observation_session=obs_unobs,
            expected_controller=ctrl_unobs,
        )
        self.assertFalse(rep_extra_in_trace["valid"])
        self.assertTrue(
            any("CF07_BUDGET_TRACE_DECISION_UNOBSERVED_BY_LIVE_SESSION:d_secret_trace_only" in e for e in rep_extra_in_trace["errors"])
        )

        # CE #11 Pair: Hidden retrieval (unnotified consume_retrieve_evidence_step outside on_model_decision) vs Genuine No-Retrieval!
        ctrl_hid = _make_controller(max_steps=5)
        obs_hid = create_production_budget_observer()
        obs_hid.attach_controller(task_id="T-NR11", controller=ctrl_hid, resumed=False)
        obs_hid.on_model_decision(task_id="T-NR11", decision_id="d_ord1", action="TOOL_CALL")
        ctrl_hid.steps_used += 1
        # Hidden retrieval consume without notifying on_model_decision(RETRIEVE_EVIDENCE) or writing trace!
        ctrl_hid.consume_retrieve_evidence_step(requested_slice_bytes=64)
        env_hid = obs_hid.finalize_observations(task_id="T-NR11")
        self.assertFalse(env_hid["channel_trusted"])
        self.assertEqual(len(env_hid["untracked_consume_calls"]), 1)

        rep_hid = audit_non_m_reg_context_events(
            events=[_ev_md(1, "T-NR11", "d_ord1", "TOOL_CALL")],
            task_id="T-NR11",
            tool_outcomes=[],
            independent_budget_observations=env_hid,
            require_independent_budget_observation=True,
            budget_observation_session=obs_hid,
            expected_controller=ctrl_hid,
        )
        self.assertFalse(rep_hid["valid"])
        self.assertFalse(rep_hid["official_real_runtime_budget_verified"])
        self.assertTrue(any("CF07_BUDGET_UNTRACKED_HIDDEN_CONSUME_CALLS" in e for e in rep_hid["errors"]))
        self.assertTrue(any("CF07_BUDGET_HIDDEN_RETRIEVAL_IN_CONTROLLER_MISSING_FROM_TRACE" in e for e in rep_hid["errors"]))

        # Genuine No-Retrieval positive control -> OFFICIAL_LIVE + NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED!
        ctrl_gen = _make_controller(max_steps=5)
        obs_gen = create_production_budget_observer()
        obs_gen.attach_controller(task_id="T-NR11", controller=ctrl_gen, resumed=False)
        obs_gen.on_model_decision(task_id="T-NR11", decision_id="d_ord1", action="TOOL_CALL")
        ctrl_gen.steps_used += 1
        obs_gen.on_model_decision(task_id="T-NR11", decision_id="d_fin", action="FINISH")
        ctrl_gen.steps_used += 1
        env_gen = obs_gen.finalize_observations(task_id="T-NR11")
        rep_gen = audit_non_m_reg_context_events(
            events=[
                _ev_md(1, "T-NR11", "d_ord1", "TOOL_CALL"),
                _ev_md(2, "T-NR11", "d_fin", "FINISH"),
            ],
            task_id="T-NR11",
            tool_outcomes=[],
            independent_budget_observations=env_gen,
            require_independent_budget_observation=True,
            budget_observation_session=obs_gen,
            expected_controller=ctrl_gen,
        )
        self.assertTrue(rep_gen["valid"], msg=f"Genuine no-retrieval failed: {rep_gen['errors']}")
        self.assertEqual(rep_gen["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
        self.assertTrue(rep_gen["real_budget_evidence_verified"])
        self.assertTrue(rep_gen["official_real_runtime_budget_verified"])
        self.assertEqual(rep_gen["budget_verification_status"], BUDGET_STATUS_OFFICIAL_NO_RETRIEVAL_CONFIRMED)
        self.assertEqual(rep_gen["threat_model_scope"], IN_PROCESS_OBSERVER_THREAT_MODEL)

    # =========================================================================
    # Counterexamples 12 & 13: All 4 Real Retrieval Phases + Pre/Post-Consumption Cancel
    # =========================================================================

    def test_c12_c13_all_four_phases_and_pre_post_consumption_cancellation_official_live(self) -> None:
        """CE #12 & #13: Full 4-method production ABI covering all 4 retrieval phases & pre/post-consume cancellation."""
        ctrl = _make_controller(max_steps=10)
        from omega_agent.runtime.cancellation import CooperativeCancellationToken
        from omega_agent.security.policy import SecurityPolicy

        task_cancel_tok = CooperativeCancellationToken()
        policy = SecurityPolicy()
        obs = create_production_budget_observer(cancel_token=task_cancel_tok)
        obs.attach_controller(task_id="T-4P12", controller=ctrl, resumed=False)

        with tempfile.TemporaryDirectory(prefix="r3_c12_a04_") as td:
            from omega_agent.context.manager import ContextManager as RealA04ContextManager
            from omega_agent.context.models import TaskContract as RealA04TaskContract

            t_spec = TaskSpec(
                task_id="T-4P12",
                title="T-4P12 real A04 read",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="4-phase real read",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=td,
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=10, timeout_sec=60),
            )
            cm = RealA04ContextManager(RealA04TaskContract.from_task_spec(t_spec), pathlib.Path(td) / "ev")
            obs.bind_context_manager(context_manager=cm)
            rec_ev, _ = cm.evidence_store.put_raw(
                step=1, call_id="c_4p12", tool_name="read_file", source_ref="doc.txt", payload="line1\nline2\nline3\n"
            )

            # Ordinary tool call (0 -> 1)
            obs.on_model_decision(task_id="T-4P12", decision_id="d0_tool", action="TOOL_CALL")
            ctrl.steps_used += 1

            # Phase 1: ADMISSION_DENIED (delta=0) backed by REAL A02 SecurityPolicy denial
            obs.on_model_decision(
                task_id="T-4P12", decision_id="d1_deny", action="RETRIEVE_EVIDENCE",
                evidence_id="ev:OTHER:0001", operation="fetch_lines",
            )
            pol_dec = policy.evaluate_retrieve_evidence_admission(
                supports_context_packet=True,
                context_manager_attached=True,
                active_task_id="T-4P12",
                request_task_id="OTHER",
                evidence_id="ev:OTHER:0001",
                requested_slice_bytes=64,
                remaining_steps=9,
                max_input_bytes=32000,
                budget_controller=ctrl,
                context_manager=cm,
                cancel_token=task_cancel_tok,
            )
            self.assertEqual(pol_dec.decision, "DENY")
            obs.on_retrieve_evidence_finished(
                task_id="T-4P12", decision_id="d1_deny", read_succeeded=False, cancelled=False,
                diagnostic_code=pol_dec.reason_code,
            )

            # Phase 2: SUCCESS (real A02 debit steps 1->2, ret 0->1 + REAL A04 ContextManager.retrieve_evidence read!)
            obs.on_model_decision(
                task_id="T-4P12", decision_id="d5_success", action="RETRIEVE_EVIDENCE",
                evidence_id=rec_ev.evidence_id, operation="fetch_lines",
            )
            ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
            sl = cm.retrieve_evidence(
                "fetch_lines",
                rec_ev.evidence_id,
                supports_context_packet=True,
                request_task_id="T-4P12",
                budget_controller=None,
                security_policy=None,
                require_budget_controller=False,
                max_bytes=256,
                start_line=1,
                end_line=2,
                cancel_token=task_cancel_tok,
                decision_id="d5_success",
                emit_trace=False,
            )
            obs.on_retrieve_evidence_finished(
                task_id="T-4P12", decision_id="d5_success", read_succeeded=True, cancelled=False,
            )

            # Phase 3a: POST_CONSUMPTION_READ_FAILURE (real A04 read exception after real consume: steps 2->3, ret 1->2)
            obs.on_model_decision(
                task_id="T-4P12", decision_id="d3_read_fail", action="RETRIEVE_EVIDENCE",
                evidence_id="ev:T-4P12:9999", operation="fetch_lines",
            )
            ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
            with self.assertRaises(Exception):
                cm.retrieve_evidence(
                    "fetch_lines",
                    "ev:T-4P12:9999",
                    supports_context_packet=True,
                    request_task_id="T-4P12",
                    budget_controller=None,
                    security_policy=None,
                    require_budget_controller=False,
                    max_bytes=256,
                    start_line=1,
                    end_line=2,
                    cancel_token=task_cancel_tok,
                    decision_id="d3_read_fail",
                    emit_trace=False,
                )
            obs.on_retrieve_evidence_finished(
                task_id="T-4P12", decision_id="d3_read_fail", read_succeeded=False, cancelled=False,
                diagnostic_code="EVIDENCE_READ_IO_ERROR",
            )

            # Phase 3b: Post-consumption cancellation (bound task_cancel_tok cancelled AFTER real consume: steps 3->4, ret 2->3)
            obs.on_model_decision(
                task_id="T-4P12", decision_id="d4_post_cancel", action="RETRIEVE_EVIDENCE",
                evidence_id="ev:T-4P12:0001", operation="fetch_lines",
            )
            ctrl.consume_retrieve_evidence_step(requested_slice_bytes=64)
            task_cancel_tok.cancel("USER_CANCELLED_POST_CONSUME")
            obs.on_retrieve_evidence_finished(
                task_id="T-4P12", decision_id="d4_post_cancel", read_succeeded=False, cancelled=True,
                diagnostic_code="USER_CANCELLED_POST_CONSUME",
            )

            # Phase 4: UNCONSUMED pre-consumption cancellation (delta=0, bound task_cancel_tok already cancelled)
            obs.on_model_decision(
                task_id="T-4P12", decision_id="d2_pre_cancel", action="RETRIEVE_EVIDENCE",
                evidence_id="ev:T-4P12:0001", operation="fetch_lines",
            )
            obs.on_retrieve_evidence_finished(
                task_id="T-4P12", decision_id="d2_pre_cancel", read_succeeded=False, cancelled=True,
                diagnostic_code="USER_CANCELLED_PRE_CONSUME",
            )

            env = obs.finalize_observations(task_id="T-4P12")
            self.assertTrue(env["channel_trusted"])
            self.assertTrue(env["call_chain_complete"])
            self.assertEqual(env["initial_controller_state"], {"steps_used": 0, "retrieve_evidence_steps_used": 0})
            self.assertEqual(env["final_controller_state"], {"steps_used": 4, "retrieve_evidence_steps_used": 3})
            self.assertEqual([o["retrieval_outcome"] for o in env["observations"]], [
                "ADMISSION_DENIED",
                "SUCCESS",
                "POST_CONSUMPTION_READ_FAILURE",
                "POST_CONSUMPTION_READ_FAILURE",
                "UNCONSUMED",
            ])

            ccls = f"{type(ctrl).__module__}.{type(ctrl).__name__}"
            b1 = _bo(task_id="T-4P12", decision_id="d1_deny", evidence_id="ev:OTHER:0001", operation="fetch_lines", sb=1, sa=1, rb=0, ra=0, consumption_attempted=False, consumption_outcome="DENIED_BEFORE_CONSUMPTION", retrieval_outcome="ADMISSION_DENIED", diagnostic_code=pol_dec.reason_code, controller_class=ccls)
            b5 = _bo(task_id="T-4P12", decision_id="d5_success", evidence_id=rec_ev.evidence_id, operation="fetch_lines", sb=1, sa=2, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS", controller_class=ccls)
            b3 = _bo(task_id="T-4P12", decision_id="d3_read_fail", evidence_id="ev:T-4P12:9999", operation="fetch_lines", sb=2, sa=3, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_BUT_READ_FAILED", retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="EVIDENCE_READ_IO_ERROR", controller_class=ccls)
            b4 = _bo(task_id="T-4P12", decision_id="d4_post_cancel", evidence_id="ev:T-4P12:0001", operation="fetch_lines", sb=3, sa=4, rb=2, ra=3, consumption_attempted=True, consumption_outcome="CONSUMED_THEN_CANCELLED", retrieval_outcome="POST_CONSUMPTION_READ_FAILURE", diagnostic_code="USER_CANCELLED_POST_CONSUME", controller_class=ccls)
            b2 = _bo(task_id="T-4P12", decision_id="d2_pre_cancel", evidence_id="ev:T-4P12:0001", operation="fetch_lines", sb=4, sa=4, rb=3, ra=3, consumption_attempted=False, consumption_outcome="CANCELLED_BEFORE_CONSUMPTION", retrieval_outcome="UNCONSUMED", diagnostic_code="USER_CANCELLED_PRE_CONSUME", controller_class=ccls)

            ev5 = _ev_success(3, b5)
            ev5["data"]["source_sha256"] = sl.source_sha256
            ev5["data"]["excerpt_sha256"] = sl.excerpt_sha256
            ev5["data"]["byte_length"] = sl.byte_count
            ev5["data"]["locator"] = sl.locator

            events = [
                _ev_md(0, "T-4P12", "d0_tool", "TOOL_CALL"),
                _ev_state_ret(1, "FAILED", b1, step_consumed=False),
                _ev_md(2, "T-4P12", "d5_success", "RETRIEVE_EVIDENCE", b5),
                ev5,
                _ev_md(4, "T-4P12", "d3_read_fail", "RETRIEVE_EVIDENCE", b3),
                _ev_state_ret(5, "FAILED", b3, step_consumed=True),
                _ev_md(6, "T-4P12", "d4_post_cancel", "RETRIEVE_EVIDENCE", b4),
                _ev_state_ret(7, "CANCELLED", b4, step_consumed=True),
                _ev_state_ret(8, "CANCELLED", b2, step_consumed=False),
            ]
            rep = audit_non_m_reg_context_events(
                events=events,
                task_id="T-4P12",
                tool_outcomes=[],
                independent_budget_observations=env,
                require_independent_budget_observation=True,
                budget_observation_session=obs,
                expected_controller=ctrl,
                expected_context_manager=cm,
            )
            self.assertTrue(rep["valid"], msg=f"4-phase OFFICIAL_LIVE audit failed: {rep['errors']}")
            self.assertEqual(rep["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertTrue(rep["real_budget_evidence_verified"])
            self.assertTrue(rep["official_real_runtime_budget_verified"])
            self.assertEqual(rep["budget_verification_status"], BUDGET_STATUS_OFFICIAL_LIVE_VERIFIED)
            self.assertEqual(rep["retrieval_decisions_count"], 5)

    # =========================================================================
    # Counterexample 14: Non-Zero Recovery Baseline & Multiple Consumptions
    # =========================================================================

    def test_c14_nonzero_recovery_baseline_spanning_resume_and_multiple_consumptions(self) -> None:
        """CE #14: Non-zero WAL recovery baseline (resumed=True) + multiple real A04 reads pass OFFICIAL_LIVE."""
        from omega_agent.context.manager import ContextManager as RealA04ContextManager
        from omega_agent.context.models import TaskContract as RealA04TaskContract

        with tempfile.TemporaryDirectory(prefix="r3_c14_a04_") as td:
            root = pathlib.Path(td)
            # Case A: Fresh observer attached directly to WAL-recovered non-zero controller (steps=3, ret=1)
            t_rec = TaskSpec(
                task_id="T-REC14", title="rec", category="C4_FAULT_RECOVERY", split="dev_public",
                risk_tier=RiskTier.R0_READONLY, goal="rec", constraints=[], allowed_tools=["read_file"],
                sandbox_root=str(root), sandbox_mount_mode="READ_ONLY", budget=Budget(max_steps=8, timeout_sec=60),
            )
            cm_rec = RealA04ContextManager(RealA04TaskContract.from_task_spec(t_rec), root / "ev_rec")
            rec1, _ = cm_rec.evidence_store.put_raw(step=1, call_id="cr1", tool_name="read_file", source_ref="a.txt", payload="a1\na2\na3\n")
            rec2, _ = cm_rec.evidence_store.put_raw(step=2, call_id="cr2", tool_name="read_file", source_ref="b.txt", payload="b1\nb2\nb3\n")

            ctrl_rec = _make_controller(max_steps=8, steps_used=3, retrieve_evidence_steps_used=1)
            obs_rec = create_production_budget_observer(context_manager=cm_rec)
            obs_rec.attach_controller(task_id="T-REC14", controller=ctrl_rec, resumed=True)

            obs_rec.on_model_decision(task_id="T-REC14", decision_id="d_r1", action="RETRIEVE_EVIDENCE", evidence_id=rec1.evidence_id, operation="fetch_lines")
            ctrl_rec.consume_retrieve_evidence_step(requested_slice_bytes=64)  # 3->4, 1->2
            sl_r1 = cm_rec.retrieve_evidence("fetch_lines", rec1.evidence_id, supports_context_packet=True, request_task_id="T-REC14", budget_controller=None, security_policy=None, require_budget_controller=False, max_bytes=256, start_line=1, end_line=2, decision_id="d_r1", emit_trace=False)
            obs_rec.on_retrieve_evidence_finished(task_id="T-REC14", decision_id="d_r1", read_succeeded=True)

            obs_rec.on_model_decision(task_id="T-REC14", decision_id="d_ord", action="TOOL_CALL")
            ctrl_rec.steps_used += 1  # 4->5

            obs_rec.on_model_decision(task_id="T-REC14", decision_id="d_r2", action="RETRIEVE_EVIDENCE", evidence_id=rec2.evidence_id, operation="fetch_lines")
            ctrl_rec.consume_retrieve_evidence_step(requested_slice_bytes=64)  # 5->6, 2->3
            sl_r2 = cm_rec.retrieve_evidence("fetch_lines", rec2.evidence_id, supports_context_packet=True, request_task_id="T-REC14", budget_controller=None, security_policy=None, require_budget_controller=False, max_bytes=256, start_line=1, end_line=2, decision_id="d_r2", emit_trace=False)
            obs_rec.on_retrieve_evidence_finished(task_id="T-REC14", decision_id="d_r2", read_succeeded=True)

            env_rec = obs_rec.finalize_observations(task_id="T-REC14")
            self.assertTrue(env_rec["resumed_from_checkpoint"])
            self.assertEqual(env_rec["initial_controller_state"], {"steps_used": 3, "retrieve_evidence_steps_used": 1})
            self.assertEqual(env_rec["final_controller_state"], {"steps_used": 6, "retrieve_evidence_steps_used": 3})
            self.assertEqual(env_rec["ordinary_non_retrieval_steps_delta"], 1)

            ccls = f"{type(ctrl_rec).__module__}.{type(ctrl_rec).__name__}"
            b_pre = _bo(task_id="T-REC14", decision_id="d_pre_crash", evidence_id="ev:T-REC14:0000", operation="fetch_lines", sb=1, sa=2, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS", controller_class=ccls)
            b_r1 = _bo(task_id="T-REC14", decision_id="d_r1", evidence_id=rec1.evidence_id, operation="fetch_lines", sb=3, sa=4, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS", controller_class=ccls)
            b_r2 = _bo(task_id="T-REC14", decision_id="d_r2", evidence_id=rec2.evidence_id, operation="fetch_lines", sb=5, sa=6, rb=2, ra=3, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS", controller_class=ccls)

            ev_r1 = _ev_success(5, b_r1)
            ev_r1["data"].update({"source_sha256": sl_r1.source_sha256, "excerpt_sha256": sl_r1.excerpt_sha256, "byte_length": sl_r1.byte_count, "locator": sl_r1.locator})
            ev_r2 = _ev_success(8, b_r2)
            ev_r2["data"].update({"source_sha256": sl_r2.source_sha256, "excerpt_sha256": sl_r2.excerpt_sha256, "byte_length": sl_r2.byte_count, "locator": sl_r2.locator})

            events_rec = [
                _ev_md(1, "T-REC14", "d_pre_crash", "RETRIEVE_EVIDENCE", b_pre),
                _ev_success(2, b_pre),
                {"seq": 3, "task_id": "T-REC14", "event_type": "checkpoint_resumed", "data": {"resumed_at_step": 3}},
                _ev_md(4, "T-REC14", "d_r1", "RETRIEVE_EVIDENCE", b_r1),
                ev_r1,
                _ev_md(6, "T-REC14", "d_ord", "TOOL_CALL"),
                _ev_md(7, "T-REC14", "d_r2", "RETRIEVE_EVIDENCE", b_r2),
                ev_r2,
            ]
            rep_rec = audit_non_m_reg_context_events(
                events=events_rec,
                task_id="T-REC14",
                tool_outcomes=[],
                independent_budget_observations=env_rec,
                require_independent_budget_observation=True,
                budget_observation_session=obs_rec,
                expected_controller=ctrl_rec,
                expected_context_manager=cm_rec,
            )
            self.assertTrue(rep_rec["valid"], msg=f"WAL non-zero recovery failed: {rep_rec['errors']}")
            self.assertEqual(rep_rec["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertTrue(rep_rec["official_real_runtime_budget_verified"])

            # Case B: Spanning crash -> resume across two segments on same observer (resumed=False -> resumed=True)
            t_sp = TaskSpec(
                task_id="T-SPAN14", title="span", category="C4_FAULT_RECOVERY", split="dev_public",
                risk_tier=RiskTier.R0_READONLY, goal="span", constraints=[], allowed_tools=["read_file"],
                sandbox_root=str(root), sandbox_mount_mode="READ_ONLY", budget=Budget(max_steps=6, timeout_sec=60),
            )
            cm_sp = RealA04ContextManager(RealA04TaskContract.from_task_spec(t_sp), root / "ev_span")
            sp1, _ = cm_sp.evidence_store.put_raw(step=1, call_id="cs1", tool_name="read_file", source_ref="s1.txt", payload="s1\ns2\n")
            sp2, _ = cm_sp.evidence_store.put_raw(step=2, call_id="cs2", tool_name="read_file", source_ref="s2.txt", payload="t1\nt2\n")

            c_seg1 = _make_controller(max_steps=6, steps_used=0, retrieve_evidence_steps_used=0)
            obs_span = create_production_budget_observer(context_manager=cm_sp)
            obs_span.attach_controller(task_id="T-SPAN14", controller=c_seg1, resumed=False)
            obs_span.on_model_decision(task_id="T-SPAN14", decision_id="d_s1", action="RETRIEVE_EVIDENCE", evidence_id=sp1.evidence_id, operation="fetch_lines")
            c_seg1.consume_retrieve_evidence_step(requested_slice_bytes=64)  # 0->1, 0->1
            sl_s1 = cm_sp.retrieve_evidence("fetch_lines", sp1.evidence_id, supports_context_packet=True, request_task_id="T-SPAN14", budget_controller=None, security_policy=None, require_budget_controller=False, max_bytes=256, start_line=1, end_line=2, decision_id="d_s1", emit_trace=False)
            obs_span.on_retrieve_evidence_finished(task_id="T-SPAN14", decision_id="d_s1", read_succeeded=True)
            # Crash occurs -> resume with new controller at baseline (1, 1) carrying elapsed time continuity
            c_seg2 = _make_controller(
                max_steps=6,
                steps_used=1,
                retrieve_evidence_steps_used=1,
                prior_elapsed_sec=c_seg1.elapsed_sec() if HAS_REAL_A01_A02 else 0.0,
                started_epoch_sec=c_seg1.started_epoch_sec if HAS_REAL_A01_A02 else None,
            )
            obs_span.attach_controller(task_id="T-SPAN14", controller=c_seg2, resumed=True)
            obs_span.on_model_decision(task_id="T-SPAN14", decision_id="d_s2", action="RETRIEVE_EVIDENCE", evidence_id=sp2.evidence_id, operation="fetch_lines")
            c_seg2.consume_retrieve_evidence_step(requested_slice_bytes=64)  # 1->2, 1->2
            sl_s2 = cm_sp.retrieve_evidence("fetch_lines", sp2.evidence_id, supports_context_packet=True, request_task_id="T-SPAN14", budget_controller=None, security_policy=None, require_budget_controller=False, max_bytes=256, start_line=1, end_line=2, decision_id="d_s2", emit_trace=False)
            obs_span.on_retrieve_evidence_finished(task_id="T-SPAN14", decision_id="d_s2", read_succeeded=True)
            env_span = obs_span.finalize_observations(task_id="T-SPAN14")

            self.assertEqual(len(env_span["controller_lifecycle_segments"]), 2)
            self.assertEqual(env_span["initial_controller_state"], {"steps_used": 0, "retrieve_evidence_steps_used": 0})
            self.assertEqual(env_span["final_controller_state"], {"steps_used": 2, "retrieve_evidence_steps_used": 2})

            bs1 = _bo(task_id="T-SPAN14", decision_id="d_s1", evidence_id=sp1.evidence_id, operation="fetch_lines", sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS", controller_class=ccls)
            bs2 = _bo(task_id="T-SPAN14", decision_id="d_s2", evidence_id=sp2.evidence_id, operation="fetch_lines", sb=1, sa=2, rb=1, ra=2, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK", retrieval_outcome="SUCCESS", controller_class=ccls)
            ev_s1 = _ev_success(2, bs1)
            ev_s1["data"].update({"source_sha256": sl_s1.source_sha256, "excerpt_sha256": sl_s1.excerpt_sha256, "byte_length": sl_s1.byte_count, "locator": sl_s1.locator})
            ev_s2 = _ev_success(5, bs2)
            ev_s2["data"].update({"source_sha256": sl_s2.source_sha256, "excerpt_sha256": sl_s2.excerpt_sha256, "byte_length": sl_s2.byte_count, "locator": sl_s2.locator})

            rep_span = audit_non_m_reg_context_events(
                events=[
                    _ev_md(1, "T-SPAN14", "d_s1", "RETRIEVE_EVIDENCE", bs1),
                    ev_s1,
                    {"seq": 3, "task_id": "T-SPAN14", "event_type": "checkpoint_resumed", "data": {"resumed_at_step": 1}},
                    _ev_md(4, "T-SPAN14", "d_s2", "RETRIEVE_EVIDENCE", bs2),
                    ev_s2,
                ],
                task_id="T-SPAN14",
                tool_outcomes=[],
                independent_budget_observations=env_span,
                require_independent_budget_observation=True,
                budget_observation_session=obs_span,
                expected_controller=c_seg2,
                expected_context_manager=cm_sp,
            )
            self.assertTrue(rep_span["valid"], msg=f"Spanning crash->resume failed: {rep_span['errors']}")
            self.assertEqual(rep_span["verification_tier"], VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertTrue(rep_span["official_real_runtime_budget_verified"])

    # =========================================================================
    # Counterexample 15: Exception Abort, Existing Profiler Conflict, & Cleanup Restoration
    # =========================================================================

    def test_c15_exception_abort_existing_profiler_conflict_and_environment_restoration(self) -> None:
        """CE #15: Exception abort restores sys.setprofile; incompatible existing profiler fails closed without overwriting."""
        self.assertIsNone(sys.getprofile())

        # 15a. Exception inside `with observer:` restores sys.setprofile cleanly & prevents finalization/reuse!
        ctrl = _make_controller(max_steps=5)
        obs = create_production_budget_observer()
        with self.assertRaises(RuntimeError):
            with obs:
                obs.attach_controller(task_id="T-EXC15", controller=ctrl, resumed=False)
                self.assertIsNotNone(sys.getprofile())
                raise RuntimeError("SIMULATED_CRASH_MID_TASK")
        self.assertIsNone(sys.getprofile())
        self.assertTrue(obs.aborted)
        self.assertIsNone(obs.completed_session)
        with self.assertRaises(RuntimeError):
            obs.finalize_observations(task_id="T-EXC15")

        # 15b. Duplicate active attach (resumed=False) & cross-task attach REJECTED without leaking profiler!
        obs2 = create_production_budget_observer()
        obs2.attach_controller(task_id="T-A15", controller=ctrl, resumed=False)
        try:
            with self.assertRaises(RuntimeError):
                obs2.attach_controller(task_id="T-A15", controller=_make_controller(max_steps=5), resumed=False)
            with self.assertRaises(RuntimeError):
                obs2.attach_controller(task_id="T-B15", controller=_make_controller(max_steps=5), resumed=False)
        finally:
            obs2.abort_observation(reason="CLEANUP_AFTER_CONFLICT")
        self.assertIsNone(sys.getprofile())

        # 15c. Incompatible existing profiler MUST NOT be silently overwritten (fails closed & preserves existing profiler!)
        def _foreign_profiler(frame: Any, event: str, arg: Any) -> None:
            del frame, event, arg

        sys.setprofile(_foreign_profiler)
        try:
            obs_conflict = create_production_budget_observer()
            with self.assertRaises(RuntimeError) as cm:
                obs_conflict.attach_controller(task_id="T-PROF15", controller=ctrl, resumed=False)
            self.assertIn("INCOMPATIBLE_EXISTING_PROFILER_ACTIVE", str(cm.exception))
            self.assertIs(sys.getprofile(), _foreign_profiler)
            self.assertFalse(obs_conflict.active)
        finally:
            sys.setprofile(None)
        self.assertIsNone(sys.getprofile())

    # =========================================================================
    # Counterexample 16: Uncovered Worker Thread & Incomplete/Bypassed Call Chain -> BLOCKED
    # =========================================================================

    def test_c16_uncovered_worker_thread_and_incomplete_call_chain_fail_closed_blocked(self) -> None:
        """CE #16: Consume executed on uncovered worker thread or bypassed call chain -> fail-closed BLOCKED."""
        # 16a. Actual consume_retrieve_evidence_step runs on a worker thread NOT covered by main thread's sys.setprofile!
        ctrl_th = _make_controller(max_steps=5)
        obs_th = create_production_budget_observer()
        obs_th.attach_controller(task_id="T-TH16", controller=ctrl_th, resumed=False)
        obs_th.on_model_decision(
            task_id="T-TH16", decision_id="d_th16", action="RETRIEVE_EVIDENCE",
            evidence_id="ev:T-TH16:0001", operation="fetch_lines",
        )
        worker_err: list[BaseException] = []

        def _run_on_worker() -> None:
            try:
                ctrl_th.consume_retrieve_evidence_step(requested_slice_bytes=64)
            except BaseException as exc:
                worker_err.append(exc)

        t = threading.Thread(target=_run_on_worker)
        t.start()
        t.join()
        self.assertEqual(worker_err, [])
        self.assertEqual(ctrl_th.retrieve_evidence_steps_used, 1)

        obs_th.on_retrieve_evidence_finished(task_id="T-TH16", decision_id="d_th16", read_succeeded=True)
        env_th = obs_th.finalize_observations(task_id="T-TH16")
        self.assertFalse(env_th["call_chain_complete"])
        self.assertTrue(env_th["uncovered_thread_detected"])
        self.assertFalse(env_th["channel_trusted"])
        self.assertEqual(env_th["blocked_reason"], "UNCOVERED_THREAD_OR_INCOMPLETE_CALL_CHAIN")

        ccls = f"{type(ctrl_th).__module__}.{type(ctrl_th).__name__}"
        b_th = _bo(
            task_id="T-TH16", decision_id="d_th16", evidence_id="ev:T-TH16:0001", operation="fetch_lines",
            sb=0, sa=1, rb=0, ra=1, consumption_attempted=True, consumption_outcome="CONSUMED_AND_READ_OK",
            retrieval_outcome="SUCCESS", controller_class=ccls,
        )
        rep_th = audit_non_m_reg_context_events(
            events=[_ev_md(1, "T-TH16", "d_th16", "RETRIEVE_EVIDENCE", b_th), _ev_success(2, b_th)],
            task_id="T-TH16",
            tool_outcomes=[],
            independent_budget_observations=env_th,
            require_independent_budget_observation=True,
            budget_observation_session=obs_th,
            expected_controller=ctrl_th,
        )
        self.assertFalse(rep_th["valid"])
        self.assertTrue(rep_th["observation_blocked"])
        self.assertEqual(rep_th["budget_verification_status"], BUDGET_STATUS_BLOCKED_OBSERVATION_BOUNDARY)
        self.assertFalse(rep_th["official_real_runtime_budget_verified"])
        self.assertTrue(any("CF07_BUDGET_OBSERVER_BLOCKED_UNCOVERED_THREAD_OR_CALL_CHAIN" in e for e in rep_th["errors"]))

        # 16b. Callback invoked from uncovered worker thread -> raises fail-closed & marks uncovered thread!
        ctrl_cb = _make_controller(max_steps=5)
        obs_cb = create_production_budget_observer()
        obs_cb.attach_controller(task_id="T-CB16", controller=ctrl_cb, resumed=False)
        cb_errors: list[BaseException] = []

        def _bad_thread_cb() -> None:
            try:
                obs_cb.on_model_decision(task_id="T-CB16", decision_id="d_bad_th", action="FINISH")
            except BaseException as exc:
                cb_errors.append(exc)

        t2 = threading.Thread(target=_bad_thread_cb)
        t2.start()
        t2.join()
        self.assertEqual(len(cb_errors), 1)
        self.assertIn("UNCOVERED_THREAD", str(cb_errors[0]))
        env_cb = obs_cb.finalize_observations(task_id="T-CB16")
        self.assertTrue(env_cb["uncovered_thread_detected"])
        self.assertFalse(env_cb["call_chain_complete"])

    # =========================================================================
    # Read-Only Real G-R3 A01 Runtime Live Wiring Verification (WSL2 Linux POSIX)
    # =========================================================================

    @unittest.skipUnless(IS_POSIX and HAS_REAL_A01_A02, "Requires POSIX WSL2 Linux and real G-R3 A01/A02/A04 modules")
    def test_c17_read_only_real_gr3_a01_runtime_executes_production_observer_and_a05_official_live_audit(self) -> None:
        """Read-only G-R3 A01 Runtime accepts real A05 production observer; A05 strict audit verifies OFFICIAL_LIVE."""
        from omega_agent.contracts import ModelDecision, ToolCall, VerificationReport, VerifierVerdict
        from omega_agent.runtime.bootstrap import BootstrapConfig, bootstrap_runtime
        from omega_agent.runtime.model_adapter import ModelAdapter

        repo_root = pathlib.Path(__file__).resolve().parents[2]

        class _ReadOnlyDriver(ModelAdapter):
            adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
            supports_context_packet = True
            model_id = "r3-a05-readonly-driver"

            def __init__(self, fns: list[Any]) -> None:
                self._fns = list(fns)
                self._i = 0

            def decide(self, task, observations, step_index, budget_controller=None, *, context_packet=None):
                fn = self._fns[min(self._i, len(self._fns) - 1)]
                self._i += 1
                return fn(task, observations, step_index, budget_controller, context_packet)

        with tempfile.TemporaryDirectory(prefix="p05_r3_a05_ro_a01_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "sample.txt").write_text("line1\nline2\nline3\n", encoding="utf-8")

            task = TaskSpec(
                task_id="R3-A05-RO-A01",
                title="Read-only G-R3 A01 with real A05 production observer",
                category="C3_EVIDENCE_AUDIT",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify real A05 production observer runs inside real G-R3 A01 Runtime",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=5, timeout_sec=60),
            )
            prod_obs = create_production_budget_observer()
            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_ReadOnlyDriver(
                        [
                            lambda t, o, s, b, p: ModelDecision(
                                action="TOOL_CALL", tool_call=ToolCall("c1", "read_file", {"path": "sample.txt"})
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
            self.assertTrue(prod_obs.finalized)
            self.assertIsNotNone(prod_obs.completed_session)
            self.assertIsNone(sys.getprofile())

            # Unwired G-R3 A01 IndependentAuditAdapter does NOT yet pass budget_observation_session/expected_controller,
            # so A05's R2-GPT-02 gate MUST fail closed inside unwired G-R3 A01 (PENDING_PEER for A01 Wave 2)!
            self.assertFalse(res.trace_complete)
            self.assertIn(
                "CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION",
                res.verification_details.get("tecr_checks_failed", []),
            )

            # Now call A05 IndependentAuditor.verify_trace_evidence_chain WITH the live A05 session & bound controller
            # (exact A01 Wave 2 wiring contract) -> achieves OFFICIAL_LIVE PASS on the real A01/A02/A04 artifacts!
            auditor = IndependentAuditor()
            tecr = auditor.verify_trace_evidence_chain(
                task=task,
                result=res,
                trace_path=bundle.state_store.trace_path,
                checkpoint_path=bundle.state_store.checkpoint_path,
                wal_path=bundle.state_store.wal_path,
                independent_budget_observations=bundle.runtime.last_independent_budget_envelope,
                budget_observation_session=prod_obs,
                expected_controller=bundle.budget_controller,
            )
            self.assertTrue(tecr.passed, msg=f"Official live audit on real G-R3 artifacts failed: {tecr.checks_failed}")
            self.assertEqual(tecr.verification_tier, VERIFICATION_TIER_OFFICIAL_LIVE)
            self.assertTrue(tecr.real_budget_evidence_verified)
            self.assertTrue(tecr.official_real_runtime_budget_verified)
            self.assertEqual(tecr.independent_budget_observation_status, BUDGET_STATUS_OFFICIAL_LIVE_VERIFIED)


if __name__ == "__main__":
    unittest.main()
