"""TEST_ONLY controller-bound independent budget observer fixture for A01 local R2 wiring verification.

IMPORTANT GOVERNANCE NOTICE (R2-C04 / R1-GPT-04):
  - This helper lives STRICTLY under `tests/p05_int01/` and is NEVER imported by `src/omega_agent/`.
  - A05 owns the formal production independent budget observer and final joint acceptance criteria.
  - This TEST_ONLY observer simulates A05's behavioral observation channel strictly to verify A01's
    trusted lifecycle wiring: it binds directly to the live A02 `TaskBudgetController` object, wraps
    `controller.consume_retrieve_evidence_step(...)` to directly read real A02 counters BEFORE and
    AFTER actual execution, and NEVER reads `Runtime.last_budget_observations` or persisted trace files.
"""

from __future__ import annotations

import functools
from typing import Any, Callable


def _strict_nonneg_int(val: Any) -> int | None:
    return val if (type(val) is int and val >= 0) else None


class TestOnlyControllerBudgetObserver:
    """TEST_ONLY behavioral observer directly wrapping the live bound A02 TaskBudgetController."""

    OBSERVER_ORIGIN = "TEST_ONLY_INDEPENDENT_CONTROLLER_OBSERVER"

    def __init__(
        self,
        *,
        on_after_consume_hook: Callable[[Any], None] | None = None,
        override_bound_controller: Any | None = None,
    ) -> None:
        self._on_after_consume_hook = on_after_consume_hook
        # Negative-control option: force observing a wrong/shadow controller instead of the live bound one
        self._override_bound_controller = override_bound_controller
        self._controller: Any | None = None
        self._orig_consume: Any | None = None
        self._task_id: str | None = None
        self._initial_state: dict[str, int | None] | None = None
        self._segments: list[dict[str, Any]] = []
        self._active_segment: dict[str, Any] | None = None
        self._active_decision: dict[str, Any] | None = None
        self._observations: list[dict[str, Any]] = []
        self._total_model_decisions = 0
        self._retrieve_decisions = 0
        self._resumed_seen = False

    def _snapshot_controller(self, ctrl: Any) -> dict[str, int | None]:
        return {
            "steps_used": _strict_nonneg_int(getattr(ctrl, "steps_used", None)),
            "retrieve_evidence_steps_used": _strict_nonneg_int(
                getattr(ctrl, "retrieve_evidence_steps_used", None)
            ),
        }

    def _unwrap_current_controller(self) -> None:
        if self._controller is not None and self._orig_consume is not None:
            try:
                if "consume_retrieve_evidence_step" in getattr(self._controller, "__dict__", {}):
                    delattr(self._controller, "consume_retrieve_evidence_step")
            except Exception:
                pass
        self._orig_consume = None

    def attach_controller(
        self,
        *,
        task_id: str,
        controller: Any,
        resumed: bool = False,
    ) -> None:
        # Close any prior segment (e.g., before simulated crash -> resume with same observer instance)
        if self._active_segment is not None and self._controller is not None:
            self._active_segment["final_controller_state"] = self._snapshot_controller(self._controller)
            self._unwrap_current_controller()

        target = self._override_bound_controller if self._override_bound_controller is not None else controller
        self._task_id = task_id
        self._controller = target
        if resumed:
            self._resumed_seen = True

        init_snap = self._snapshot_controller(target)
        if self._initial_state is None:
            self._initial_state = dict(init_snap)
        seg = {
            "task_id": task_id,
            "resumed": bool(resumed),
            "controller_object_id": id(target),
            "controller_class": f"{type(target).__module__}.{type(target).__name__}",
            "initial_controller_state": dict(init_snap),
            "final_controller_state": None,
        }
        self._segments.append(seg)
        self._active_segment = seg

        orig_fn = getattr(target, "consume_retrieve_evidence_step", None)
        if callable(orig_fn):
            self._orig_consume = orig_fn

            @functools.wraps(orig_fn)
            def _observed_consume(*args: Any, **kwargs: Any) -> Any:
                sb = _strict_nonneg_int(getattr(target, "steps_used", None))
                rb = _strict_nonneg_int(getattr(target, "retrieve_evidence_steps_used", None))
                raised: BaseException | None = None
                ret_val: Any = None
                try:
                    ret_val = orig_fn(*args, **kwargs)
                except BaseException as exc:
                    raised = exc
                sa = _strict_nonneg_int(getattr(target, "steps_used", None))
                ra = _strict_nonneg_int(getattr(target, "retrieve_evidence_steps_used", None))
                if self._active_decision is not None:
                    self._active_decision["consume_calls"].append(
                        {
                            "steps_used_before": sb,
                            "steps_used_after": sa,
                            "retrieve_evidence_steps_before": rb,
                            "retrieve_evidence_steps_after": ra,
                            "raised": type(raised).__name__ if raised is not None else None,
                        }
                    )
                if raised is not None:
                    raise raised
                if self._on_after_consume_hook is not None:
                    self._on_after_consume_hook(target)
                return ret_val

            setattr(target, "consume_retrieve_evidence_step", _observed_consume)

    def on_model_decision(
        self,
        *,
        task_id: str,
        decision_id: str,
        action: str,
        evidence_id: str | None = None,
        operation: str | None = None,
    ) -> None:
        self._total_model_decisions += 1
        if action != "RETRIEVE_EVIDENCE":
            return
        self._retrieve_decisions += 1
        pre_snap = self._snapshot_controller(self._controller) if self._controller is not None else {
            "steps_used": None,
            "retrieve_evidence_steps_used": None,
        }
        self._active_decision = {
            "task_id": task_id,
            "decision_id": decision_id,
            "evidence_id": evidence_id,
            "operation": operation,
            "pre_snapshot": pre_snap,
            "consume_calls": [],
        }

    def on_retrieve_evidence_finished(
        self,
        *,
        task_id: str,
        decision_id: str,
        read_succeeded: bool,
        cancelled: bool = False,
        diagnostic_code: str | None = None,
    ) -> None:
        act = self._active_decision
        self._active_decision = None
        if act is None or act["decision_id"] != decision_id:
            return
        post_snap = self._snapshot_controller(self._controller) if self._controller is not None else {
            "steps_used": None,
            "retrieve_evidence_steps_used": None,
        }
        calls = act["consume_calls"]
        if calls:
            sb = calls[0]["steps_used_before"]
            sa = calls[-1]["steps_used_after"]
            rb = calls[0]["retrieve_evidence_steps_before"]
            ra = calls[-1]["retrieve_evidence_steps_after"]
        else:
            sb = act["pre_snapshot"]["steps_used"]
            sa = post_snap["steps_used"]
            rb = act["pre_snapshot"]["retrieve_evidence_steps_used"]
            ra = post_snap["retrieve_evidence_steps_used"]

        sd = (sa - sb) if (sb is not None and sa is not None) else None
        rd = (ra - rb) if (rb is not None and ra is not None) else None

        if sd == 1 and rd == 1:
            phase = "SUCCESS" if read_succeeded else "POST_CONSUMPTION_READ_FAILURE"
        elif sd == 0 and rd == 0:
            phase = "UNCONSUMED" if (cancelled or len(calls) > 0) else "ADMISSION_DENIED"
        else:
            phase = "ANOMALOUS_CONSUMPTION"

        # Record ONLY independent live-controller observations (never copied from Runtime.last_budget_observations).
        # Note: current G-R2 A05 trace_audit.py compares `observations` against `evidence_retrieval` trace events;
        # we store ALL 4 phases in `all_decision_observations`, and populate `observations` with all consumed
        # SUCCESS records (or all records when `include_non_success_in_observations=True` for A05 R2 testing).
        rec = {
            "task_id": task_id,
            "decision_id": decision_id,
            "evidence_id": act["evidence_id"],
            "operation": act["operation"],
            "steps_used_before": sb,
            "steps_used_after": sa,
            "steps_used_delta": sd,
            "retrieve_evidence_steps_before": rb,
            "retrieve_evidence_steps_after": ra,
            "retrieve_evidence_steps_delta": rd,
            "consume_calls_observed": len(calls),
            "retrieval_outcome": phase,
            "diagnostic_code": diagnostic_code,
        }
        self._observations.append(rec)

    def finalize_observations(self, *, task_id: str) -> dict[str, Any]:
        ctrl = self._controller
        final_snap = self._snapshot_controller(ctrl) if ctrl is not None else {
            "steps_used": None,
            "retrieve_evidence_steps_used": None,
        }
        if self._active_segment is not None:
            self._active_segment["final_controller_state"] = dict(final_snap)
        self._unwrap_current_controller()

        # Current G-R2 A05 trace_audit.py (prior to A05 closing R1-GPT-02) ONLY extracts `evidence_retrieval`
        # events into `decision_records` (it does not yet scan `state_transition` for denied/cancelled/read-fail).
        # Therefore we expose BOTH:
        # - `observations`: matched to `evidence_retrieval` decisions (SUCCESS) for compatibility with fixed G-R2 A05
        # - `all_phase_observations`: complete 4-phase behavioral log (SUCCESS / POST_CONSUMPTION_READ_FAILURE /
        #   ADMISSION_DENIED / UNCONSUMED / ANOMALOUS_CONSUMPTION) for full R2-C04 verification.
        success_obs = [dict(o) for o in self._observations if o["retrieval_outcome"] == "SUCCESS"]
        return {
            "task_id": task_id,
            "observer_origin": self.OBSERVER_ORIGIN,
            "observations": success_obs,
            "all_phase_observations": [dict(o) for o in self._observations],
            "initial_controller_state": dict(self._initial_state) if self._initial_state is not None else None,
            "final_controller_state": dict(final_snap),
            "controller_object_id": id(ctrl) if ctrl is not None else None,
            "controller_class": f"{type(ctrl).__module__}.{type(ctrl).__name__}" if ctrl is not None else "NONE",
            "resumed_from_checkpoint": self._resumed_seen,
            "controller_lifecycle_segments": [dict(s) for s in self._segments],
            "total_model_decisions_observed": self._total_model_decisions,
            "retrieve_evidence_decisions_observed": self._retrieve_decisions,
        }
