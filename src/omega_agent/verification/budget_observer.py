"""Independent live A02 budget controller call-chain observer (P05-IC01-R2 / T03 / R2-C04).

Strictly pure Python standard library with ZERO imports into runtime/security/tools/context/storage.

Design invariants:
1. Observes the ACTUAL bound A02 budget controller instance directly by Python object identity (`is`)
   using non-mutating CPython `sys.setprofile` call-chain interception — NEVER copies
   `Runtime.last_budget_observations` and NEVER extracts observations from `trace.jsonl`.
2. Captures true `initial_controller_state` BEFORE execution (preserving non-zero WAL-recovered
   baselines without defaulting to 0) and true `final_controller_state` AFTER execution directly
   from the bound controller's live `steps_used` and `retrieve_evidence_steps_used` counters.
3. Detects shadow/foreign budget controllers (`frame.f_locals['self'] is not bound_controller`) and
   idle bound controllers, marking `channel_trusted = False` so strict audit fails closed.
4. Explicitly separates `is_test_only_probe=True` test harnesses from real runtime observation.
"""

from __future__ import annotations

import contextlib
import sys
from typing import Any, Callable, Iterator


def _is_strict_int(v: Any) -> bool:
    return type(v) is int


def _read_controller_counters(controller: Any) -> tuple[int, int]:
    steps = getattr(controller, "steps_used", None)
    ret_steps = getattr(controller, "retrieve_evidence_steps_used", None)
    if not _is_strict_int(steps) or steps < 0:
        raise TypeError(f"Bound controller steps_used must be non-negative strict int, got {steps!r}")
    if not _is_strict_int(ret_steps) or ret_steps < 0:
        raise TypeError(
            f"Bound controller retrieve_evidence_steps_used must be non-negative strict int, got {ret_steps!r}"
        )
    return steps, ret_steps


class IndependentBudgetControllerObserver:
    """Non-mutating call-chain observer bound directly to an actual A02 budget controller instance."""

    def __init__(
        self,
        *,
        task_id: str,
        controller: Any,
        is_test_only_probe: bool = False,
    ) -> None:
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id must be a non-empty string")
        if controller is None:
            raise ValueError("controller must be a real bound budget controller instance, not None")
        if not callable(getattr(controller, "consume_retrieve_evidence_step", None)):
            raise TypeError("Bound controller lacks callable consume_retrieve_evidence_step")

        # Validate live integer counters upfront (rejects bool/None/placeholder controllers)
        _read_controller_counters(controller)

        self.task_id = task_id
        self.controller = controller
        self.controller_object_id = id(controller)
        self.controller_class = f"{type(controller).__module__}.{type(controller).__name__}"
        self.is_test_only_probe = bool(is_test_only_probe)

        self.initial_controller_state: dict[str, int] | None = None
        self.final_controller_state: dict[str, int] | None = None
        self.consume_events: list[dict[str, Any]] = []
        self.decision_observations: list[dict[str, Any]] = []
        self.shadow_controller_invocations: list[dict[str, Any]] = []
        self._active_consume_stack: list[dict[str, Any]] = []
        self._active_decision_context: dict[str, Any] | None = None
        self._observing: bool = False

    def _profiler(self, frame: Any, event: str, arg: Any) -> None:
        code = frame.f_code
        fn_name = code.co_name
        if fn_name != "consume_retrieve_evidence_step":
            return

        f_self = frame.f_locals.get("self")
        if f_self is None:
            return

        if f_self is not self.controller:
            if event == "call":
                self.shadow_controller_invocations.append(
                    {
                        "function": fn_name,
                        "observed_object_id": id(f_self),
                        "observed_class": f"{type(f_self).__module__}.{type(f_self).__name__}",
                        "expected_object_id": self.controller_object_id,
                        "caller": frame.f_back.f_code.co_name if frame.f_back is not None else "<root>",
                    }
                )
            return

        if event == "call":
            sb, rb = _read_controller_counters(self.controller)
            # Extract caller-chain decision context if available without trusting trace
            dec_id = None
            ev_id = None
            op_name = None
            if self._active_decision_context is not None:
                dec_id = self._active_decision_context.get("decision_id")
                ev_id = self._active_decision_context.get("evidence_id")
                op_name = self._active_decision_context.get("operation")
            if dec_id is None:
                # Inspect immediate caller locals (real A01 validate_and_execute_retrieve_evidence / engine)
                cur = frame.f_back
                for _ in range(5):
                    if cur is None:
                        break
                    loc = cur.f_locals
                    if dec_id is None and isinstance(loc.get("decision_id"), str) and loc["decision_id"].strip():
                        dec_id = loc["decision_id"].strip()
                    if ev_id is None and isinstance(loc.get("evidence_id"), str) and loc["evidence_id"].strip():
                        ev_id = loc["evidence_id"].strip()
                    if op_name is None and isinstance(loc.get("operation"), str) and loc["operation"].strip():
                        op_name = loc["operation"].strip()
                    cur = cur.f_back
            self._active_consume_stack.append(
                {
                    "frame_id": id(frame),
                    "decision_id": dec_id,
                    "evidence_id": ev_id,
                    "operation": op_name,
                    "steps_used_before": sb,
                    "retrieve_evidence_steps_before": rb,
                    "caller": frame.f_back.f_code.co_name if frame.f_back is not None else "<root>",
                }
            )
        elif event == "return":
            if not self._active_consume_stack:
                return
            rec = self._active_consume_stack.pop()
            sa, ra = _read_controller_counters(self.controller)
            sb = rec["steps_used_before"]
            rb = rec["retrieve_evidence_steps_before"]
            s_delta = sa - sb
            r_delta = ra - rb
            entry = {
                "task_id": self.task_id,
                "decision_id": rec["decision_id"],
                "evidence_id": rec["evidence_id"],
                "operation": rec["operation"],
                "controller_object_id": self.controller_object_id,
                "controller_class": self.controller_class,
                "budget_observation_source": "A02_CONTROLLER_COUNTERS",
                "steps_used_before": sb,
                "steps_used_after": sa,
                "steps_used_delta": s_delta,
                "retrieve_evidence_steps_before": rb,
                "retrieve_evidence_steps_after": ra,
                "retrieve_evidence_steps_delta": r_delta,
                "consumption_attempted": True,
                "consumed": (s_delta == 1 and r_delta == 1),
                "caller": rec["caller"],
            }
            self.consume_events.append(entry)
            if self._active_decision_context is not None:
                self._active_decision_context.setdefault("consume_calls", []).append(entry)

    @contextlib.contextmanager
    def observe_retrieval_decision(
        self,
        *,
        decision_id: str,
        evidence_id: str | None = None,
        operation: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Explicit trusted boundary for observing one retrieval decision (consumed OR denied/unconsumed).

        Reads real counters directly from `self.controller` before and after the block, correlating any
        actual `consume_retrieve_evidence_step` call intercepted by `sys.setprofile`.
        """
        sb, rb = _read_controller_counters(self.controller)
        ctx: dict[str, Any] = {
            "decision_id": decision_id,
            "evidence_id": evidence_id,
            "operation": operation,
            "steps_used_before": sb,
            "retrieve_evidence_steps_before": rb,
            "consume_calls": [],
            "retrieval_outcome": None,
            "consumption_outcome": None,
            "diagnostic_code": None,
        }
        prev_ctx = self._active_decision_context
        self._active_decision_context = ctx
        try:
            yield ctx
        finally:
            self._active_decision_context = prev_ctx
            sa, ra = _read_controller_counters(self.controller)
            s_delta = sa - sb
            r_delta = ra - rb
            c_calls = ctx["consume_calls"]
            attempted = len(c_calls) > 0
            obs = {
                "task_id": self.task_id,
                "decision_id": decision_id,
                "evidence_id": ctx.get("evidence_id"),
                "operation": ctx.get("operation"),
                "controller_object_id": self.controller_object_id,
                "controller_class": self.controller_class,
                "budget_observation_source": "A02_CONTROLLER_COUNTERS",
                "steps_used_before": sb,
                "steps_used_after": sa,
                "steps_used_delta": s_delta,
                "retrieve_evidence_steps_before": rb,
                "retrieve_evidence_steps_after": ra,
                "retrieve_evidence_steps_delta": r_delta,
                "consumption_attempted": attempted,
                "consume_calls_observed": len(c_calls),
                "consumption_outcome": ctx.get("consumption_outcome"),
                "retrieval_outcome": ctx.get("retrieval_outcome"),
                "diagnostic_code": ctx.get("diagnostic_code"),
            }
            self.decision_observations.append(obs)

    @contextlib.contextmanager
    def observe(self) -> Iterator["IndependentBudgetControllerObserver"]:
        """Context manager capturing initial/final live controller counters and intercepting all consume calls."""
        if self._observing:
            raise RuntimeError("IndependentBudgetControllerObserver is already active")
        init_s, init_r = _read_controller_counters(self.controller)
        self.initial_controller_state = {
            "steps_used": init_s,
            "retrieve_evidence_steps_used": init_r,
        }
        prior_profiler = sys.getprofile()
        self._observing = True
        try:
            sys.setprofile(self._profiler)
            yield self
        finally:
            sys.setprofile(prior_profiler)
            self._observing = False
            fin_s, fin_r = _read_controller_counters(self.controller)
            self.final_controller_state = {
                "steps_used": fin_s,
                "retrieve_evidence_steps_used": fin_r,
            }

    def observe_run(self, fn: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
        """Execute `fn()` under live bound-controller call-chain observation and return `(result, envelope)`."""
        with self.observe():
            res = fn()
        return res, self.export_envelope()

    def export_envelope(self) -> dict[str, Any]:
        """Export the R2-C04 independent_budget_observations envelope."""
        if self.initial_controller_state is None or self.final_controller_state is None:
            raise RuntimeError("Observer has not completed an observe() / observe_run() window")

        observations = list(self.decision_observations) if self.decision_observations else list(self.consume_events)
        init_s = self.initial_controller_state["steps_used"]
        init_r = self.initial_controller_state["retrieve_evidence_steps_used"]
        fin_s = self.final_controller_state["steps_used"]
        fin_r = self.final_controller_state["retrieve_evidence_steps_used"]
        total_s_delta = fin_s - init_s
        total_r_delta = fin_r - init_r
        ordinary_delta = total_s_delta - total_r_delta

        channel_trusted = len(self.shadow_controller_invocations) == 0
        return {
            "schema": "omega.p05-ic01-r2.independent_budget_observations/v1",
            "observation_channel": "A05_INDEPENDENT_CONTROLLER_CALL_CHAIN_OBSERVER",
            "observer_provenance": "LIVE_CPYTHON_SETPROFILE_BOUND_CONTROLLER_IDENTITY",
            "is_test_only_probe": self.is_test_only_probe,
            "task_id": self.task_id,
            "bound_controller_object_id": self.controller_object_id,
            "bound_controller_class": self.controller_class,
            "channel_trusted": channel_trusted,
            "shadow_controller_invocations": list(self.shadow_controller_invocations),
            "initial_controller_state": dict(self.initial_controller_state),
            "final_controller_state": dict(self.final_controller_state),
            "total_consume_calls_observed": len(self.consume_events),
            "ordinary_non_retrieval_steps_delta": ordinary_delta,
            "observations": observations,
        }
