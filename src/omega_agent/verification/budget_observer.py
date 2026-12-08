"""Production independent A02 budget controller observer & A05-owned live session proof (P05-IC01-R3 / R3-C01 / R3-C02).

Strictly pure Python 3 standard library with ZERO imports into runtime/security/planning/tools/context/storage.

Implements A01's authoritative `IndependentBudgetObserverProtocol` (protocols.py blob 5a4065d5...) verbatim:
  - attach_controller(*, task_id: str, controller: Any, resumed: bool = False) -> None
  - on_model_decision(*, task_id: str, decision_id: str, action: str, evidence_id: str | None = None, operation: str | None = None) -> None
  - on_retrieve_evidence_finished(*, task_id: str, decision_id: str, read_succeeded: bool, cancelled: bool = False, diagnostic_code: str | None = None) -> None
  - finalize_observations(*, task_id: str) -> dict[str, Any]

Honest threat model (R3-C02):
  - Uses non-mutating CPython `sys.setprofile` call-chain interception + live Python object identity (`is`)
    + an A05-owned in-process completed session registry (`_LIVE_SESSION_REGISTRY`).
  - Plain serialized dicts (even with every plausible provenance/identity/counter field) NEVER establish
    `OFFICIAL_LIVE` verification; only a completed, unconsumed, non-expired A05 production session bound
    to the actual live controller object (`is`), task, and decision coverage can do so.
  - Explicitly does NOT claim security against arbitrary malicious code running in the same Python process,
    and does NOT invent fake cryptographic signatures or an external trust root.
"""

from __future__ import annotations

import contextlib
import copy
import sys
import threading
import time
import uuid
from typing import Any, Callable, Iterator

from .constants import IN_PROCESS_OBSERVER_THREAT_MODEL

SESSION_MODE_PRODUCTION_LIFECYCLE: str = "PRODUCTION_RUNTIME_LIFECYCLE"
SESSION_MODE_DIRECT_SCOPED_OBSERVE: str = "DIRECT_SCOPED_OBSERVE"

_SESSION_ISSUER_SENTINEL = object()
_REGISTRY_LOCK = threading.Lock()
_SESSION_SEQ = 0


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


def _validate_controller_contract(controller: Any) -> tuple[int, int]:
    if controller is None:
        raise ValueError("controller must be a real bound budget controller instance, not None")
    if not callable(getattr(controller, "consume_retrieve_evidence_step", None)):
        raise TypeError("Bound controller lacks callable consume_retrieve_evidence_step")
    return _read_controller_counters(controller)


def _frame_matches_bound_consume_method(frame: Any, bound_obj: Any) -> bool:
    """Verify the profiled frame actually executes the bound object's consume_retrieve_evidence_step code."""
    fn = getattr(type(bound_obj), "consume_retrieve_evidence_step", None)
    if fn is None:
        fn = getattr(bound_obj, "consume_retrieve_evidence_step", None)
    seen: set[int] = set()
    cur = fn
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        code = getattr(cur, "__code__", None)
        if code is frame.f_code:
            return True
        cur = getattr(cur, "__wrapped__", None) or getattr(cur, "__func__", None)
    return False


class CompletedBudgetObservationSession:
    """Immutable A05-owned live handle representing one finalized in-process budget observation session.

    Cannot be constructed directly by external callers or reconstructed from serialized dicts.
    """

    __slots__ = (
        "_session_id",
        "_task_id",
        "_session_mode",
        "_is_test_only_probe",
        "_completed",
        "_channel_trusted",
        "_call_chain_complete",
        "_uncovered_thread_detected",
        "_blocked_reason",
        "_controller_class",
        "_initial_controller_state",
        "_final_controller_state",
        "_total_model_decisions_observed",
        "_retrieve_evidence_decisions_observed",
        "_total_consume_calls_observed",
        "_completed_at_monotonic",
        "_max_age_sec",
    )

    def __init__(
        self,
        *,
        _issuer_sentinel: Any,
        session_id: str,
        task_id: str,
        session_mode: str,
        is_test_only_probe: bool,
        completed: bool,
        channel_trusted: bool,
        call_chain_complete: bool,
        uncovered_thread_detected: bool,
        blocked_reason: str | None,
        controller_class: str,
        initial_controller_state: dict[str, int],
        final_controller_state: dict[str, int],
        total_model_decisions_observed: int,
        retrieve_evidence_decisions_observed: int,
        total_consume_calls_observed: int,
        completed_at_monotonic: float,
        max_age_sec: float,
    ) -> None:
        if _issuer_sentinel is not _SESSION_ISSUER_SENTINEL:
            raise PermissionError(
                "CompletedBudgetObservationSession can only be issued by A05 "
                "IndependentBudgetControllerObserver.finalize_observations()"
            )
        self._session_id = session_id
        self._task_id = task_id
        self._session_mode = session_mode
        self._is_test_only_probe = bool(is_test_only_probe)
        self._completed = bool(completed)
        self._channel_trusted = bool(channel_trusted)
        self._call_chain_complete = bool(call_chain_complete)
        self._uncovered_thread_detected = bool(uncovered_thread_detected)
        self._blocked_reason = blocked_reason
        self._controller_class = controller_class
        self._initial_controller_state = dict(initial_controller_state)
        self._final_controller_state = dict(final_controller_state)
        self._total_model_decisions_observed = int(total_model_decisions_observed)
        self._retrieve_evidence_decisions_observed = int(retrieve_evidence_decisions_observed)
        self._total_consume_calls_observed = int(total_consume_calls_observed)
        self._completed_at_monotonic = float(completed_at_monotonic)
        self._max_age_sec = float(max_age_sec)

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def task_id(self) -> str:
        return self._task_id

    @property
    def session_mode(self) -> str:
        return self._session_mode

    @property
    def is_test_only_probe(self) -> bool:
        return self._is_test_only_probe

    @property
    def completed(self) -> bool:
        return self._completed

    @property
    def channel_trusted(self) -> bool:
        return self._channel_trusted

    @property
    def call_chain_complete(self) -> bool:
        return self._call_chain_complete

    @property
    def uncovered_thread_detected(self) -> bool:
        return self._uncovered_thread_detected

    @property
    def blocked_reason(self) -> str | None:
        return self._blocked_reason

    @property
    def controller_class(self) -> str:
        return self._controller_class

    @property
    def initial_controller_state(self) -> dict[str, int]:
        return dict(self._initial_controller_state)

    @property
    def final_controller_state(self) -> dict[str, int]:
        return dict(self._final_controller_state)

    @property
    def total_model_decisions_observed(self) -> int:
        return self._total_model_decisions_observed

    @property
    def retrieve_evidence_decisions_observed(self) -> int:
        return self._retrieve_evidence_decisions_observed

    @property
    def total_consume_calls_observed(self) -> int:
        return self._total_consume_calls_observed

    @property
    def completed_at_monotonic(self) -> float:
        return self._completed_at_monotonic

    @property
    def max_age_sec(self) -> float:
        return self._max_age_sec


class _RegisteredLiveSession:
    """Private in-process registry record binding session handle to live controller object reference."""

    __slots__ = (
        "session",
        "observer",
        "task_id",
        "bound_controller",
        "segment_controllers",
        "session_mode",
        "is_test_only_probe",
        "initial_controller_state",
        "final_controller_state",
        "envelope_snapshot",
        "observed_decision_ids",
        "observed_ordinary_decision_ids",
        "observed_retrieve_decision_ids",
        "shadow_controller_invocations",
        "untracked_consume_calls",
        "integrity_violations",
        "channel_trusted",
        "call_chain_complete",
        "uncovered_thread_detected",
        "blocked_reason",
        "resumed_from_checkpoint",
        "completed_at_monotonic",
        "max_age_sec",
        "consumed_for_official_audit",
        "invalidated",
    )

    def __init__(
        self,
        *,
        session: CompletedBudgetObservationSession,
        observer: "IndependentBudgetControllerObserver",
        task_id: str,
        bound_controller: Any,
        segment_controllers: tuple[Any, ...],
        session_mode: str,
        is_test_only_probe: bool,
        initial_controller_state: dict[str, int],
        final_controller_state: dict[str, int],
        envelope_snapshot: dict[str, Any],
        observed_decision_ids: tuple[str, ...],
        observed_ordinary_decision_ids: tuple[str, ...],
        observed_retrieve_decision_ids: tuple[str, ...],
        shadow_controller_invocations: tuple[dict[str, Any], ...],
        untracked_consume_calls: tuple[dict[str, Any], ...],
        integrity_violations: tuple[str, ...],
        channel_trusted: bool,
        call_chain_complete: bool,
        uncovered_thread_detected: bool,
        blocked_reason: str | None,
        resumed_from_checkpoint: bool,
        completed_at_monotonic: float,
        max_age_sec: float,
    ) -> None:
        self.session = session
        self.observer = observer
        self.task_id = task_id
        self.bound_controller = bound_controller
        self.segment_controllers = segment_controllers
        self.session_mode = session_mode
        self.is_test_only_probe = bool(is_test_only_probe)
        self.initial_controller_state = dict(initial_controller_state)
        self.final_controller_state = dict(final_controller_state)
        self.envelope_snapshot = copy.deepcopy(envelope_snapshot)
        self.observed_decision_ids = observed_decision_ids
        self.observed_ordinary_decision_ids = observed_ordinary_decision_ids
        self.observed_retrieve_decision_ids = observed_retrieve_decision_ids
        self.shadow_controller_invocations = shadow_controller_invocations
        self.untracked_consume_calls = untracked_consume_calls
        self.integrity_violations = integrity_violations
        self.channel_trusted = bool(channel_trusted)
        self.call_chain_complete = bool(call_chain_complete)
        self.uncovered_thread_detected = bool(uncovered_thread_detected)
        self.blocked_reason = blocked_reason
        self.resumed_from_checkpoint = bool(resumed_from_checkpoint)
        self.completed_at_monotonic = float(completed_at_monotonic)
        self.max_age_sec = float(max_age_sec)
        self.consumed_for_official_audit = False
        self.invalidated = False


_LIVE_SESSION_REGISTRY: dict[str, _RegisteredLiveSession] = {}


def _next_session_id() -> str:
    global _SESSION_SEQ
    with _REGISTRY_LOCK:
        _SESSION_SEQ += 1
        seq = _SESSION_SEQ
    return f"a05-live-obs-{seq:06d}-{uuid.uuid4().hex[:12]}"


def invalidate_observation_session(session_or_observer: Any) -> bool:
    """Explicitly invalidate/expire a registered A05 live observation session."""
    sess: CompletedBudgetObservationSession | None = None
    if isinstance(session_or_observer, CompletedBudgetObservationSession):
        sess = session_or_observer
    elif isinstance(session_or_observer, IndependentBudgetControllerObserver):
        sess = session_or_observer.completed_session
    if sess is None:
        return False
    with _REGISTRY_LOCK:
        reg = _LIVE_SESSION_REGISTRY.get(sess.session_id)
        if reg is not None and reg.session is sess:
            reg.invalidated = True
            return True
    return False


def verify_live_observation_session(
    *,
    session_or_observer: Any,
    task_id: str,
    expected_controller: Any | None = None,
    envelope: dict[str, Any] | None = None,
    require_production_lifecycle: bool = True,
    consume_session: bool = True,
    now_monotonic: float | None = None,
) -> dict[str, Any]:
    """Verify an A05-owned live completed observation session against task, controller identity, & freshness.

    NEVER accepts plain dicts, strings, or self-declared tokens.
    """
    errors: list[str] = []
    blocked = False
    blocked_reason: str | None = None
    meta: dict[str, Any] = {
        "session_present": session_or_observer is not None,
        "session_registered": False,
        "session_id": None,
        "session_mode": None,
        "is_test_only_probe": None,
        "controller_identity_verified": False,
        "controller_counters_post_finalize_matched": False,
        "channel_trusted": False,
        "call_chain_complete": False,
        "uncovered_thread_detected": False,
        "blocked": False,
        "blocked_reason": None,
        "consumed_now": False,
        "threat_model_scope": IN_PROCESS_OBSERVER_THREAT_MODEL,
        "observed_decision_ids": [],
        "observed_ordinary_decision_ids": [],
        "observed_retrieve_decision_ids": [],
        "resumed_from_checkpoint": False,
        "authoritative_envelope": None,
    }

    sess: CompletedBudgetObservationSession | None = None
    if isinstance(session_or_observer, CompletedBudgetObservationSession):
        sess = session_or_observer
    elif isinstance(session_or_observer, IndependentBudgetControllerObserver):
        if session_or_observer.aborted:
            errors.append("CF07_BUDGET_OBSERVATION_SESSION_ABORTED")
        elif session_or_observer.active and not session_or_observer.finalized:
            errors.append("CF07_BUDGET_OBSERVATION_SESSION_NOT_FINALIZED")
        sess = session_or_observer.completed_session
        if sess is None and not errors:
            errors.append("CF07_BUDGET_OBSERVATION_SESSION_NOT_FINALIZED")
    else:
        errors.append("CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION")

    if sess is None or errors:
        return {"valid": False, "errors": errors, "blocked": blocked, "meta": meta}

    now = time.monotonic() if now_monotonic is None else float(now_monotonic)
    with _REGISTRY_LOCK:
        reg = _LIVE_SESSION_REGISTRY.get(sess.session_id)
        if reg is None or reg.session is not sess:
            errors.append("CF07_BUDGET_UNREGISTERED_OR_FORGED_OBSERVATION_SESSION")
            return {"valid": False, "errors": errors, "blocked": blocked, "meta": meta}

        meta["session_registered"] = True
        meta["session_id"] = reg.session.session_id
        meta["session_mode"] = reg.session_mode
        meta["is_test_only_probe"] = reg.is_test_only_probe
        meta["channel_trusted"] = reg.channel_trusted
        meta["call_chain_complete"] = reg.call_chain_complete
        meta["uncovered_thread_detected"] = reg.uncovered_thread_detected
        meta["blocked_reason"] = reg.blocked_reason
        meta["observed_decision_ids"] = list(reg.observed_decision_ids)
        meta["observed_ordinary_decision_ids"] = list(reg.observed_ordinary_decision_ids)
        meta["observed_retrieve_decision_ids"] = list(reg.observed_retrieve_decision_ids)
        meta["resumed_from_checkpoint"] = reg.resumed_from_checkpoint
        meta["authoritative_envelope"] = copy.deepcopy(reg.envelope_snapshot)

        if reg.invalidated:
            errors.append(f"CF07_BUDGET_OBSERVATION_SESSION_EXPIRED:invalidated:{reg.session.session_id}")
        elif (now - reg.completed_at_monotonic) > reg.max_age_sec or (now < reg.completed_at_monotonic - 1e-6):
            reg.invalidated = True
            errors.append(
                f"CF07_BUDGET_OBSERVATION_SESSION_EXPIRED:age={round(now - reg.completed_at_monotonic, 4)}s>max={reg.max_age_sec}s"
            )

        if reg.consumed_for_official_audit:
            errors.append(f"CF07_BUDGET_OBSERVATION_SESSION_REUSED:{reg.session.session_id}")

        if reg.task_id != task_id:
            errors.append(
                f"CF07_BUDGET_OBSERVATION_SESSION_TASK_MISMATCH:session_task={reg.task_id!r},expected={task_id!r}"
            )

        if require_production_lifecycle:
            if reg.is_test_only_probe:
                errors.append("CF07_BUDGET_TEST_ONLY_OBSERVER_REJECTED_FOR_OFFICIAL_LIVE")
            if reg.session_mode != SESSION_MODE_PRODUCTION_LIFECYCLE:
                errors.append(
                    f"CF07_BUDGET_DIRECT_OBSERVE_NOT_PRODUCTION_LIFECYCLE:mode={reg.session_mode}"
                )

        # Actual Python object identity check (`is`), NOT numeric id() string/int!
        if expected_controller is None:
            if require_production_lifecycle:
                errors.append("CF07_BUDGET_MISSING_EXPECTED_CONTROLLER_OBJECT")
        else:
            if expected_controller is not reg.bound_controller:
                errors.append(
                    f"CF07_BUDGET_CONTROLLER_OBJECT_IDENTITY_MISMATCH:"
                    f"expected_type={type(expected_controller).__name__},bound_type={type(reg.bound_controller).__name__}"
                )
            else:
                meta["controller_identity_verified"] = True
                try:
                    live_s, live_r = _read_controller_counters(expected_controller)
                except TypeError as exc:
                    errors.append(f"CF07_BUDGET_EXPECTED_CONTROLLER_INVALID_COUNTERS:{exc}")
                else:
                    exp_s = reg.final_controller_state["steps_used"]
                    exp_r = reg.final_controller_state["retrieve_evidence_steps_used"]
                    if live_s != exp_s or live_r != exp_r:
                        errors.append(
                            f"CF07_BUDGET_POST_FINALIZE_CONTROLLER_MUTATION:"
                            f"live=({live_s},{live_r})!=finalized=({exp_s},{exp_r})"
                        )
                    else:
                        meta["controller_counters_post_finalize_matched"] = True

        # Boundary / call-chain / thread coverage checks (fail-closed -> BLOCKED)
        if reg.uncovered_thread_detected or not reg.call_chain_complete or reg.blocked_reason is not None:
            blocked = True
            blocked_reason = reg.blocked_reason or "UNCOVERED_THREAD_OR_INCOMPLETE_CALL_CHAIN"
            meta["blocked"] = True
            meta["blocked_reason"] = blocked_reason
            errors.append(f"CF07_BUDGET_OBSERVER_BLOCKED_UNCOVERED_THREAD_OR_CALL_CHAIN:{blocked_reason}")

        if not reg.channel_trusted:
            errors.append("CF07_BUDGET_SHADOW_OR_UNTRUSTED_CONTROLLER_CHANNEL")
        if reg.shadow_controller_invocations:
            errors.append(f"CF07_BUDGET_SHADOW_CONTROLLER_INVOKED:count={len(reg.shadow_controller_invocations)}")
        if reg.untracked_consume_calls:
            errors.append(f"CF07_BUDGET_UNTRACKED_HIDDEN_CONSUME_CALLS:count={len(reg.untracked_consume_calls)}")
        for viol in reg.integrity_violations:
            errors.append(f"CF07_BUDGET_SESSION_INTEGRITY_VIOLATION:{viol}")

        # Envelope tampering check against sealed authoritative session snapshot
        if envelope is not None:
            if not isinstance(envelope, dict):
                errors.append("CF07_BUDGET_ENVELOPE_TAMPERED_VS_LIVE_SESSION:non_dict")
            else:
                auth = reg.envelope_snapshot
                for key in (
                    "task_id",
                    "initial_controller_state",
                    "final_controller_state",
                    "observations",
                    "total_consume_calls_observed",
                    "total_model_decisions_observed",
                    "retrieve_evidence_decisions_observed",
                    "channel_trusted",
                    "call_chain_complete",
                    "is_test_only_probe",
                ):
                    if key in auth and envelope.get(key) != auth.get(key):
                        errors.append(f"CF07_BUDGET_ENVELOPE_TAMPERED_VS_LIVE_SESSION:field={key}")

        # Consume session on official audit verification attempt so it cannot be replayed
        if consume_session and not reg.consumed_for_official_audit and not reg.invalidated:
            reg.consumed_for_official_audit = True
            meta["consumed_now"] = True

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "blocked": blocked,
        "meta": meta,
    }


class IndependentBudgetControllerObserver:
    """Production A05 independent A02 budget controller observer implementing A01's 4-method ABI.

    Supports:
    1. Production Runtime lifecycle (R3-C01, exact A01 IndependentBudgetObserverProtocol ABI):
         observer = create_production_budget_observer()  # or IndependentBudgetControllerObserver()
         observer.attach_controller(task_id=..., controller=budget, resumed=...)
         observer.on_model_decision(task_id=..., decision_id=..., action=..., evidence_id=..., operation=...)
         observer.on_retrieve_evidence_finished(task_id=..., decision_id=..., read_succeeded=..., cancelled=..., diagnostic_code=...)
         envelope = observer.finalize_observations(task_id=...)
         # Cleanup guarantee on exception/cancellation:
         observer.abort_observation(task_id=..., reason=...)  # or use `with observer:`
    2. Legacy direct scoped diagnostics (`observe()` / `observe_retrieval_decision()` / `observe_run()`):
         Preserved for scoped diagnostics/regression only; NEVER automatically grants `OFFICIAL_LIVE`.
    """

    def __init__(
        self,
        *,
        task_id: str | None = None,
        controller: Any | None = None,
        is_test_only_probe: bool = False,
        session_max_age_sec: float = 300.0,
    ) -> None:
        if (task_id is None) != (controller is None):
            raise ValueError(
                "Provide EITHER neither task_id/controller (for attach_controller lifecycle) "
                "OR both task_id and controller (for pre-bound mode)"
            )
        if not isinstance(session_max_age_sec, (int, float)) or isinstance(session_max_age_sec, bool) or session_max_age_sec <= 0:
            raise ValueError(f"session_max_age_sec must be positive number, got {session_max_age_sec!r}")

        self._prebound_task_id: str | None = None
        self._prebound_controller: Any | None = None
        if task_id is not None:
            if not isinstance(task_id, str) or not task_id.strip():
                raise ValueError("task_id must be a non-empty string")
            _validate_controller_contract(controller)
            self._prebound_task_id = task_id
            self._prebound_controller = controller

        self.task_id: str | None = self._prebound_task_id
        self.controller: Any | None = self._prebound_controller
        self.controller_object_id: int | None = id(controller) if controller is not None else None
        self.controller_class: str = (
            f"{type(controller).__module__}.{type(controller).__name__}" if controller is not None else "UNATTACHED"
        )
        self.is_test_only_probe: bool = bool(is_test_only_probe)
        self.session_max_age_sec: float = float(session_max_age_sec)

        self.initial_controller_state: dict[str, int] | None = None
        self.final_controller_state: dict[str, int] | None = None
        self.consume_events: list[dict[str, Any]] = []
        self.decision_observations: list[dict[str, Any]] = []
        self.shadow_controller_invocations: list[dict[str, Any]] = []
        self.untracked_consume_calls: list[dict[str, Any]] = []
        self.integrity_violations: list[str] = []

        self._segments: list[dict[str, Any]] = []
        self._segment_controllers: list[Any] = []
        self._active_segment: dict[str, Any] | None = None
        self._model_decisions: list[dict[str, Any]] = []
        self._seen_decision_ids: set[str] = set()
        self._active_retrieval_decision: dict[str, Any] | None = None

        self._active_consume_stack: list[dict[str, Any]] = []
        self._active_decision_context: dict[str, Any] | None = None
        self._observing: bool = False
        self._finalized: bool = False
        self._aborted: bool = False
        self._abort_reason: str | None = None
        self._resumed_seen: bool = False
        self._session_mode: str = SESSION_MODE_PRODUCTION_LIFECYCLE
        self._attach_thread_id: int | None = None
        self._prior_profiler: Any = None
        self._installed_profiler_fn: Any = None
        self._profiler_installed: bool = False

        self._channel_trusted: bool = True
        self._call_chain_complete: bool = True
        self._uncovered_thread_detected: bool = False
        self._blocked_reason: str | None = None
        self._completed_session: CompletedBudgetObservationSession | None = None

    @property
    def active(self) -> bool:
        return self._observing

    @property
    def finalized(self) -> bool:
        return self._finalized

    @property
    def aborted(self) -> bool:
        return self._aborted

    @property
    def completed_session(self) -> CompletedBudgetObservationSession | None:
        return self._completed_session

    def _restore_profiler(self) -> None:
        if self._profiler_installed:
            try:
                cur = sys.getprofile()
                if cur is self._installed_profiler_fn or cur == self._installed_profiler_fn:
                    sys.setprofile(self._prior_profiler)
            finally:
                self._profiler_installed = False
                self._installed_profiler_fn = None
                self._prior_profiler = None

    def _install_profiler(self) -> None:
        existing = sys.getprofile()
        if existing is not None and existing is not self._installed_profiler_fn and existing != self._installed_profiler_fn:
            self._channel_trusted = False
            self._call_chain_complete = False
            self._blocked_reason = "INCOMPATIBLE_EXISTING_PROFILER_ACTIVE"
            self.integrity_violations.append("INCOMPATIBLE_EXISTING_PROFILER_ACTIVE")
            raise RuntimeError(
                "INCOMPATIBLE_EXISTING_PROFILER_ACTIVE: refusing to silently overwrite active sys.setprofile hook"
            )
        self._prior_profiler = existing
        prof_fn = self._profiler
        self._installed_profiler_fn = prof_fn
        sys.setprofile(prof_fn)
        self._profiler_installed = True

    def _profiler(self, frame: Any, event: str, arg: Any) -> None:
        del arg
        if frame.f_code.co_name != "consume_retrieve_evidence_step":
            return

        f_self = frame.f_locals.get("self")
        if f_self is None:
            return

        # Verify actual bound method code object (prevents unrelated free-function name collision)
        if not _frame_matches_bound_consume_method(frame, f_self):
            return

        if f_self is not self.controller:
            if event == "call":
                self._channel_trusted = False
                self.shadow_controller_invocations.append(
                    {
                        "function": "consume_retrieve_evidence_step",
                        "observed_object_id": id(f_self),
                        "observed_class": f"{type(f_self).__module__}.{type(f_self).__name__}",
                        "expected_object_id": self.controller_object_id,
                        "caller": frame.f_back.f_code.co_name if frame.f_back is not None else "<root>",
                    }
                )
            return

        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            self._uncovered_thread_detected = True
            self._call_chain_complete = False
            self._channel_trusted = False
            self._blocked_reason = "UNCOVERED_THREAD_CONSUME_CALL"
            return

        if event == "call":
            sb, rb = _read_controller_counters(self.controller)
            dec_id = None
            ev_id = None
            op_name = None
            inside_tracked_decision = False
            if self._active_retrieval_decision is not None:
                dec_id = self._active_retrieval_decision.get("decision_id")
                ev_id = self._active_retrieval_decision.get("evidence_id")
                op_name = self._active_retrieval_decision.get("operation")
                inside_tracked_decision = True
            elif self._active_decision_context is not None:
                dec_id = self._active_decision_context.get("decision_id")
                ev_id = self._active_decision_context.get("evidence_id")
                op_name = self._active_decision_context.get("operation")
                inside_tracked_decision = True

            if dec_id is None:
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
                    "inside_tracked_decision": inside_tracked_decision,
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
            if self._active_retrieval_decision is not None:
                self._active_retrieval_decision["consume_calls"].append(entry)
            elif self._active_decision_context is not None:
                self._active_decision_context.setdefault("consume_calls", []).append(entry)
            elif self._session_mode == SESSION_MODE_PRODUCTION_LIFECYCLE:
                # Production lifecycle requires every consume_retrieve_evidence_step to be inside an on_model_decision boundary!
                self._channel_trusted = False
                self.untracked_consume_calls.append(entry)

    # =========================================================================
    # Authoritative A01 IndependentBudgetObserverProtocol ABI (4 keyword-only methods)
    # =========================================================================

    def attach_controller(
        self,
        *,
        task_id: str,
        controller: Any,
        resumed: bool = False,
    ) -> None:
        """Bind the live A02 controller object, capture true initial baseline, and arm observation."""
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id must be a non-empty string")
        if self._finalized:
            raise RuntimeError("OBSERVER_SESSION_ALREADY_FINALIZED: create a new production observer per task run")
        if self._aborted:
            raise RuntimeError("OBSERVER_SESSION_ALREADY_ABORTED: aborted observer cannot be reused")

        init_s, init_r = _validate_controller_contract(controller)

        if self._prebound_task_id is not None and task_id != self._prebound_task_id:
            self.integrity_violations.append(
                f"PREBOUND_TASK_ID_MISMATCH:got={task_id!r},expected={self._prebound_task_id!r}"
            )
            raise ValueError(
                f"OBSERVER_PREBOUND_TASK_ID_MISMATCH: got {task_id!r}, expected {self._prebound_task_id!r}"
            )
        if self._prebound_controller is not None and not resumed and controller is not self._prebound_controller:
            self.integrity_violations.append("UNEXPECTED_PREBOUND_CONTROLLER_REPLACEMENT")
            raise RuntimeError("OBSERVER_UNEXPECTED_CONTROLLER_REPLACEMENT: controller does not match prebound object")

        if self._observing:
            if task_id != self.task_id:
                self.integrity_violations.append(
                    f"CROSS_TASK_ACTIVE_SESSION:active={self.task_id!r},new={task_id!r}"
                )
                raise RuntimeError(
                    f"OBSERVER_CROSS_TASK_ACTIVE_SESSION: active task {self.task_id!r} cannot attach {task_id!r}"
                )
            if not resumed:
                self.integrity_violations.append("DUPLICATE_ACTIVE_SESSION_OR_CONTROLLER_REPLACEMENT")
                raise RuntimeError(
                    "OBSERVER_DUPLICATE_ACTIVE_SESSION: attach_controller called while session is already active (resumed=False)"
                )
            if self._active_retrieval_decision is not None:
                self.integrity_violations.append("UNFINISHED_RETRIEVE_DECISION_ON_RESUME")
                raise RuntimeError(
                    "OBSERVER_UNFINISHED_RETRIEVE_DECISION_ON_RESUME: cannot resume with open RETRIEVE_EVIDENCE decision"
                )
            # Close prior pre-crash segment cleanly and verify monotonic resumed baseline
            prev_s, prev_r = _read_controller_counters(self.controller)
            if init_s < prev_s or init_r < prev_r:
                self.integrity_violations.append(
                    f"NON_MONOTONIC_RESUMED_BASELINE:new=({init_s},{init_r})<prev=({prev_s},{prev_r})"
                )
                raise ValueError(
                    f"OBSERVER_NON_MONOTONIC_RESUMED_BASELINE: resumed ({init_s},{init_r}) < prior ({prev_s},{prev_r})"
                )
            if self._active_segment is not None:
                self._active_segment["final_controller_state"] = {
                    "steps_used": prev_s,
                    "retrieve_evidence_steps_used": prev_r,
                }
            self._restore_profiler()

        self._session_mode = SESSION_MODE_PRODUCTION_LIFECYCLE
        self.task_id = task_id
        self.controller = controller
        self.controller_object_id = id(controller)
        self.controller_class = f"{type(controller).__module__}.{type(controller).__name__}"
        if resumed:
            self._resumed_seen = True

        init_snap = {"steps_used": init_s, "retrieve_evidence_steps_used": init_r}
        if self.initial_controller_state is None:
            self.initial_controller_state = dict(init_snap)

        seg = {
            "task_id": task_id,
            "resumed": bool(resumed),
            "controller_object_id": self.controller_object_id,
            "controller_class": self.controller_class,
            "initial_controller_state": dict(init_snap),
            "final_controller_state": None,
        }
        self._segments.append(seg)
        self._segment_controllers.append(controller)
        self._active_segment = seg

        self._attach_thread_id = threading.get_ident()
        try:
            self._install_profiler()
        except Exception:
            self._observing = False
            raise
        self._observing = True

    def on_model_decision(
        self,
        *,
        task_id: str,
        decision_id: str,
        action: str,
        evidence_id: str | None = None,
        operation: str | None = None,
    ) -> None:
        """Record model decision correlation for both ordinary tools and RETRIEVE_EVIDENCE."""
        if not self._observing or self._finalized or self._aborted:
            self.integrity_violations.append("ON_MODEL_DECISION_OUTSIDE_ACTIVE_SESSION")
            raise RuntimeError("OBSERVER_NOT_ACTIVE: on_model_decision requires an active attached session")
        if task_id != self.task_id:
            self._channel_trusted = False
            self.integrity_violations.append(f"CROSS_TASK_DECISION:got={task_id!r},expected={self.task_id!r}")
            raise ValueError(f"OBSERVER_CROSS_TASK_DECISION: got {task_id!r}, expected {self.task_id!r}")
        if not isinstance(decision_id, str) or not decision_id.strip():
            self._channel_trusted = False
            self.integrity_violations.append("EMPTY_DECISION_ID")
            raise ValueError("decision_id must be a non-empty string")
        if not isinstance(action, str) or not action.strip():
            self._channel_trusted = False
            self.integrity_violations.append("EMPTY_ACTION")
            raise ValueError("action must be a non-empty string")

        dec_key = decision_id.strip()
        if dec_key in self._seen_decision_ids:
            self._channel_trusted = False
            self.integrity_violations.append(f"DUPLICATE_DECISION_ID:{dec_key}")
            raise ValueError(f"OBSERVER_DUPLICATE_DECISION_ID: {dec_key!r} already observed in this session")

        if self._active_retrieval_decision is not None:
            open_id = self._active_retrieval_decision.get("decision_id")
            self._channel_trusted = False
            self.integrity_violations.append(f"UNFINISHED_RETRIEVE_DECISION:{open_id}")
            raise RuntimeError(
                f"OBSERVER_UNFINISHED_RETRIEVE_DECISION: prior RETRIEVE_EVIDENCE decision {open_id!r} was not finished"
            )

        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            self._uncovered_thread_detected = True
            self._call_chain_complete = False
            self._channel_trusted = False
            self._blocked_reason = "UNCOVERED_THREAD_CALLBACK:on_model_decision"
            self.integrity_violations.append("UNCOVERED_THREAD_CALLBACK:on_model_decision")
            raise RuntimeError(
                "OBSERVER_UNCOVERED_THREAD_BOUNDARY: on_model_decision invoked on thread not covered by profiler"
            )

        sb, rb = _read_controller_counters(self.controller)
        self._seen_decision_ids.add(dec_key)
        self._model_decisions.append(
            {
                "task_id": task_id,
                "decision_id": dec_key,
                "action": action,
                "evidence_id": evidence_id,
                "operation": operation,
                "steps_used_before": sb,
                "retrieve_evidence_steps_before": rb,
            }
        )
        if action == "RETRIEVE_EVIDENCE":
            self._active_retrieval_decision = {
                "task_id": task_id,
                "decision_id": dec_key,
                "evidence_id": evidence_id,
                "operation": operation,
                "steps_used_before": sb,
                "retrieve_evidence_steps_before": rb,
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
        """Correlate independently observed authoritative consume calls & live counters with outcome signal."""
        if not self._observing or self._finalized or self._aborted:
            self.integrity_violations.append("ON_RETRIEVE_FINISHED_OUTSIDE_ACTIVE_SESSION")
            raise RuntimeError("OBSERVER_NOT_ACTIVE: on_retrieve_evidence_finished requires an active attached session")
        if task_id != self.task_id:
            self._channel_trusted = False
            self.integrity_violations.append(f"CROSS_TASK_RETRIEVE_FINISH:got={task_id!r},expected={self.task_id!r}")
            raise ValueError(f"OBSERVER_CROSS_TASK_RETRIEVE_FINISH: got {task_id!r}, expected {self.task_id!r}")

        act = self._active_retrieval_decision
        if act is None:
            self._channel_trusted = False
            self.integrity_violations.append(f"UNMATCHED_RETRIEVE_FINISH:{decision_id}")
            raise RuntimeError(
                f"OBSERVER_UNMATCHED_RETRIEVE_FINISH: no open RETRIEVE_EVIDENCE decision for {decision_id!r}"
            )
        dec_key = decision_id.strip() if isinstance(decision_id, str) else ""
        if act["decision_id"] != dec_key:
            self._channel_trusted = False
            self.integrity_violations.append(
                f"MISMATCHED_RETRIEVE_FINISH:expected={act['decision_id']!r},got={dec_key!r}"
            )
            raise RuntimeError(
                f"OBSERVER_MISMATCHED_RETRIEVE_FINISH: expected {act['decision_id']!r}, got {dec_key!r}"
            )

        self._active_retrieval_decision = None

        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            self._uncovered_thread_detected = True
            self._call_chain_complete = False
            self._channel_trusted = False
            self._blocked_reason = "UNCOVERED_THREAD_CALLBACK:on_retrieve_evidence_finished"
            self.integrity_violations.append("UNCOVERED_THREAD_CALLBACK:on_retrieve_evidence_finished")
            raise RuntimeError(
                "OBSERVER_UNCOVERED_THREAD_BOUNDARY: on_retrieve_evidence_finished invoked on uncovered thread"
            )

        sa, ra = _read_controller_counters(self.controller)
        sb = act["steps_used_before"]
        rb = act["retrieve_evidence_steps_before"]
        sd = sa - sb
        rd = ra - rb
        calls = list(act["consume_calls"])
        prof_sd = sum(int(c["steps_used_delta"]) for c in calls)
        prof_rd = sum(int(c["retrieve_evidence_steps_delta"]) for c in calls)

        # Verify live counter delta matches profiler-intercepted call chain on covered thread!
        call_chain_matched = (sd == prof_sd) and (rd == prof_rd)
        if not call_chain_matched:
            self._call_chain_complete = False
            self._uncovered_thread_detected = True
            self._channel_trusted = False
            self._blocked_reason = "UNCOVERED_THREAD_OR_INCOMPLETE_CALL_CHAIN"
            self.integrity_violations.append(
                f"UNOBSERVED_COUNTER_DELTA:decision={dec_key}:live=({sd},{rd})!=profiler=({prof_sd},{prof_rd})"
            )

        # Independently determine retrieval phase & consumption facts (Runtime booleans are correlation signals only!)
        if not call_chain_matched:
            phase = "ANOMALOUS_CONSUMPTION"
            consumption_outcome = "UNOBSERVED_OR_UNCOVERED_THREAD_MUTATION"
            consumption_attempted = len(calls) > 0
        elif sd == 1 and rd == 1:
            consumption_attempted = True
            if cancelled:
                phase = "POST_CONSUMPTION_READ_FAILURE"
                consumption_outcome = "CONSUMED_THEN_CANCELLED"
            elif read_succeeded:
                phase = "SUCCESS"
                consumption_outcome = "CONSUMED_AND_READ_OK"
            else:
                phase = "POST_CONSUMPTION_READ_FAILURE"
                consumption_outcome = "CONSUMED_BUT_READ_FAILED"
        elif sd == 0 and rd == 0:
            consumption_attempted = len(calls) > 0
            if cancelled:
                phase = "UNCONSUMED"
                consumption_outcome = "CANCELLED_BEFORE_CONSUMPTION"
            else:
                phase = "ADMISSION_DENIED"
                consumption_outcome = (
                    "BUDGET_EXHAUSTED_BEFORE_CONSUMPTION" if len(calls) > 0 else "DENIED_BEFORE_CONSUMPTION"
                )
        else:
            phase = "ANOMALOUS_CONSUMPTION"
            consumption_outcome = "ANOMALOUS_PARTIAL_OR_MULTIPLE_CONSUMPTION"
            consumption_attempted = len(calls) > 0
            self._channel_trusted = False
            self.integrity_violations.append(f"ANOMALOUS_CONSUMPTION_DELTA:decision={dec_key}:sd={sd},rd={rd}")

        obs = {
            "task_id": task_id,
            "decision_id": dec_key,
            "evidence_id": act["evidence_id"],
            "operation": act["operation"],
            "controller_object_id": self.controller_object_id,
            "controller_class": self.controller_class,
            "budget_observation_source": "A02_CONTROLLER_COUNTERS",
            "steps_used_before": sb,
            "steps_used_after": sa,
            "steps_used_delta": sd,
            "retrieve_evidence_steps_before": rb,
            "retrieve_evidence_steps_after": ra,
            "retrieve_evidence_steps_delta": rd,
            "consumption_attempted": consumption_attempted,
            "consume_calls_observed": len(calls),
            "consumption_outcome": consumption_outcome,
            "retrieval_outcome": phase,
            "diagnostic_code": diagnostic_code,
            "call_chain_matched": call_chain_matched,
        }
        self.decision_observations.append(obs)

    def finalize_observations(self, *, task_id: str) -> dict[str, Any]:
        """End observation, restore profiler, seal A05-owned live session, and return serializable envelope."""
        try:
            if self._aborted:
                raise RuntimeError("OBSERVER_SESSION_ALREADY_ABORTED: cannot finalize an aborted session")
            if self._finalized:
                raise RuntimeError("OBSERVER_SESSION_ALREADY_FINALIZED: finalize_observations may only be called once")
            if not self._observing or self.controller is None or self.initial_controller_state is None:
                raise RuntimeError("OBSERVER_NOT_ATTACHED: attach_controller must be called before finalize_observations")
            if task_id != self.task_id:
                self._channel_trusted = False
                self.integrity_violations.append(f"CROSS_TASK_FINALIZE:got={task_id!r},expected={self.task_id!r}")
                raise ValueError(f"OBSERVER_CROSS_TASK_FINALIZE: got {task_id!r}, expected {self.task_id!r}")

            if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
                self._uncovered_thread_detected = True
                self._call_chain_complete = False
                self._channel_trusted = False
                self._blocked_reason = "UNCOVERED_THREAD_CALLBACK:finalize_observations"
                self.integrity_violations.append("UNCOVERED_THREAD_CALLBACK:finalize_observations")

            if self._active_retrieval_decision is not None:
                open_id = self._active_retrieval_decision.get("decision_id")
                self._channel_trusted = False
                self.integrity_violations.append(f"UNFINISHED_RETRIEVE_DECISION_AT_FINALIZE:{open_id}")
                self._active_retrieval_decision = None

            fin_s, fin_r = _read_controller_counters(self.controller)
            self.final_controller_state = {
                "steps_used": fin_s,
                "retrieve_evidence_steps_used": fin_r,
            }
            if self._active_segment is not None:
                self._active_segment["final_controller_state"] = dict(self.final_controller_state)

            # Verify total observed retrieval delta across all segments matches profiler-intercepted call chain
            seg_ret_delta = sum(
                int(seg["final_controller_state"]["retrieve_evidence_steps_used"])
                - int(seg["initial_controller_state"]["retrieve_evidence_steps_used"])
                for seg in self._segments
                if isinstance(seg.get("final_controller_state"), dict)
            )
            prof_ret_delta = sum(int(c["retrieve_evidence_steps_delta"]) for c in self.consume_events)
            if seg_ret_delta != prof_ret_delta:
                self._call_chain_complete = False
                self._uncovered_thread_detected = True
                self._channel_trusted = False
                if self._blocked_reason is None:
                    self._blocked_reason = "UNCOVERED_THREAD_OR_INCOMPLETE_CALL_CHAIN"
                self.integrity_violations.append(
                    f"SEGMENT_VS_PROFILER_RETRIEVAL_DELTA_MISMATCH:seg={seg_ret_delta}!=profiler={prof_ret_delta}"
                )

            if self.shadow_controller_invocations or self.untracked_consume_calls or self.integrity_violations:
                self._channel_trusted = False

            envelope = self._build_envelope_and_register_session(session_mode=SESSION_MODE_PRODUCTION_LIFECYCLE)
            self._finalized = True
            return envelope
        finally:
            self._restore_profiler()
            self._observing = False

    def abort_observation(
        self,
        *,
        task_id: str | None = None,
        reason: str = "EXCEPTION_OR_CANCEL_ABORT",
        force_invalidate: bool = False,
    ) -> None:
        """Idempotent exception/cancellation cleanup guaranteeing profiler restoration & session hygiene."""
        del task_id
        self._restore_profiler()
        self._observing = False
        self._active_retrieval_decision = None
        self._active_consume_stack.clear()
        if not self._finalized:
            self._aborted = True
            self._abort_reason = reason
            self._channel_trusted = False
            self._completed_session = None
        elif force_invalidate and self._completed_session is not None:
            invalidate_observation_session(self._completed_session)
            self._aborted = True
            self._abort_reason = reason

    def __enter__(self) -> "IndependentBudgetControllerObserver":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        del exc_val, exc_tb
        if exc_type is not None and not self._finalized:
            self.abort_observation(reason=f"EXCEPTION_ABORT:{exc_type.__name__}")
        else:
            # Always guarantee profiler is restored even if caller forgot finalize_observations
            if self._observing and not self._finalized:
                self.abort_observation(reason="CONTEXT_EXIT_WITHOUT_FINALIZE")
            else:
                self._restore_profiler()

    def _build_envelope_and_register_session(self, *, session_mode: str) -> dict[str, Any]:
        assert self.task_id is not None
        assert self.controller is not None
        assert self.initial_controller_state is not None
        assert self.final_controller_state is not None

        init_s = self.initial_controller_state["steps_used"]
        init_r = self.initial_controller_state["retrieve_evidence_steps_used"]
        fin_s = self.final_controller_state["steps_used"]
        fin_r = self.final_controller_state["retrieve_evidence_steps_used"]
        total_s_delta = fin_s - init_s
        total_r_delta = fin_r - init_r
        ordinary_delta = total_s_delta - total_r_delta

        observations = (
            [dict(o) for o in self.decision_observations]
            if (self.decision_observations or session_mode == SESSION_MODE_PRODUCTION_LIFECYCLE)
            else [dict(c) for c in self.consume_events]
        )

        observed_all_ids = tuple(d["decision_id"] for d in self._model_decisions)
        observed_ord_ids = tuple(d["decision_id"] for d in self._model_decisions if d["action"] != "RETRIEVE_EVIDENCE")
        observed_ret_ids = tuple(d["decision_id"] for d in self._model_decisions if d["action"] == "RETRIEVE_EVIDENCE")

        session_id = _next_session_id()
        completed_at = time.monotonic()

        channel_trusted = (
            self._channel_trusted
            and self._call_chain_complete
            and not self._uncovered_thread_detected
            and self._blocked_reason is None
            and len(self.shadow_controller_invocations) == 0
            and len(self.untracked_consume_calls) == 0
            and len(self.integrity_violations) == 0
        )

        envelope: dict[str, Any] = {
            "schema": "omega.p05-ic01-r3.independent_budget_observations/v2",
            "session_id": session_id,
            "session_mode": session_mode,
            "verification_provenance_note": "SERIALIZED_ENVELOPE_ALONE_CANNOT_GRANT_OFFICIAL_LIVE",
            "threat_model_scope": IN_PROCESS_OBSERVER_THREAT_MODEL,
            "observation_channel": "A05_INDEPENDENT_CONTROLLER_CALL_CHAIN_OBSERVER",
            "observer_provenance": "LIVE_CPYTHON_SETPROFILE_BOUND_CONTROLLER_IDENTITY",
            "observer_origin": (
                "A05_PRODUCTION_INDEPENDENT_BUDGET_OBSERVER"
                if not self.is_test_only_probe
                else "TEST_ONLY_A05_BUDGET_OBSERVER_PROBE"
            ),
            "is_test_only_probe": self.is_test_only_probe,
            "task_id": self.task_id,
            "controller_object_id": self.controller_object_id,
            "controller_class": self.controller_class,
            "bound_controller_object_id": self.controller_object_id,
            "bound_controller_class": self.controller_class,
            "resumed_from_checkpoint": self._resumed_seen,
            "controller_lifecycle_segments": [copy.deepcopy(s) for s in self._segments],
            "channel_trusted": channel_trusted,
            "call_chain_complete": self._call_chain_complete,
            "uncovered_thread_detected": self._uncovered_thread_detected,
            "blocked_reason": self._blocked_reason,
            "shadow_controller_invocations": [dict(x) for x in self.shadow_controller_invocations],
            "untracked_consume_calls": [dict(x) for x in self.untracked_consume_calls],
            "integrity_violations": list(self.integrity_violations),
            "initial_controller_state": dict(self.initial_controller_state),
            "final_controller_state": dict(self.final_controller_state),
            "total_model_decisions_observed": len(self._model_decisions),
            "retrieve_evidence_decisions_observed": len(observed_ret_ids),
            "total_consume_calls_observed": len(self.consume_events),
            "ordinary_non_retrieval_steps_delta": ordinary_delta,
            "observations": observations,
            "all_phase_observations": [dict(o) for o in observations],
        }

        session_obj = CompletedBudgetObservationSession(
            _issuer_sentinel=_SESSION_ISSUER_SENTINEL,
            session_id=session_id,
            task_id=self.task_id,
            session_mode=session_mode,
            is_test_only_probe=self.is_test_only_probe,
            completed=True,
            channel_trusted=channel_trusted,
            call_chain_complete=self._call_chain_complete,
            uncovered_thread_detected=self._uncovered_thread_detected,
            blocked_reason=self._blocked_reason,
            controller_class=self.controller_class,
            initial_controller_state=self.initial_controller_state,
            final_controller_state=self.final_controller_state,
            total_model_decisions_observed=len(self._model_decisions),
            retrieve_evidence_decisions_observed=len(observed_ret_ids),
            total_consume_calls_observed=len(self.consume_events),
            completed_at_monotonic=completed_at,
            max_age_sec=self.session_max_age_sec,
        )

        reg = _RegisteredLiveSession(
            session=session_obj,
            observer=self,
            task_id=self.task_id,
            bound_controller=self.controller,
            segment_controllers=tuple(self._segment_controllers) if self._segment_controllers else (self.controller,),
            session_mode=session_mode,
            is_test_only_probe=self.is_test_only_probe,
            initial_controller_state=self.initial_controller_state,
            final_controller_state=self.final_controller_state,
            envelope_snapshot=envelope,
            observed_decision_ids=observed_all_ids,
            observed_ordinary_decision_ids=observed_ord_ids,
            observed_retrieve_decision_ids=observed_ret_ids,
            shadow_controller_invocations=tuple(dict(x) for x in self.shadow_controller_invocations),
            untracked_consume_calls=tuple(dict(x) for x in self.untracked_consume_calls),
            integrity_violations=tuple(self.integrity_violations),
            channel_trusted=channel_trusted,
            call_chain_complete=self._call_chain_complete,
            uncovered_thread_detected=self._uncovered_thread_detected,
            blocked_reason=self._blocked_reason,
            resumed_from_checkpoint=self._resumed_seen,
            completed_at_monotonic=completed_at,
            max_age_sec=self.session_max_age_sec,
        )
        with _REGISTRY_LOCK:
            _LIVE_SESSION_REGISTRY[session_id] = reg
        self._completed_session = session_obj
        return envelope

    # =========================================================================
    # Legacy Direct Scoped Diagnostics API (preserved for R2 regression; NEVER grants OFFICIAL_LIVE)
    # =========================================================================

    @contextlib.contextmanager
    def observe_retrieval_decision(
        self,
        *,
        decision_id: str,
        evidence_id: str | None = None,
        operation: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Scoped direct observation boundary (for diagnostics/regression; not production Runtime lifecycle)."""
        if self.controller is None or self.task_id is None:
            raise RuntimeError("Direct observe_retrieval_decision requires pre-bound task_id and controller")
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
        """Legacy direct observation context manager (scoped diagnostics only; NEVER grants OFFICIAL_LIVE)."""
        if self.controller is None or self.task_id is None:
            raise RuntimeError("Direct observe() requires pre-bound task_id and controller")
        if self._observing:
            raise RuntimeError("IndependentBudgetControllerObserver is already active")
        self._session_mode = SESSION_MODE_DIRECT_SCOPED_OBSERVE
        init_s, init_r = _read_controller_counters(self.controller)
        self.initial_controller_state = {
            "steps_used": init_s,
            "retrieve_evidence_steps_used": init_r,
        }
        self._attach_thread_id = threading.get_ident()
        self._install_profiler()
        self._observing = True
        try:
            yield self
        finally:
            self._restore_profiler()
            self._observing = False
            fin_s, fin_r = _read_controller_counters(self.controller)
            self.final_controller_state = {
                "steps_used": fin_s,
                "retrieve_evidence_steps_used": fin_r,
            }
            ret_delta = fin_r - init_r
            prof_ret = sum(int(c["retrieve_evidence_steps_delta"]) for c in self.consume_events)
            if ret_delta != prof_ret:
                self._call_chain_complete = False
                self._uncovered_thread_detected = True
                self._channel_trusted = False
                self._blocked_reason = "UNCOVERED_THREAD_OR_INCOMPLETE_CALL_CHAIN"

    def observe_run(self, fn: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
        """Execute `fn()` under direct scoped observation (diagnostics only; NEVER grants OFFICIAL_LIVE)."""
        with self.observe():
            res = fn()
        return res, self.export_envelope()

    def export_envelope(self) -> dict[str, Any]:
        """Export serialized R3/R2 envelope from a completed direct observe() window (scoped only)."""
        if self.initial_controller_state is None or self.final_controller_state is None:
            raise RuntimeError("Observer has not completed an observe() / observe_run() window")
        return self._build_envelope_and_register_session(session_mode=SESSION_MODE_DIRECT_SCOPED_OBSERVE)


def create_production_budget_observer(
    *,
    session_max_age_sec: float = 300.0,
) -> IndependentBudgetControllerObserver:
    """Authoritative A05 production factory creating a fresh IndependentBudgetControllerObserver for one A01 task run.

    Guaranteed to:
    - satisfy A01 `IndependentBudgetObserverProtocol` (attach_controller, on_model_decision,
      on_retrieve_evidence_finished, finalize_observations);
    - run in `PRODUCTION_RUNTIME_LIFECYCLE` mode with `is_test_only_probe=False`;
    - register a single-use A05-owned `CompletedBudgetObservationSession` upon `finalize_observations(...)`.
    """
    return IndependentBudgetControllerObserver(
        is_test_only_probe=False,
        session_max_age_sec=session_max_age_sec,
    )


__all__ = [
    "CompletedBudgetObservationSession",
    "IN_PROCESS_OBSERVER_THREAT_MODEL",
    "IndependentBudgetControllerObserver",
    "SESSION_MODE_DIRECT_SCOPED_OBSERVE",
    "SESSION_MODE_PRODUCTION_LIFECYCLE",
    "create_production_budget_observer",
    "invalidate_observation_session",
    "verify_live_observation_session",
]
