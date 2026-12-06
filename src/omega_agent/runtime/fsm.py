"""Closed 9-state deterministic FSM implementing the 22 approved A01.AgentRuntime transitions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from omega_agent.contracts import TERMINAL_RUNTIME_STATES, RuntimeState
from omega_agent.runtime.exceptions import InvalidStateTransitionError

START_SENTINEL: str = "START"


@dataclass(frozen=True)
class TransitionSpec:
    """Single approved edge in A01.AgentRuntime::fsm_transition_table."""

    source: str  # "START" or RuntimeState.value
    target: RuntimeState
    trigger: str


# Exact 22 transitions from design/P04-PRE-A01/CONTRACT.json::A01.AgentRuntime
CANONICAL_FSM_TRANSITIONS: tuple[TransitionSpec, ...] = (
    TransitionSpec(START_SENTINEL, RuntimeState.RECEIVED, "run(resume=False)"),
    TransitionSpec(RuntimeState.RECEIVED.value, RuntimeState.PLANNING, "initial_metadata_written"),
    TransitionSpec(RuntimeState.RECEIVED.value, RuntimeState.FAILED, "corrupted_checkpoint_or_wal_on_resume"),
    TransitionSpec(START_SENTINEL, RuntimeState.RECOVERING, "run(resume=True) with valid checkpoint & WAL"),
    TransitionSpec(RuntimeState.RECOVERING.value, RuntimeState.EXECUTING, "checkpoint_resumed & budget/wall-clock restored"),
    TransitionSpec(RuntimeState.RECOVERING.value, RuntimeState.FAILED, "budget_or_timeout_or_max_retries_exhausted_on_resume"),
    TransitionSpec(RuntimeState.RECOVERING.value, RuntimeState.CANCELLED, "cancel_token_triggered"),
    TransitionSpec(RuntimeState.PLANNING.value, RuntimeState.EXECUTING, "ModelDecision.action == TOOL_CALL"),
    TransitionSpec(RuntimeState.PLANNING.value, RuntimeState.VERIFYING, "ModelDecision.action == FINISH and remaining_sec > 0"),
    TransitionSpec(
        RuntimeState.PLANNING.value,
        RuntimeState.FAILED,
        "CLARIFICATION_REQUIRED | ABORT | BudgetExceededError | INVALID_MODEL_ACTION",
    ),
    TransitionSpec(RuntimeState.PLANNING.value, RuntimeState.CANCELLED, "cancel_token_triggered"),
    TransitionSpec(
        RuntimeState.EXECUTING.value,
        RuntimeState.EXECUTING,
        "TOOL_CALL outcome OK | SKIPPED_IDEMPOTENT | non-fatal DENIED | gated RETRIEVE_EVIDENCE",
    ),
    TransitionSpec(RuntimeState.EXECUTING.value, RuntimeState.WAITING_APPROVAL, "TOOL_CALL outcome APPROVAL_REQUIRED"),
    TransitionSpec(RuntimeState.EXECUTING.value, RuntimeState.RECOVERING, "TOOL_CALL outcome ERROR"),
    TransitionSpec(RuntimeState.EXECUTING.value, RuntimeState.VERIFYING, "ModelDecision.action == FINISH and remaining_sec > 0"),
    TransitionSpec(
        RuntimeState.EXECUTING.value,
        RuntimeState.FAILED,
        "BudgetExceededError | MAX_RETRIES_EXCEEDED | fatal_tool_error | adapter_runtime_error",
    ),
    TransitionSpec(RuntimeState.EXECUTING.value, RuntimeState.CANCELLED, "cancel_token_triggered"),
    TransitionSpec(RuntimeState.WAITING_APPROVAL.value, RuntimeState.EXECUTING, "approval_response APPROVE with valid ApprovalGrant"),
    TransitionSpec(RuntimeState.WAITING_APPROVAL.value, RuntimeState.CANCELLED, "approval_response DENY | cancel_token_triggered"),
    TransitionSpec(RuntimeState.WAITING_APPROVAL.value, RuntimeState.FAILED, "approval_response TIMEOUT"),
    TransitionSpec(RuntimeState.VERIFYING.value, RuntimeState.SUCCEEDED, "claimed_success=True and Evaluator verdict == PASS"),
    TransitionSpec(RuntimeState.VERIFYING.value, RuntimeState.FAILED, "claimed_success=False or Evaluator verdict in {FAIL, UNKNOWN}"),
)

ALLOWED_STATE_TRANSITIONS: dict[str, frozenset[RuntimeState]] = {
    START_SENTINEL: frozenset({RuntimeState.RECEIVED, RuntimeState.RECOVERING}),
    RuntimeState.RECEIVED.value: frozenset({RuntimeState.PLANNING, RuntimeState.FAILED}),
    RuntimeState.RECOVERING.value: frozenset({RuntimeState.EXECUTING, RuntimeState.FAILED, RuntimeState.CANCELLED}),
    RuntimeState.PLANNING.value: frozenset(
        {RuntimeState.EXECUTING, RuntimeState.VERIFYING, RuntimeState.FAILED, RuntimeState.CANCELLED}
    ),
    RuntimeState.EXECUTING.value: frozenset(
        {
            RuntimeState.EXECUTING,
            RuntimeState.WAITING_APPROVAL,
            RuntimeState.RECOVERING,
            RuntimeState.VERIFYING,
            RuntimeState.FAILED,
            RuntimeState.CANCELLED,
        }
    ),
    RuntimeState.WAITING_APPROVAL.value: frozenset(
        {RuntimeState.EXECUTING, RuntimeState.CANCELLED, RuntimeState.FAILED}
    ),
    RuntimeState.VERIFYING.value: frozenset({RuntimeState.SUCCEEDED, RuntimeState.FAILED}),
    RuntimeState.SUCCEEDED.value: frozenset(),
    RuntimeState.FAILED.value: frozenset(),
    RuntimeState.CANCELLED.value: frozenset(),
}


def validate_transition(source: RuntimeState | str | None, target: Any) -> RuntimeState:
    """Strictly validate a state transition against the closed 9-state, 22-edge FSM."""
    if not isinstance(target, RuntimeState):
        raise InvalidStateTransitionError(
            f"Illegal target state {target!r}: only the 9 closed RuntimeState members are permitted"
        )
    if source is None or source == START_SENTINEL:
        src_key = START_SENTINEL
    elif isinstance(source, RuntimeState):
        src_key = source.value
    elif isinstance(source, str) and source in ALLOWED_STATE_TRANSITIONS:
        src_key = source
    else:
        raise InvalidStateTransitionError(f"Illegal source state {source!r}")

    if isinstance(source, RuntimeState) and source in TERMINAL_RUNTIME_STATES:
        raise InvalidStateTransitionError(
            f"Terminal state {source.value} is absorbing; transition to {target.value} is forbidden"
        )
    allowed = ALLOWED_STATE_TRANSITIONS.get(src_key, frozenset())
    if target not in allowed:
        raise InvalidStateTransitionError(
            f"Illegal FSM transition {src_key} -> {target.value}; allowed targets: "
            f"{sorted(s.value for s in allowed)}"
        )
    return target


class RuntimeStateMachine:
    """Stateful deterministic 9-state FSM enforcing all 22 approved transitions."""

    def __init__(
        self,
        *,
        initial_history: list[str] | None = None,
        on_transition: Callable[[RuntimeState, dict[str, Any]], None] | None = None,
    ) -> None:
        self._current: RuntimeState | None = None
        self._history: list[str] = list(initial_history or [])
        self._on_transition = on_transition

    @property
    def current_state(self) -> RuntimeState | None:
        return self._current

    @property
    def history(self) -> list[str]:
        return self._history

    @property
    def is_terminal(self) -> bool:
        return self._current in TERMINAL_RUNTIME_STATES

    def transition(
        self,
        target: RuntimeState,
        detail: dict[str, Any] | None = None,
    ) -> RuntimeState:
        """Validate and commit transition, invoking trace observer callback if attached."""
        validated = validate_transition(self._current, target)
        self._current = validated
        self._history.append(validated.value)
        if self._on_transition is not None:
            self._on_transition(validated, dict(detail or {}))
        return validated


__all__ = [
    "ALLOWED_STATE_TRANSITIONS",
    "CANONICAL_FSM_TRANSITIONS",
    "RuntimeStateMachine",
    "START_SENTINEL",
    "TransitionSpec",
    "validate_transition",
]
