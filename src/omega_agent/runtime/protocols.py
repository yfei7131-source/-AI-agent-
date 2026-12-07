"""Dependency-injection Protocols binding A01 Runtime to A02/A04/A05 contracts.

A01 defines ONLY structural interfaces here and NEVER duplicates A02 security/budget/sandbox,
A03 planning, A04 gateway/context/WAL, or A05 evaluator/audit implementations.

P05-IC01-R1-A01 convergence notes:
  - SecurityPolicyProtocol aligns directly to fixed A02@95197d7e SecurityPolicy
    `evaluate_retrieve_evidence_admission(...)` including real `budget_controller`,
    `context_manager`, `pricing`, `max_input_bytes`, `cancel_token`, and `task_terminal_state`.
  - BudgetControllerProtocol includes authoritative `consume_retrieve_evidence_step(...)`
    and `retrieve_evidence_steps_used` (IC01-GPT-02 & IC01-GPT-05).
  - ContextManagerProtocol matches real A04 ContextManager signatures directly (INT01-DEF-02).
  - DeniedApprovalFinalizerProtocol declares the shared A01/A04 internal extension
    `finalize_denied_approval(call, category, *, diagnostic_code, duration_ms) -> ToolOutcome`
    without bumping public contract versions (INT01-DEF-01 / IC-C01/02).
  - IndependentAuditProtocol binds purely to verify_trace_evidence_chain without requiring a
    duplicate second audit counter (INT01-DEF-05 / IC-C08/09).
"""

from __future__ import annotations

import pathlib
from typing import Any, Callable, Protocol, runtime_checkable

from omega_agent.contracts import TaskExecutionResult, TaskSpec, ToolCall, ToolOutcome, VerificationReport
from omega_agent.runtime.cancellation import CancellationToken


@runtime_checkable
class ApprovalGrantProtocol(Protocol):
    """A02.ApprovalAuthorityContract::ApprovalGrant minimal runtime view."""

    grant_id: str

    def public_audit_view(self) -> dict[str, Any]:
        """Return signature-free audit view safe for trace persistence."""
        ...


@runtime_checkable
class ApprovalAuthorityProtocol(Protocol):
    """A02.ApprovalAuthorityContract handle exposed via ToolGateway."""

    def issue_grant(self, *args: Any, **kwargs: Any) -> Any: ...


@runtime_checkable
class SecurityPolicyProtocol(Protocol):
    """A02.SecurityPolicy runtime admission hook (aligned with fixed A02@95197d7e)."""

    def evaluate_retrieve_evidence_admission(
        self,
        *,
        supports_context_packet: bool,
        context_manager_attached: bool,
        active_task_id: str,
        request_task_id: str,
        evidence_id: str,
        requested_slice_bytes: int,
        remaining_steps: int | None = None,
        max_input_bytes: int | None = None,
        pricing: Any | None = None,
        permission_tier: str = "R0_READONLY",
        mutates: bool = False,
        budget_controller: Any | None = None,
        context_manager: Any = None,
        cancel_token: Any | None = None,
        task_terminal_state: Any = None,
    ) -> Any:
        """Return PolicyDecision or (allowed, reason_code)."""
        ...


@runtime_checkable
class BudgetControllerProtocol(Protocol):
    """A02.BudgetControllerContract per-task controller interface."""

    steps_used: int
    tokens_used: int
    cost_usd_used: float
    retries_used: int
    failed_attempts_used: int
    max_steps: int
    max_retries: int
    max_tokens: int
    max_cost_usd: float
    retrieve_evidence_steps_used: int

    def check_time_and_steps(self) -> None: ...

    def remaining_sec(self) -> float: ...

    def elapsed_sec(self) -> float: ...

    def consume_retry_if_pending(self) -> bool: ...

    def consume_retrieve_evidence_step(
        self,
        *,
        requested_slice_bytes: int,
        pricing: Any | None = None,
        max_input_bytes: int | None = None,
        cancel_token: Any | None = None,
    ) -> int: ...

    def record_tool_error(self) -> None: ...

    def record_tool_success(self) -> None: ...

    def to_checkpoint(self) -> dict[str, Any]: ...


BudgetControllerFactory = Callable[[TaskSpec, dict[str, Any]], BudgetControllerProtocol]
ApprovalHandler = Callable[[dict[str, Any], Any], dict[str, Any]]
ExternalEvaluatorFn = Callable[[TaskSpec, dict[str, Any]], VerificationReport]


@runtime_checkable
class ToolGatewayProtocol(Protocol):
    """A04.ToolGatewayContract sole execution chokepoint & tool-lifecycle trace producer."""

    approval_authority: Any
    budget_controller: Any
    write_tool_calls: int
    audit_events: list[dict[str, Any]]

    def execute(
        self,
        call: ToolCall,
        category: str,
        cancel_token: CancellationToken | None = None,
    ) -> ToolOutcome: ...

    def submit_approval_grant(self, grant: Any) -> None: ...


@runtime_checkable
class DeniedApprovalFinalizerProtocol(Protocol):
    """Internal A01/A04 convergence extension for finalizing denied/cancelled/timed-out R2 approvals.

    Internal implementation extension only; does NOT modify official public contract versions.
    """

    def finalize_denied_approval(
        self,
        call: ToolCall,
        category: str,
        *,
        diagnostic_code: str,
        duration_ms: float,
    ) -> ToolOutcome: ...


@runtime_checkable
class ContextManagerProtocol(Protocol):
    """A04.ContextManagerContract optional opt-in context & evidence interface."""

    def build_context_packet(
        self,
        budget_max_input_bytes: int | None = None,
    ) -> dict[str, Any]: ...

    def retrieve_evidence(
        self,
        operation: str,
        evidence_id: str,
        *,
        supports_context_packet: bool,
        request_task_id: str | None = None,
        budget_controller: Any | None = None,
        security_policy: Any | None = None,
        budget_max_input_bytes: int | None = None,
        require_budget_controller: bool = True,
        max_bytes: int = 2048,
        budget_observation: dict[str, Any] | None = None,
        decision_id: str | None = None,
        emit_trace: bool = True,
        **kwargs: Any,
    ) -> Any: ...


@runtime_checkable
class IndependentBudgetObserverProtocol(Protocol):
    """Trusted A01->A05 behavioral budget observation channel (R2-C04 / R1-GPT-04).

    A05 owns the independent observer implementation and audit criteria.
    A01 owns lifecycle wiring ONLY: binding the live A02 TaskBudgetController instance,
    notifying decision boundaries (WITHOUT passing Runtime.last_budget_observations or
    counters), and delivering the finalized R2-C04 envelope (`observations`,
    `initial_controller_state`, `final_controller_state`) to A05 strict audit.
    """

    def attach_controller(
        self,
        *,
        task_id: str,
        controller: Any,
        resumed: bool = False,
    ) -> None: ...

    def on_model_decision(
        self,
        *,
        task_id: str,
        decision_id: str,
        action: str,
        evidence_id: str | None = None,
        operation: str | None = None,
    ) -> None: ...

    def on_retrieve_evidence_finished(
        self,
        *,
        task_id: str,
        decision_id: str,
        read_succeeded: bool,
        cancelled: bool = False,
        diagnostic_code: str | None = None,
    ) -> None: ...

    def finalize_observations(self, *, task_id: str) -> dict[str, Any]: ...


@runtime_checkable
class StateStoreProtocol(Protocol):
    """A04.StateStoreWALContract durable persistence interface."""

    checkpoint_path: pathlib.Path
    trace_path: pathlib.Path
    wal_path: pathlib.Path
    explicit_secrets: list[str]

    def append_trace(self, event_type: str, data: dict[str, Any]) -> Any: ...

    def read_trace(self) -> list[dict[str, Any]]: ...

    def save_checkpoint(self, state: dict[str, Any]) -> None: ...

    def load_checkpoint(self) -> dict[str, Any] | None: ...

    def load_wal(self) -> list[dict[str, Any]]: ...

    def reset_artifacts(self) -> None: ...


@runtime_checkable
class IndependentAuditProtocol(Protocol):
    """Optional A05.IndependentAuditContract finalization verifier hook (pure structural binding)."""

    def verify_trace_evidence_chain(
        self,
        *,
        task: TaskSpec,
        result: TaskExecutionResult,
        trace_path: pathlib.Path,
        checkpoint_path: pathlib.Path,
        wal_path: pathlib.Path | None,
        independent_budget_observations: dict[str, Any] | list[dict[str, Any]] | None = None,
        require_independent_budget_observation: bool = True,
    ) -> Any: ...


__all__ = [
    "ApprovalAuthorityProtocol",
    "ApprovalGrantProtocol",
    "ApprovalHandler",
    "BudgetControllerFactory",
    "BudgetControllerProtocol",
    "ContextManagerProtocol",
    "DeniedApprovalFinalizerProtocol",
    "ExternalEvaluatorFn",
    "IndependentAuditProtocol",
    "IndependentBudgetObserverProtocol",
    "SecurityPolicyProtocol",
    "StateStoreProtocol",
    "ToolGatewayProtocol",
]
