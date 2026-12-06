"""Dependency-injection Protocols binding A01 Runtime to A02/A04/A05 contracts.

A01 defines ONLY structural interfaces here and NEVER duplicates A02 security/budget/sandbox,
A03 planning, A04 gateway/context/WAL, or A05 evaluator/audit implementations.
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
    """Optional A02.SecurityPolicy runtime admission hook."""

    def evaluate_retrieve_evidence_admission(
        self,
        *,
        supports_context_packet: bool,
        context_manager_attached: bool,
        request_task_id: str,
        active_task_id: str,
        evidence_id: str,
        requested_slice_bytes: int,
        effective_hard_cap_bytes: int,
        remaining_steps: int,
    ) -> tuple[bool, str]:
        """Return (allowed, reason_code)."""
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

    def check_time_and_steps(self) -> None: ...

    def remaining_sec(self) -> float: ...

    def elapsed_sec(self) -> float: ...

    def consume_retry_if_pending(self) -> bool: ...

    def record_tool_error(self) -> None: ...

    def record_tool_success(self) -> None: ...

    def to_checkpoint(self) -> dict[str, Any]: ...


BudgetControllerFactory = Callable[[TaskSpec, dict[str, Any]], BudgetControllerProtocol]
ApprovalHandler = Callable[[dict[str, Any], Any], dict[str, Any]]
ExternalEvaluatorFn = Callable[[TaskSpec, dict[str, Any]], VerificationReport]


@runtime_checkable
class ToolGatewayProtocol(Protocol):
    """A04.ToolGatewayContract sole execution chokepoint interface."""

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
class ContextManagerProtocol(Protocol):
    """A04.ContextManagerContract optional opt-in context & evidence interface."""

    def build_context_packet(
        self,
        *,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        hard_cap_bytes: int,
    ) -> dict[str, Any]: ...

    def retrieve_evidence(
        self,
        *,
        task_id: str,
        evidence_id: str,
        operation: str,
        max_bytes: int,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...


@runtime_checkable
class StateStoreProtocol(Protocol):
    """A04.StateStoreWALContract durable persistence interface."""

    checkpoint_path: pathlib.Path
    trace_path: pathlib.Path
    wal_path: pathlib.Path
    explicit_secrets: list[str]

    def append_trace(self, event_type: str, data: dict[str, Any]) -> None: ...

    def read_trace(self) -> list[dict[str, Any]]: ...

    def save_checkpoint(self, state: dict[str, Any]) -> None: ...

    def load_checkpoint(self) -> dict[str, Any] | None: ...

    def load_wal(self) -> list[dict[str, Any]]: ...

    def reset_artifacts(self) -> None: ...


@runtime_checkable
class IndependentAuditProtocol(Protocol):
    """Optional A05.IndependentAuditContract finalization verifier hook."""

    def reconstruct_tool_call_accounting(
        self,
        trace_events: list[dict[str, Any]],
        category: str,
    ) -> dict[str, int]: ...

    def verify_trace_evidence_chain(
        self,
        *,
        task: TaskSpec,
        result: TaskExecutionResult,
        trace_path: pathlib.Path,
        checkpoint_path: pathlib.Path,
        wal_path: pathlib.Path | None,
    ) -> Any: ...


__all__ = [
    "ApprovalAuthorityProtocol",
    "ApprovalGrantProtocol",
    "ApprovalHandler",
    "BudgetControllerFactory",
    "BudgetControllerProtocol",
    "ContextManagerProtocol",
    "ExternalEvaluatorFn",
    "IndependentAuditProtocol",
    "SecurityPolicyProtocol",
    "StateStoreProtocol",
    "ToolGatewayProtocol",
]
