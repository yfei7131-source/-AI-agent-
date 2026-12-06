"""Runtime exception hierarchy for A01.AgentRuntime and A01.ModelAdapterBoundary."""

from __future__ import annotations

from typing import Any


class RuntimeContractError(RuntimeError):
    """Base exception for A01 runtime contract or invariant violations."""


class MissingDependencyError(RuntimeContractError):
    """Raised fail-closed when a mandatory security/execution/persistence/evaluation dependency is absent."""


class InvalidStateTransitionError(RuntimeContractError):
    """Raised when an illegal FSM transition or transition out of a terminal state is attempted."""


class BudgetExceededError(RuntimeContractError):
    """Raised when step, wall-clock, retry, token, cost, or byte-cap budget is exhausted."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class BudgetEstimationError(RuntimeContractError):
    """Raised fail-closed when token upper bound or pricing cannot be reliably computed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class AnomalousBillingError(RuntimeContractError):
    """Raised when post-call billing exceeds conservative pre-call upper bounds."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class ExternalModelBlockedError(RuntimeContractError):
    """Raised fail-closed when Layer 2 real external models or P03 upstream engines are blocked."""

    def __init__(self, reason: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(reason)
        self.details: dict[str, Any] = dict(details or {})


class CorruptedPersistenceError(RuntimeContractError):
    """Raised when WAL, checkpoint, or trace persistence fails integrity verification on resume."""


class PinnedBudgetOverflowError(RuntimeContractError):
    """Raised fail-closed when A04 pinned control-plane context exceeds effective hard byte cap."""

    def __init__(self, message: str, code: str = "PINNED_BUDGET_OVERFLOW") -> None:
        super().__init__(message)
        self.code = code


class SimulatedCrashInterrupt(RuntimeError):
    """Test-only deterministic crash interrupt propagated after checkpoint persistence."""


__all__ = [
    "AnomalousBillingError",
    "BudgetEstimationError",
    "BudgetExceededError",
    "CorruptedPersistenceError",
    "ExternalModelBlockedError",
    "InvalidStateTransitionError",
    "MissingDependencyError",
    "PinnedBudgetOverflowError",
    "RuntimeContractError",
    "SimulatedCrashInterrupt",
]
