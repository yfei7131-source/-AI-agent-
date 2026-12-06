"""Shared protocols, canonical interface metadata, and fail-closed helpers for A02 security modules.

Owned exclusively by Window A02 (P05-01-A02).
Does NOT redefine or duplicate A01 public contract types (contracts.py); interoperates cleanly
both standalone (PEP 420 namespace package) and when overlaid with A01's P05-A01-TYPES-READY
`omega_agent.contracts` module or historical R4 `contracts.py` types.
"""

from __future__ import annotations

from enum import Enum
import threading
from typing import Any, Protocol, runtime_checkable

INTERFACE_VERSIONS: dict[str, str] = {
    "A02.SecurityPolicy": "1.0.0-candidate",
    "A02.ApprovalAuthorityContract": "1.0.0-candidate",
    "A02.BudgetControllerContract": "1.0.0-candidate",
    "A02.SandboxIsolationContract": "1.0.0-candidate",
    "A02.ConfinedPathGuardContract": "1.0.0-candidate",
}

CANONICAL_RISK_TIERS: tuple[str, ...] = (
    "R0_READONLY",
    "R1_LOCAL_WRITE",
    "R2_APPROVAL_REQUIRED",
    "R3_FORBIDDEN",
)

CANONICAL_RISK_TIER_SET: frozenset[str] = frozenset(CANONICAL_RISK_TIERS)

VALID_SANDBOX_MOUNT_MODES: frozenset[str] = frozenset({"READ_ONLY", "READ_WRITE"})

TERMINAL_RUNTIME_STATES: frozenset[str] = frozenset({"SUCCEEDED", "FAILED", "CANCELLED"})


class SecurityComponentMissingError(RuntimeError):
    """Fail-closed error raised when a required security component or hook is absent/malformed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@runtime_checkable
class CancellationTokenProtocol(Protocol):
    """Cooperative cancellation protocol aligned with A01.AgentRuntime contract (IC01-CF-08)."""

    def is_cancelled(self) -> bool:
        ...

    def reason(self) -> str | None:
        ...


@runtime_checkable
class ApprovalReceiptStoreProtocol(Protocol):
    """Runtime-injected A04.StateStoreWALContract subset required by ApprovalAuthorityContract."""

    def claim_approval_atomic(self, grant_id: str, public_audit_view: dict[str, Any]) -> bool:
        ...


class SimpleCancellationToken:
    """Thread-safe pure-stdlib cooperative CancellationToken implementation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancelled = False
        self._reason: str | None = None

    def cancel(self, reason: str = "CANCELLED_BY_CALLER") -> None:
        with self._lock:
            if not self._cancelled:
                self._cancelled = True
                self._reason = str(reason) if reason else "CANCELLED_BY_CALLER"

    def is_cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    def reason(self) -> str | None:
        with self._lock:
            return self._reason


def normalize_risk_tier(value: Any) -> str:
    """Normalize a RiskTier enum member or canonical string; fail closed on unknown values."""
    if isinstance(value, Enum):
        raw = value.value
    else:
        raw = value
    if isinstance(raw, str) and raw in CANONICAL_RISK_TIER_SET:
        return raw
    raise ValueError(f"Unknown or malformed RiskTier: {value!r}")


def preserve_risk_tier_type(tier_str: str, reference_value: Any = None) -> Any:
    """Return canonical tier string, preserving caller's RiskTier str-Enum class if supplied."""
    canonical = normalize_risk_tier(tier_str)
    if isinstance(reference_value, Enum) and isinstance(reference_value, str):
        try:
            return type(reference_value)(canonical)
        except ValueError:
            pass
    return canonical


def normalize_terminal_state(value: Any) -> str | None:
    """Normalize optional RuntimeState enum or string."""
    if value is None:
        return None
    if isinstance(value, Enum):
        raw = value.value
    else:
        raw = value
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Invalid runtime state: {value!r}")
    return raw


def check_cancel_token(cancel_token: CancellationTokenProtocol | None) -> tuple[bool, str | None]:
    """Check an optional cooperative CancellationToken; fail closed if token object is malformed."""
    if cancel_token is None:
        return False, None
    is_cancelled_fn = getattr(cancel_token, "is_cancelled", None)
    if not callable(is_cancelled_fn):
        raise SecurityComponentMissingError(
            "INVALID_CANCEL_TOKEN",
            "Fail-closed: cancel_token must expose callable is_cancelled()",
        )
    try:
        cancelled = is_cancelled_fn()
    except Exception as exc:
        raise SecurityComponentMissingError(
            "CANCEL_TOKEN_CHECK_FAILED",
            f"Fail-closed: cancel_token.is_cancelled() raised {exc!r}",
        ) from exc
    if not isinstance(cancelled, bool):
        raise SecurityComponentMissingError(
            "INVALID_CANCEL_TOKEN_RESULT",
            f"Fail-closed: cancel_token.is_cancelled() must return bool, got {type(cancelled).__name__}",
        )
    if not cancelled:
        return False, None
    reason_fn = getattr(cancel_token, "reason", None)
    reason_val: str | None = None
    if callable(reason_fn):
        try:
            raw_reason = reason_fn()
            reason_val = str(raw_reason) if raw_reason is not None else None
        except Exception:
            reason_val = "CANCELLED_REASON_UNAVAILABLE"
    return True, reason_val or "CANCELLED"


def require_security_component(
    component: Any,
    component_name: str,
    required_methods: tuple[str, ...] = (),
) -> Any:
    """Validate that a required security dependency is present and exposes required callables."""
    if component is None:
        raise SecurityComponentMissingError(
            f"MISSING_{component_name.upper()}",
            f"Fail-closed: required security component {component_name!r} is missing (None)",
        )
    missing = [m for m in required_methods if not callable(getattr(component, m, None))]
    if missing:
        raise SecurityComponentMissingError(
            f"INVALID_{component_name.upper()}",
            f"Fail-closed: security component {component_name!r} missing required methods: {missing}",
        )
    return component


__all__ = [
    "ApprovalReceiptStoreProtocol",
    "CANONICAL_RISK_TIERS",
    "CANONICAL_RISK_TIER_SET",
    "CancellationTokenProtocol",
    "INTERFACE_VERSIONS",
    "SecurityComponentMissingError",
    "SimpleCancellationToken",
    "TERMINAL_RUNTIME_STATES",
    "VALID_SANDBOX_MOUNT_MODES",
    "check_cancel_token",
    "normalize_risk_tier",
    "normalize_terminal_state",
    "preserve_risk_tier_type",
    "require_security_component",
]
