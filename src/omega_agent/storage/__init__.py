"""A04.StateStoreWALContract formal P05 candidate implementation."""

from __future__ import annotations

from .exceptions import (
    CorruptedPersistenceError,
    PersistenceLockError,
    RecoveryOrderError,
    SideEffectReconciliationError,
)
from .redaction import (
    canonical_bytes,
    canonical_json,
    canonical_sha256,
    redact_secrets,
    sha256_bytes,
    validate_task_id,
)
from .state_store import (
    ALLOWED_TRACE_EVENTS,
    NON_M_REG_CONTEXT_TRACE_EVENTS,
    RECOVERY_PHASE_ORDER,
    STANDARD_M7_TRACE_EVENTS,
    OrderedRecoveryResult,
    StateStore,
    StateStoreWAL,
)

__all__ = [
    "ALLOWED_TRACE_EVENTS",
    "CorruptedPersistenceError",
    "NON_M_REG_CONTEXT_TRACE_EVENTS",
    "OrderedRecoveryResult",
    "PersistenceLockError",
    "RECOVERY_PHASE_ORDER",
    "RecoveryOrderError",
    "STANDARD_M7_TRACE_EVENTS",
    "SideEffectReconciliationError",
    "StateStore",
    "StateStoreWAL",
    "canonical_bytes",
    "canonical_json",
    "canonical_sha256",
    "redact_secrets",
    "sha256_bytes",
    "validate_task_id",
]
