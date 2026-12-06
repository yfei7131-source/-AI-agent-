"""Fail-closed persistence and recovery exceptions for A04.StateStoreWALContract."""

from __future__ import annotations


class PersistenceLockError(RuntimeError):
    """Raised fail-closed when OS-level single-writer locking (POSIX flock) is unavailable."""

    error_code: str = "PERSISTENCE_LOCK_UNAVAILABLE"


class CorruptedPersistenceError(RuntimeError):
    """Raised fail-closed when wal.jsonl, checkpoint.json, or trace.jsonl is truncated/corrupt/tampered."""

    error_code: str = "CORRUPTED_CHECKPOINT_OR_WAL"


class SideEffectReconciliationError(RuntimeError):
    """Raised fail-closed when WAL reconciliation encounters payload conflict, missing disk state,
    unverifiable external ambiguity, or an interrupted R2 batch_overwrite after approval consumption.
    """

    def __init__(self, reason_code: str, message: str, *, details: dict | None = None) -> None:
        super().__init__(f"{reason_code}: {message}")
        self.error_code = reason_code
        self.details = dict(details or {})


class RecoveryOrderError(RuntimeError):
    """Raised when the fixed 4-phase WAL-first recovery invariants are violated."""

    error_code: str = "RECOVERY_ORDER_VIOLATION"
