"""Fail-closed exceptions for A04.ContextManagerContract."""

from __future__ import annotations


class InvalidTaskIdError(ValueError):
    """Raised fail-closed when task_id violates ^[A-Za-z0-9._-]{1,64}$ or contains traversal."""

    error_code: str = "INVALID_TASK_ID"


class CrossTaskAccessError(PermissionError):
    """Raised fail-closed on any cross-task evidence or anchor access attempt."""

    error_code: str = "CROSS_TASK_ACCESS_DENIED"


class CorruptedContextError(RuntimeError):
    """Raised fail-closed when snapshot_sha256, contract_sha256, evidence blob, or anchor fails checks."""

    error_code: str = "CORRUPTED_CONTEXT_EVIDENCE"


class EvidenceNotFoundError(KeyError):
    """Raised when an evidence_id does not exist in the active task namespace."""

    error_code: str = "EVIDENCE_NOT_FOUND"


class PinnedBudgetOverflowError(RuntimeError):
    """Raised fail-closed when immutable control_plane + pinned_facts exceed effective_hard_cap_bytes."""

    error_code: str = "PINNED_BUDGET_OVERFLOW"


class RetrieveEvidenceDeniedError(PermissionError):
    """Raised fail-closed when opt-in RETRIEVE_EVIDENCE violates admission, budget, or byte-cap gates."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(f"{reason_code}: {message}")
        self.error_code = reason_code
