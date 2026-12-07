"""A04.ContextManagerContract formal P05 candidate implementation (IC01-HIST-02 CANDIDATE)."""

from __future__ import annotations

from .evidence_store import (
    EvidenceRecord,
    TaskEvidenceStore,
    detect_content_format,
    summarize_payload_deterministically,
    validate_task_id,
)
from .exceptions import (
    CorruptedContextError,
    CrossTaskAccessError,
    EvidenceNotFoundError,
    InvalidTaskIdError,
    PinnedBudgetOverflowError,
    RetrieveEvidenceDeniedError,
)
from .isolation import (
    derive_boundary_nonce,
    detect_injection_signals,
    verify_control_data_isolation,
    wrap_untrusted_text,
)
from .manager import (
    CONTEXT_PACKET_SCHEMA_VERSION,
    RETRIEVE_EVIDENCE_PERMISSION_TIER,
    ContextManager,
    extract_deterministic_facts,
)
from .models import (
    ContentFormat,
    ErrorCategory,
    EvidenceAnchor,
    EvidenceSlice,
    PinnedFact,
    StructuredToolError,
    StructuredToolResultEnvelope,
    TaskContract,
    TrustLevel,
)

__all__ = [
    "CONTEXT_PACKET_SCHEMA_VERSION",
    "ContentFormat",
    "ContextManager",
    "CorruptedContextError",
    "CrossTaskAccessError",
    "ErrorCategory",
    "EvidenceAnchor",
    "EvidenceNotFoundError",
    "EvidenceRecord",
    "EvidenceSlice",
    "InvalidTaskIdError",
    "PinnedBudgetOverflowError",
    "PinnedFact",
    "RETRIEVE_EVIDENCE_PERMISSION_TIER",
    "RetrieveEvidenceDeniedError",
    "StructuredToolError",
    "StructuredToolResultEnvelope",
    "TaskContract",
    "TaskEvidenceStore",
    "TrustLevel",
    "derive_boundary_nonce",
    "detect_content_format",
    "detect_injection_signals",
    "extract_deterministic_facts",
    "summarize_payload_deterministically",
    "validate_task_id",
    "verify_control_data_isolation",
    "wrap_untrusted_text",
]
