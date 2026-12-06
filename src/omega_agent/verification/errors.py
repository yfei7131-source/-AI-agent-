"""Fail-closed exception hierarchy for A05 verification, auditing, and cross-window runtime tests."""

from __future__ import annotations


class VerificationError(Exception):
    """Base fail-closed error for all A05 verification modules."""


class BatchValidationError(VerificationError, ValueError):
    """Raised when batch sample identity, fixed denominators, or statistical invariants fail."""


class AuditIsolationViolationError(VerificationError):
    """Raised when static AST verification detects forbidden import coupling into product modules."""


class EvidenceIntegrityError(VerificationError):
    """Raised when raw disk trace/WAL/checkpoint/sink evidence is missing, corrupt, or tampered."""


class ImmutableGateTamperError(VerificationError):
    """Raised when D013 thresholds, L2 caps, or locked suite SHA-256 integrity checks fail."""


class WaitingForFixedInputsError(VerificationError, RuntimeError):
    """Raised when cross-window runtime integration is invoked without required peer candidates."""


class CrossWindowRuntimeGateError(VerificationError):
    """Raised when a cross-window runtime gate (CF-01..CF-08) fails verification."""


class ConfinedReadError(VerificationError):
    """Base error for confined workspace file inspection inside independent evaluator."""


class VerifierPathEscapeError(ConfinedReadError):
    """Raised when an artifact or untrusted anchor escapes sandbox root or hits symlinks/special files."""


class VerifierFileTimeoutError(ConfinedReadError):
    """Raised when a confined read or directory snapshot exceeds bounded evaluator timeout."""
