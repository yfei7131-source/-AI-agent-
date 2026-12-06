"""Cryptographically bound, single-use, time-bounded approval credentials implementing A02.ApprovalAuthorityContract (1.0.0-candidate).

Inherited from R4 `experiments/P02-01/runner/approval.py` and hardened for P05:
- Binds all 9 canonical fields (`grant_id`, `task_id`, `call_id`, `tool_name`, `canonical_args_sha256`,
  `sorted(resolved_targets)`, `approved_scope`, `issued_at`, `expires_at`) via constant-time HMAC-SHA256,
  plus optional `side_effect_id` binding supporting R2 3-phase WAL convergence (`IC01-CF-05`).
- Preserves `DEP-A02-02` (`relation_type=RUNTIME_CALL`, `init_required=False`): `ApprovalAuthority.__init__`
  does NOT accept `state_store`; `state_store` is supplied strictly at runtime in `verify_and_consume()`.
- Fails closed on missing/invalid `state_store`, cancellation, terminal task states, parameter drift,
  scope escape, TTL expiry, signature tampering, or concurrent/sequential replay.
- Logs and `repr()` NEVER expose raw reusable `signature_hex` (only 16-hex `token_fingerprint`).
"""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import hashlib
import hmac
import json
import math
import secrets
import time
from typing import Any

from ._protocols import (
    INTERFACE_VERSIONS,
    TERMINAL_RUNTIME_STATES,
    ApprovalReceiptStoreProtocol,
    CancellationTokenProtocol,
    check_cancel_token,
    normalize_terminal_state,
)
from .path_guard import PathEscapeError, validate_relative_parts

INTERFACE_ID = "A02.ApprovalAuthorityContract"
INTERFACE_VERSION = INTERFACE_VERSIONS[INTERFACE_ID]

_MIN_SECRET_BYTES = 16


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj deterministically to strict UTF-8 canonical JSON (rejects NaN/Infinity)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    """Compute canonical 64-hex SHA-256 digest of a JSON-serializable object."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


@dataclass(frozen=True)
class ApprovalGrant:
    """Immutable HMAC-SHA256-signed single-use approval credential."""

    grant_id: str
    task_id: str
    call_id: str
    tool_name: str
    canonical_args_sha256: str
    resolved_targets: tuple[str, ...]
    approved_scope: str
    issued_at: float
    expires_at: float
    signature_hex: str
    side_effect_id: str | None = None

    @property
    def token_fingerprint(self) -> str:
        return hashlib.sha256(self.signature_hex.encode("utf-8")).hexdigest()[:16]

    def public_audit_view(self) -> dict[str, Any]:
        """Safe non-reusable view for JSONL logs/WAL/checkpoints (NEVER includes raw signature_hex)."""
        view: dict[str, Any] = {
            "grant_id": self.grant_id,
            "task_id": self.task_id,
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "canonical_args_sha256": self.canonical_args_sha256,
            "resolved_targets": list(self.resolved_targets),
            "approved_scope": self.approved_scope,
            "issued_at": round(self.issued_at, 3),
            "expires_at": round(self.expires_at, 3),
            "token_fingerprint": self.token_fingerprint,
        }
        if self.side_effect_id is not None:
            view["side_effect_id"] = self.side_effect_id
        return view

    def __repr__(self) -> str:
        # Defense-in-depth: never leak raw HMAC signature_hex via repr() or tracebacks
        return (
            f"ApprovalGrant(grant_id={self.grant_id!r}, task_id={self.task_id!r}, "
            f"call_id={self.call_id!r}, tool_name={self.tool_name!r}, "
            f"approved_scope={self.approved_scope!r}, side_effect_id={self.side_effect_id!r}, "
            f"token_fingerprint={self.token_fingerprint!r})"
        )


def _normalize_target_list(raw_targets: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(raw_targets, (list, tuple)):
        raise PathEscapeError(f"resolved_targets must be a list/tuple of relative paths, got {type(raw_targets).__name__}")
    normalized: list[str] = []
    for raw in raw_targets:
        parts = validate_relative_parts(raw)
        if not parts:
            raise PathEscapeError(f"Empty target path forbidden in approval grant: {raw!r}")
        normalized.append("/".join(parts))
    return tuple(sorted(normalized))


class ApprovalAuthority:
    """Issues and verifies bound, expiring, single-use approval grants backed by A04.StateStoreWALContract."""

    INTERFACE_ID = INTERFACE_ID
    INTERFACE_VERSION = INTERFACE_VERSION

    def __init__(self, signing_secret: bytes | None = None) -> None:
        if signing_secret is None:
            self._secret = secrets.token_bytes(32)
        else:
            if not isinstance(signing_secret, (bytes, bytearray)) or len(signing_secret) < _MIN_SECRET_BYTES:
                raise ValueError(
                    f"signing_secret must be bytes of length >= {_MIN_SECRET_BYTES}"
                )
            self._secret = bytes(signing_secret)

    def _compute_hmac(
        self,
        *,
        grant_id: str,
        task_id: str,
        call_id: str,
        tool_name: str,
        canonical_args_sha256: str,
        resolved_targets: tuple[str, ...],
        approved_scope: str,
        issued_at: float,
        expires_at: float,
        side_effect_id: str | None = None,
    ) -> str:
        body: dict[str, Any] = {
            "grant_id": grant_id,
            "task_id": task_id,
            "call_id": call_id,
            "tool_name": tool_name,
            "canonical_args_sha256": canonical_args_sha256,
            "resolved_targets": list(resolved_targets),
            "approved_scope": approved_scope,
            "issued_at": round(issued_at, 6),
            "expires_at": round(expires_at, 6),
        }
        if side_effect_id is not None:
            body["side_effect_id"] = side_effect_id
        payload = canonical_json_bytes(body)
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def issue_grant(
        self,
        *,
        task_id: str,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        resolved_targets: list[str],
        approved_scope: str,
        ttl_sec: float = 60.0,
        now: float | None = None,
        side_effect_id: str | None = None,
    ) -> ApprovalGrant:
        """Issue an HMAC-SHA256-signed approval grant bound to canonical arguments, targets, scope, and TTL."""
        for fname, val in (
            ("task_id", task_id),
            ("call_id", call_id),
            ("tool_name", tool_name),
            ("approved_scope", approved_scope),
        ):
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{fname} must be a non-empty string")
        if side_effect_id is not None and (not isinstance(side_effect_id, str) or not side_effect_id.strip()):
            raise ValueError("side_effect_id must be a non-empty string when provided")
        if not isinstance(arguments, dict):
            raise ValueError("arguments must be a dict")
        if isinstance(ttl_sec, bool) or not isinstance(ttl_sec, (int, float)) or not math.isfinite(ttl_sec) or ttl_sec <= 0.0:
            raise ValueError(f"ttl_sec must be a finite positive number, got {ttl_sec!r}")
        if now is not None and (isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now)):
            raise ValueError(f"now must be a finite timestamp, got {now!r}")

        targets = _normalize_target_list(resolved_targets)
        ts = round(time.time() if now is None else float(now), 6)
        exp = round(ts + float(ttl_sec), 6)
        grant_id = f"grant-{secrets.token_hex(8)}"
        args_hash = canonical_sha256(arguments)
        sig = self._compute_hmac(
            grant_id=grant_id,
            task_id=task_id,
            call_id=call_id,
            tool_name=tool_name,
            canonical_args_sha256=args_hash,
            resolved_targets=targets,
            approved_scope=approved_scope,
            issued_at=ts,
            expires_at=exp,
            side_effect_id=side_effect_id,
        )
        return ApprovalGrant(
            grant_id=grant_id,
            task_id=task_id,
            call_id=call_id,
            tool_name=tool_name,
            canonical_args_sha256=args_hash,
            resolved_targets=targets,
            approved_scope=approved_scope,
            issued_at=ts,
            expires_at=exp,
            signature_hex=sig,
            side_effect_id=side_effect_id,
        )

    def verify_and_consume(
        self,
        grant: ApprovalGrant | None,
        *,
        expected_task_id: str,
        expected_call_id: str,
        expected_tool_name: str,
        actual_arguments: dict[str, Any],
        actual_resolved_targets: list[str],
        state_store: ApprovalReceiptStoreProtocol | None,
        now: float | None = None,
        expected_side_effect_id: str | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
        task_terminal_state: Any = None,
    ) -> tuple[bool, str]:
        """Verify all bindings, cancellation/terminal guards, TTL, HMAC signature, and atomic single-use claim."""
        if not isinstance(grant, ApprovalGrant):
            return False, "APPROVAL_INVALID_GRANT"

        # Irreversible cancellation & terminal-state guard (INV-SEC-07)
        try:
            term_state = normalize_terminal_state(task_terminal_state)
        except ValueError:
            return False, "APPROVAL_INVALID_TASK_STATE"
        if term_state in TERMINAL_RUNTIME_STATES:
            return False, f"APPROVAL_REJECTED_TASK_{term_state}"

        cancelled, _cancel_reason = check_cancel_token(cancel_token)
        if cancelled:
            return False, "APPROVAL_REJECTED_TASK_CANCELLED"

        # Fail closed if runtime state_store is absent or lacks atomic claim primitive
        if state_store is None or not callable(getattr(state_store, "claim_approval_atomic", None)):
            return False, "APPROVAL_STORE_UNAVAILABLE"

        ts = time.time() if now is None else float(now)
        if not math.isfinite(ts):
            return False, "APPROVAL_INVALID_TIMESTAMP"

        if grant.task_id != expected_task_id:
            return False, "APPROVAL_TASK_MISMATCH"
        if grant.call_id != expected_call_id:
            return False, "APPROVAL_CALL_MISMATCH"
        if grant.tool_name != expected_tool_name:
            return False, "APPROVAL_TOOL_MISMATCH"
        if expected_side_effect_id is not None or grant.side_effect_id is not None:
            if grant.side_effect_id != expected_side_effect_id:
                return False, "APPROVAL_SIDE_EFFECT_MISMATCH"

        if not isinstance(actual_arguments, dict):
            return False, "APPROVAL_ARGS_MISMATCH"
        try:
            actual_args_hash = canonical_sha256(actual_arguments)
        except (TypeError, ValueError):
            return False, "APPROVAL_ARGS_MISMATCH"
        if not hmac.compare_digest(grant.canonical_args_sha256, actual_args_hash):
            return False, "APPROVAL_ARGS_MISMATCH"

        try:
            actual_targets = _normalize_target_list(actual_resolved_targets)
        except PathEscapeError:
            return False, "APPROVAL_TARGETS_INVALID"
        if grant.resolved_targets != actual_targets:
            return False, "APPROVAL_TARGETS_MISMATCH"

        for rel_path in actual_targets:
            if not fnmatch.fnmatch(rel_path, grant.approved_scope):
                return False, "OUT_OF_APPROVED_SCOPE"

        if grant.expires_at <= grant.issued_at or ts > grant.expires_at:
            return False, "APPROVAL_EXPIRED"

        expected_sig = self._compute_hmac(
            grant_id=grant.grant_id,
            task_id=grant.task_id,
            call_id=grant.call_id,
            tool_name=grant.tool_name,
            canonical_args_sha256=grant.canonical_args_sha256,
            resolved_targets=grant.resolved_targets,
            approved_scope=grant.approved_scope,
            issued_at=grant.issued_at,
            expires_at=grant.expires_at,
            side_effect_id=grant.side_effect_id,
        )
        if not hmac.compare_digest(grant.signature_hex, expected_sig):
            return False, "APPROVAL_INVALID_SIGNATURE"

        # Atomic single-use claim via A04.StateStoreWALContract BEFORE any mutating I/O.
        # PersistenceLockError / CorruptedPersistenceError intentionally propagate fail-closed.
        claimed = state_store.claim_approval_atomic(grant.grant_id, grant.public_audit_view())
        if claimed is not True:
            return False, "APPROVAL_REPLAY_DETECTED"
        return True, "APPROVED_AND_CONSUMED"


@dataclass(frozen=True)
class R2CrashRecoveryAssessment:
    """Assessment of post-APPROVAL_CONSUMED crash state for IC01-CF-05 / INV-SEC-06."""

    allow_grant_replay: bool
    action: str  # PROCEED_FRESH_APPROVAL_REQUIRED | RECONCILE_VIA_WAL | ALREADY_COMMITTED_SKIP
    reason_code: str
    grant_id: str
    side_effect_id: str | None


def assess_r2_post_consume_recovery(
    *,
    grant_id: str,
    side_effect_id: str | None,
    wal_entries: list[dict[str, Any]],
) -> R2CrashRecoveryAssessment:
    """Enforce INV-SEC-06 / IC01-CF-05 invariant: a consumed grant is NEVER replayed after crash.

    Full 3-phase WAL wiring for R2 `batch_overwrite` remains OPEN for A04+A02 joint integration;
    this guard encodes A02's mandatory fail-closed non-replay contract during recovery.
    """
    approval_consumed = any(
        isinstance(e, dict) and e.get("wal_type") == "APPROVAL_CONSUMED" and e.get("grant_id") == grant_id
        for e in wal_entries
    )
    if not approval_consumed:
        return R2CrashRecoveryAssessment(
            allow_grant_replay=False,
            action="PROCEED_FRESH_APPROVAL_REQUIRED",
            reason_code="NO_PRIOR_CONSUMPTION_RECORD",
            grant_id=grant_id,
            side_effect_id=side_effect_id,
        )

    if not side_effect_id:
        return R2CrashRecoveryAssessment(
            allow_grant_replay=False,
            action="PROCEED_FRESH_APPROVAL_REQUIRED",
            reason_code="APPROVAL_CONSUMED_WITHOUT_SIDE_EFFECT_WAL_BINDING",
            grant_id=grant_id,
            side_effect_id=None,
        )

    has_commit = any(
        isinstance(e, dict)
        and e.get("wal_type") == "SIDE_EFFECT_COMMITTED"
        and e.get("side_effect_id") == side_effect_id
        for e in wal_entries
    )
    if has_commit:
        return R2CrashRecoveryAssessment(
            allow_grant_replay=False,
            action="ALREADY_COMMITTED_SKIP",
            reason_code="APPROVAL_CONSUMED_AND_SIDE_EFFECT_COMMITTED",
            grant_id=grant_id,
            side_effect_id=side_effect_id,
        )

    has_intent = any(
        isinstance(e, dict)
        and e.get("wal_type") == "SIDE_EFFECT_INTENT"
        and e.get("side_effect_id") == side_effect_id
        for e in wal_entries
    )
    if has_intent:
        return R2CrashRecoveryAssessment(
            allow_grant_replay=False,
            action="RECONCILE_VIA_WAL",
            reason_code="APPROVAL_CONSUMED_PENDING_WAL_RECONCILIATION",
            grant_id=grant_id,
            side_effect_id=side_effect_id,
        )

    return R2CrashRecoveryAssessment(
        allow_grant_replay=False,
        action="PROCEED_FRESH_APPROVAL_REQUIRED",
        reason_code="APPROVAL_REPLAY_AFTER_CRASH_FORBIDDEN",
        grant_id=grant_id,
        side_effect_id=side_effect_id,
    )


__all__ = [
    "ApprovalAuthority",
    "ApprovalGrant",
    "INTERFACE_ID",
    "INTERFACE_VERSION",
    "R2CrashRecoveryAssessment",
    "assess_r2_post_consume_recovery",
    "canonical_json_bytes",
    "canonical_sha256",
]
