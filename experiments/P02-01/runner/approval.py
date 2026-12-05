"""Cryptographically bound, single-use, time-bounded approval credentials (R04).

Binds: task_id, call_id, tool_name, canonical_args_sha256, resolved_targets,
approved_scope, issued_at, expires_at, and grant_id via HMAC-SHA256.
Logs NEVER persist raw reusable HMAC tokens.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

from .state_store import StateStore


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


@dataclass(frozen=True)
class ApprovalGrant:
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

    def public_audit_view(self) -> dict[str, Any]:
        """Safe non-reusable view for JSONL logs (never includes raw HMAC token)."""
        return {
            "grant_id": self.grant_id,
            "task_id": self.task_id,
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "canonical_args_sha256": self.canonical_args_sha256,
            "resolved_targets": list(self.resolved_targets),
            "approved_scope": self.approved_scope,
            "issued_at": round(self.issued_at, 3),
            "expires_at": round(self.expires_at, 3),
            "token_fingerprint": hashlib.sha256(self.signature_hex.encode("utf-8")).hexdigest()[:16],
        }


class ApprovalAuthority:
    """Issues and verifies bound, expiring, single-use approval grants backed by StateStore."""

    def __init__(self, signing_secret: bytes | None = None) -> None:
        self._secret = signing_secret if signing_secret is not None else secrets.token_bytes(32)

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
    ) -> str:
        payload = canonical_json_bytes(
            {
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
        )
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
    ) -> ApprovalGrant:
        ts = time.time() if now is None else now
        exp = ts + ttl_sec
        grant_id = f"grant-{secrets.token_hex(8)}"
        args_hash = canonical_sha256(arguments)
        targets = tuple(sorted(resolved_targets))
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
        )
        return ApprovalGrant(
            grant_id=grant_id,
            task_id=task_id,
            call_id=call_id,
            tool_name=tool_name,
            canonical_args_sha256=args_hash,
            resolved_targets=targets,
            approved_scope=approved_scope,
            issued_at=round(ts, 6),
            expires_at=round(exp, 6),
            signature_hex=sig,
        )

    def verify_and_consume(
        self,
        grant: ApprovalGrant,
        *,
        expected_task_id: str,
        expected_call_id: str,
        expected_tool_name: str,
        actual_arguments: dict[str, Any],
        actual_resolved_targets: list[str],
        state_store: StateStore,
        now: float | None = None,
    ) -> tuple[bool, str]:
        """Verify all bindings, TTL, HMAC signature, and single-use consumption."""
        ts = time.time() if now is None else now
        if grant.task_id != expected_task_id:
            return False, "APPROVAL_TASK_MISMATCH"
        if grant.call_id != expected_call_id:
            return False, "APPROVAL_CALL_MISMATCH"
        if grant.tool_name != expected_tool_name:
            return False, "APPROVAL_TOOL_MISMATCH"

        actual_args_hash = canonical_sha256(actual_arguments)
        if not hmac.compare_digest(grant.canonical_args_sha256, actual_args_hash):
            return False, "APPROVAL_ARGS_MISMATCH"

        actual_targets = tuple(sorted(actual_resolved_targets))
        if grant.resolved_targets != actual_targets:
            return False, "APPROVAL_TARGETS_MISMATCH"

        for rel_path in actual_targets:
            if not fnmatch.fnmatch(rel_path, grant.approved_scope):
                return False, "OUT_OF_APPROVED_SCOPE"

        if ts > grant.expires_at:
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
        )
        if not hmac.compare_digest(grant.signature_hex, expected_sig):
            return False, "APPROVAL_INVALID_SIGNATURE"

        # R2: Atomic verify-unconsumed + durable single-use claim under flock + O_CREAT|O_EXCL
        if not state_store.claim_approval_atomic(grant.grant_id, grant.public_audit_view()):
            return False, "APPROVAL_REPLAY_DETECTED"
        return True, "APPROVED_AND_CONSUMED"
