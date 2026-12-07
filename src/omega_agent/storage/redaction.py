"""Canonical JSON hashing and secret redaction shared by A04 storage, context, and tool gateway."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_VALID_TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_SECRET_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.IGNORECASE),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{8,})\b"),
    re.compile(r"(api[_-]?key[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9._\-]{8,})", re.IGNORECASE),
    re.compile(r"\b(OMEGA_SECRET_[A-Z0-9_]{4,})\b"),
)

_SENSITIVE_KEY_TOKENS = (
    "api_key",
    "secret",
    "authorization",
    "password",
    "signature_hex",
    "raw_token",
)


def validate_task_id(task_id: str) -> str:
    """Validate task_id strictly against ^[A-Za-z0-9._-]{1,64}$ with zero traversal."""
    if (
        not isinstance(task_id, str)
        or not _VALID_TASK_ID_RE.fullmatch(task_id)
        or task_id in {".", ".."}
        or ".." in task_id
    ):
        raise ValueError(f"INVALID_TASK_ID: {task_id!r}")
    return task_id


def canonical_json(obj: Any) -> str:
    """Deterministic UTF-8 canonical JSON representation (sorted keys, compact separators, strict finite JSON)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_bytes(obj: Any) -> bytes:
    return canonical_json(obj).encode("utf-8")


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical_sha256(obj: Any) -> str:
    return sha256_bytes(canonical_bytes(obj))


def redact_secrets(value: Any, explicit_secrets: list[str] | None = None) -> Any:
    """Recursively scrub credentials, explicit secrets, and reusable HMAC signatures."""
    if isinstance(value, str):
        out = value
        for secret in explicit_secrets or []:
            if secret and len(secret) >= 4:
                out = out.replace(secret, "[REDACTED]")
        out = _SECRET_PATTERNS[0].sub(r"\1[REDACTED]", out)
        out = _SECRET_PATTERNS[1].sub("[REDACTED_KEY]", out)
        out = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]", out)
        out = _SECRET_PATTERNS[3].sub("[REDACTED_SECRET]", out)
        return out
    if isinstance(value, list):
        return [redact_secrets(item, explicit_secrets) for item in value]
    if isinstance(value, tuple):
        return [redact_secrets(item, explicit_secrets) for item in value]
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for k, v in value.items():
            kl = str(k).lower()
            if any(tok in kl for tok in _SENSITIVE_KEY_TOKENS) or (
                kl == "approval_token" and isinstance(v, str)
            ):
                redacted[k] = "[REDACTED]"
                continue
            redacted[k] = redact_secrets(v, explicit_secrets)
        return redacted
    return value
