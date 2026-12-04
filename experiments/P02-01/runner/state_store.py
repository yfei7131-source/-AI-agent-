"""Durable Write-Ahead Log (WAL), atomic checkpoints, real disk reconciliation & hash-chained trace (R05/R06)."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import time
from typing import Any


class CorruptedPersistenceError(RuntimeError):
    """Fail-closed exception raised when checkpoint.json or wal.jsonl is truncated/corrupted."""


_SECRET_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.IGNORECASE),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{8,})\b"),
    re.compile(r"(api[_-]?key[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9._\-]{8,})", re.IGNORECASE),
]


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def redact_secrets(value: Any, explicit_secrets: list[str] | None = None) -> Any:
    """Recursively scrub secrets and reusable approval signatures before persistence."""
    if isinstance(value, str):
        out = value
        for secret in explicit_secrets or []:
            if secret and len(secret) >= 4:
                out = out.replace(secret, "[REDACTED]")
        out = _SECRET_PATTERNS[0].sub(r"\1[REDACTED]", out)
        out = _SECRET_PATTERNS[1].sub("[REDACTED_KEY]", out)
        out = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]", out)
        return out
    if isinstance(value, list):
        return [redact_secrets(item, explicit_secrets) for item in value]
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for k, v in value.items():
            kl = k.lower()
            if any(
                tok in kl
                for tok in ("api_key", "secret", "authorization", "password", "signature_hex", "raw_token")
            ) or (kl == "approval_token" and isinstance(v, str)):
                redacted[k] = "[REDACTED]"
                continue
            redacted[k] = redact_secrets(v, explicit_secrets)
        return redacted
    return value


class StateStore:
    """File-backed atomic checkpoint, fsync WAL, approval consumption ledger & hash-chained JSONL trace."""

    def __init__(
        self,
        artifact_dir: pathlib.Path,
        task_id: str,
        explicit_secrets: list[str] | None = None,
        file_prefix: str | None = None,
    ) -> None:
        self.artifact_dir = pathlib.Path(artifact_dir)
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        self.task_id = task_id
        self.explicit_secrets = explicit_secrets or []
        prefix = file_prefix or task_id
        self.checkpoint_path = self.artifact_dir / f"{prefix}_checkpoint.json"
        self.wal_path = self.artifact_dir / f"{prefix}_wal.jsonl"
        self.trace_path = self.artifact_dir / f"{prefix}_trace.jsonl"

    def reset_artifacts(self) -> None:
        for p in (self.checkpoint_path, self.wal_path, self.trace_path):
            if p.exists():
                p.unlink()

    def _fsync_append_line(self, path: pathlib.Path, obj: dict[str, Any]) -> None:
        line = json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n"
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def save_checkpoint(self, state: dict[str, Any]) -> None:
        payload = redact_secrets(state, self.explicit_secrets)
        raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        tmp_path = self.checkpoint_path.with_suffix(".json.tmp")
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self.checkpoint_path)

    def load_checkpoint(self) -> dict[str, Any] | None:
        if not self.checkpoint_path.is_file():
            return None
        try:
            data = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise CorruptedPersistenceError(f"Corrupted checkpoint file {self.checkpoint_path}: {exc}") from exc
        if not isinstance(data, dict) or data.get("task_id") != self.task_id:
            raise CorruptedPersistenceError(f"Malformed checkpoint structure in {self.checkpoint_path}")
        return data

    def load_wal(self) -> list[dict[str, Any]]:
        if not self.wal_path.is_file():
            return []
        entries: list[dict[str, Any]] = []
        raw_lines = self.wal_path.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(raw_lines):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise CorruptedPersistenceError(
                    f"Corrupted or truncated WAL entry at line {idx + 1} in {self.wal_path}: {exc}"
                ) from exc
            if not isinstance(obj, dict) or "wal_type" not in obj:
                raise CorruptedPersistenceError(f"Invalid WAL record at line {idx + 1}")
            entries.append(obj)
        return entries

    def record_wal_intent(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        tool_name: str,
        target_path: str,
        verifiable_local: bool = True,
    ) -> None:
        self._fsync_append_line(
            self.wal_path,
            {
                "ts": round(time.time(), 6),
                "wal_type": "SIDE_EFFECT_INTENT",
                "task_id": self.task_id,
                "side_effect_id": side_effect_id,
                "payload_sha256": payload_sha256,
                "tool_name": tool_name,
                "target_path": target_path,
                "verifiable_local": verifiable_local,
            },
        )

    def record_wal_committed(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        reconciled_from_disk: bool = False,
    ) -> None:
        self._fsync_append_line(
            self.wal_path,
            {
                "ts": round(time.time(), 6),
                "wal_type": "SIDE_EFFECT_COMMITTED",
                "task_id": self.task_id,
                "side_effect_id": side_effect_id,
                "payload_sha256": payload_sha256,
                "reconciled_from_disk": reconciled_from_disk,
            },
        )

    def consume_approval(self, grant_id: str, public_audit_view: dict[str, Any]) -> None:
        self._fsync_append_line(
            self.wal_path,
            {
                "ts": round(time.time(), 6),
                "wal_type": "APPROVAL_CONSUMED",
                "task_id": self.task_id,
                "grant_id": grant_id,
                "audit": redact_secrets(public_audit_view, self.explicit_secrets),
            },
        )

    def is_approval_consumed(self, grant_id: str) -> bool:
        for entry in self.load_wal():
            if entry.get("wal_type") == "APPROVAL_CONSUMED" and entry.get("grant_id") == grant_id:
                return True
        return False

    def reconcile_side_effect(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        disk_check_fn: Any,
        verifiable_local: bool = True,
    ) -> tuple[str, str]:
        """Reconcile WAL intent/commit state against ACTUAL persisted disk state (R05).

        Returns (decision, detail):
          - ("PROCEED_EXECUTE", ...)
          - ("SKIPPED_IDEMPOTENT", ...)
          - ("SKIPPED_RECONCILED_FROM_DISK", ...)
          - ("CONFLICT", ...)
          - ("AMBIGUOUS_EXTERNAL", ...)
        """
        wal_entries = self.load_wal()
        intents = [
            e
            for e in wal_entries
            if e.get("wal_type") == "SIDE_EFFECT_INTENT" and e.get("side_effect_id") == side_effect_id
        ]
        commits = [
            e
            for e in wal_entries
            if e.get("wal_type") == "SIDE_EFFECT_COMMITTED" and e.get("side_effect_id") == side_effect_id
        ]

        # Enforce canonical content binding for side_effect_id
        for rec in intents + commits:
            if rec.get("payload_sha256") != payload_sha256:
                return (
                    "CONFLICT",
                    f"SIDE_EFFECT_PAYLOAD_CONFLICT: {side_effect_id} previously bound to {rec.get('payload_sha256')}",
                )

        if not verifiable_local:
            if commits:
                return ("SKIPPED_IDEMPOTENT", "External side effect previously confirmed committed in WAL")
            if intents:
                return (
                    "AMBIGUOUS_EXTERNAL",
                    f"EXTERNAL_SIDE_EFFECT_AMBIGUOUS: {side_effect_id} has prior INTENT with unverifiable external outcome; refusing blind retry",
                )
            return ("PROCEED_EXECUTE", "Fresh external side effect")

        disk_status, disk_payload_hash = disk_check_fn(side_effect_id)
        if disk_status == "PRESENT":
            if disk_payload_hash != payload_sha256:
                return (
                    "CONFLICT",
                    f"SIDE_EFFECT_DISK_HASH_CONFLICT: {side_effect_id} on disk has hash {disk_payload_hash} != {payload_sha256}",
                )
            if not commits:
                # Crash happened AFTER target write, BEFORE WAL COMMITTED -> heal WAL without duplicating write!
                self.record_wal_committed(
                    side_effect_id=side_effect_id,
                    payload_sha256=payload_sha256,
                    reconciled_from_disk=True,
                )
                return (
                    "SKIPPED_RECONCILED_FROM_DISK",
                    f"Reconciled already-persisted disk record for {side_effect_id}; healed WAL COMMITTED",
                )
            return ("SKIPPED_IDEMPOTENT", f"Verified committed in WAL and present on disk: {side_effect_id}")

        # disk_status == "ABSENT"
        if commits:
            return (
                "CONFLICT",
                f"SIDE_EFFECT_DISK_MISSING: {side_effect_id} marked COMMITTED in WAL but missing on disk",
            )
        # Either fresh or crashed after INTENT before target write -> safe to execute once
        return ("PROCEED_EXECUTE", "Absent on disk; safe to execute side effect once")

    def append_trace(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        """Append monotonically sequenced, SHA-256 hash-chained JSONL event with fsync."""
        existing = self.read_trace()
        seq = len(existing)
        prev_hash = existing[-1]["event_hash"] if existing else "GENESIS"
        body = {
            "seq": seq,
            "ts": round(time.time(), 6),
            "task_id": self.task_id,
            "event_type": event_type,
            "prev_hash": prev_hash,
            "data": redact_secrets(data, self.explicit_secrets),
        }
        event_hash = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
        record = {**body, "event_hash": event_hash}
        self._fsync_append_line(self.trace_path, record)
        return record

    def read_trace(self) -> list[dict[str, Any]]:
        if not self.trace_path.is_file():
            return []
        events: list[dict[str, Any]] = []
        for idx, line in enumerate(self.trace_path.read_text(encoding="utf-8").splitlines()):
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise CorruptedPersistenceError(
                    f"Truncated or corrupted trace JSONL at line {idx + 1}: {exc}"
                ) from exc
        return events
