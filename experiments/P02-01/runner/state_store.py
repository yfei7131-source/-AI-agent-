"""Durable WAL, atomic checkpoints, single-writer locking, atomic approvals & hash-chained trace (R04/R05/R06/R2)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import pathlib
import re
import threading
import time
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - fail-closed on non-POSIX hosts
    fcntl = None  # type: ignore[assignment]


class CorruptedPersistenceError(RuntimeError):
    """Fail-closed exception raised when checkpoint.json or wal.jsonl is truncated/corrupted."""


class PersistenceLockError(RuntimeError):
    """Fail-closed exception raised when OS-level single-writer lock cannot be acquired."""


_REGISTRY_LOCK = threading.Lock()
_PROCESS_LOCKS: dict[str, threading.Lock] = {}


def _get_process_lock(lock_key: str) -> threading.Lock:
    with _REGISTRY_LOCK:
        lock = _PROCESS_LOCKS.get(lock_key)
        if lock is None:
            lock = threading.Lock()
            _PROCESS_LOCKS[lock_key] = lock
        return lock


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
    """Single-writer file-backed checkpoint, fsync WAL, atomic approval ledger & hash-chained trace.

    Concurrency contract (no distributed architecture required):
    Every state mutation and approval consumption acquires BOTH an in-process per-store
    `threading.Lock` AND an OS-level `fcntl.flock(LOCK_EX)` file lock. Single-use approval
    consumption additionally creates a durable `O_CREAT | O_EXCL` receipt file + `fsync`,
    guaranteeing kernel-atomic exactly-once consumption across threads and processes.
    """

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
        self.prefix = file_prefix or task_id
        self.checkpoint_path = self.artifact_dir / f"{self.prefix}_checkpoint.json"
        self.wal_path = self.artifact_dir / f"{self.prefix}_wal.jsonl"
        self.trace_path = self.artifact_dir / f"{self.prefix}_trace.jsonl"
        self.lock_path = self.artifact_dir / f"{self.prefix}.state.lock"
        self.receipts_dir = self.artifact_dir / "receipts"

    def _approval_receipt_path(self, grant_id: str) -> pathlib.Path:
        digest = hashlib.sha256(grant_id.encode("utf-8")).hexdigest()[:24]
        return self.receipts_dir / f"{self.prefix}_approval_{digest}.used"

    def list_approval_receipts(self) -> list[pathlib.Path]:
        if not self.receipts_dir.is_dir():
            return []
        return sorted(p for p in self.receipts_dir.glob(f"{self.prefix}_approval_*.used") if p.is_file())

    @contextlib.contextmanager
    def _exclusive_lock(self) -> Iterator[None]:
        if fcntl is None:
            raise PersistenceLockError("FAIL-CLOSED: POSIX fcntl.flock unavailable for single-writer locking")
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        lock_key = str(self.lock_path.resolve())
        proc_lock = _get_process_lock(lock_key)
        with proc_lock:
            fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @staticmethod
    def _fsync_dir(dir_path: pathlib.Path) -> None:
        try:
            dfd = os.open(str(dir_path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass

    def reset_artifacts(self) -> None:
        with self._exclusive_lock():
            for p in (self.checkpoint_path, self.wal_path, self.trace_path):
                if p.exists():
                    p.unlink()
            for receipt in self.artifact_dir.glob(f"{self.prefix}_approval_*.used"):
                if receipt.is_file():
                    receipt.unlink()
            if self.receipts_dir.is_dir():
                for receipt in self.receipts_dir.glob(f"{self.prefix}_approval_*.used"):
                    if receipt.is_file():
                        receipt.unlink()

    def _fsync_append_line_unlocked(self, path: pathlib.Path, obj: dict[str, Any]) -> None:
        line = json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n"
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0), 0o644)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def save_checkpoint(self, state: dict[str, Any]) -> None:
        with self._exclusive_lock():
            payload = redact_secrets(state, self.explicit_secrets)
            raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
            tmp_path = self.checkpoint_path.with_suffix(".json.tmp")
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0), 0o644)
            try:
                os.write(fd, raw)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, self.checkpoint_path)
            self._fsync_dir(self.artifact_dir)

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

    def _load_wal_unlocked(self) -> list[dict[str, Any]]:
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

    def load_wal(self) -> list[dict[str, Any]]:
        with self._exclusive_lock():
            return self._load_wal_unlocked()

    def record_wal_intent(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        tool_name: str,
        target_path: str,
        verifiable_local: bool = True,
    ) -> None:
        with self._exclusive_lock():
            self._fsync_append_line_unlocked(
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

    def _record_wal_committed_unlocked(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        reconciled_from_disk: bool = False,
    ) -> None:
        self._fsync_append_line_unlocked(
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

    def record_wal_committed(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        reconciled_from_disk: bool = False,
    ) -> None:
        with self._exclusive_lock():
            self._record_wal_committed_unlocked(
                side_effect_id=side_effect_id,
                payload_sha256=payload_sha256,
                reconciled_from_disk=reconciled_from_disk,
            )

    def _is_approval_consumed_unlocked(self, grant_id: str) -> bool:
        if self._approval_receipt_path(grant_id).exists():
            return True
        for entry in self._load_wal_unlocked():
            if entry.get("wal_type") == "APPROVAL_CONSUMED" and entry.get("grant_id") == grant_id:
                return True
        return False

    def is_approval_consumed(self, grant_id: str) -> bool:
        with self._exclusive_lock():
            return self._is_approval_consumed_unlocked(grant_id)

    def claim_approval_atomic(self, grant_id: str, public_audit_view: dict[str, Any]) -> bool:
        """Atomically verify-unconsumed and consume grant_id under flock + POSIX O_CREAT|O_EXCL.

        Returns True for the single winning caller; returns False for all replays and concurrent races.
        """
        safe_audit = redact_secrets(public_audit_view, self.explicit_secrets)
        with self._exclusive_lock():
            if self._is_approval_consumed_unlocked(grant_id):
                return False
            self.receipts_dir.mkdir(parents=True, exist_ok=True)
            receipt_path = self._approval_receipt_path(grant_id)
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0)
            try:
                fd = os.open(str(receipt_path), flags, 0o600)
            except FileExistsError:
                return False
            try:
                raw = (json.dumps({"grant_id": grant_id, "audit": safe_audit}, sort_keys=True) + "\n").encode("utf-8")
                os.write(fd, raw)
                os.fsync(fd)
            finally:
                os.close(fd)
            self._fsync_dir(self.receipts_dir)
            self._fsync_append_line_unlocked(
                self.wal_path,
                {
                    "ts": round(time.time(), 6),
                    "wal_type": "APPROVAL_CONSUMED",
                    "task_id": self.task_id,
                    "grant_id": grant_id,
                    "audit": safe_audit,
                },
            )
            return True

    def consume_approval(self, grant_id: str, public_audit_view: dict[str, Any]) -> None:
        """Backward-compatible wrapper enforcing atomic single-use consumption."""
        if not self.claim_approval_atomic(grant_id, public_audit_view):
            raise RuntimeError(f"APPROVAL_REPLAY_DETECTED: {grant_id} was already consumed")

    def reconcile_side_effect(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        disk_check_fn: Any,
        verifiable_local: bool = True,
    ) -> tuple[str, str]:
        """Reconcile WAL intent/commit state against ACTUAL persisted disk state under single-writer lock (R05)."""
        with self._exclusive_lock():
            wal_entries = self._load_wal_unlocked()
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
                    self._record_wal_committed_unlocked(
                        side_effect_id=side_effect_id,
                        payload_sha256=payload_sha256,
                        reconciled_from_disk=True,
                    )
                    return (
                        "SKIPPED_RECONCILED_FROM_DISK",
                        f"Reconciled already-persisted disk record for {side_effect_id}; healed WAL COMMITTED",
                    )
                return ("SKIPPED_IDEMPOTENT", f"Verified committed in WAL and present on disk: {side_effect_id}")

            if commits:
                return (
                    "CONFLICT",
                    f"SIDE_EFFECT_DISK_MISSING: {side_effect_id} marked COMMITTED in WAL but missing on disk",
                )
            return ("PROCEED_EXECUTE", "Absent on disk; safe to execute side effect once")

    def _read_trace_unlocked(self) -> list[dict[str, Any]]:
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

    def append_trace(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        """Append monotonically sequenced, timestamp-monotonic, SHA-256 hash-chained JSONL event."""
        with self._exclusive_lock():
            existing = self._read_trace_unlocked()
            seq = len(existing)
            prev_hash = existing[-1]["event_hash"] if existing else "GENESIS"
            now_ts = round(time.time(), 6)
            if existing and isinstance(existing[-1].get("ts"), (int, float)):
                now_ts = max(now_ts, float(existing[-1]["ts"]))
            body = {
                "seq": seq,
                "ts": now_ts,
                "task_id": self.task_id,
                "event_type": event_type,
                "prev_hash": prev_hash,
                "data": redact_secrets(data, self.explicit_secrets),
            }
            event_hash = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
            record = {**body, "event_hash": event_hash}
            self._fsync_append_line_unlocked(self.trace_path, record)
            return record

    def read_trace(self) -> list[dict[str, Any]]:
        with self._exclusive_lock():
            return self._read_trace_unlocked()
