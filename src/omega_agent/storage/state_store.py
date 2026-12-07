"""Authoritative durable storage, 3-phase fsync WAL, atomic approval receipts,
hash-chained audit trace, crash-continuous retry persistence, and fixed 4-phase
WAL-first recovery (A04.StateStoreWALContract).

Inherits R4 experiments/P02-01/runner/state_store.py without building a second
persistence layer and implements P05 design requirements for IC01-CF-05
(batch_overwrite 3-phase WAL binding) and IC01-CF-06 (retry accounting +
WAL -> checkpoint -> evidence digest -> context reconstruction recovery order).
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import pathlib
import threading
import time
from typing import Any, Callable, Iterator

from .exceptions import (
    CorruptedPersistenceError,
    PersistenceLockError,
    SideEffectReconciliationError,
)
from .redaction import canonical_json, redact_secrets, validate_task_id

try:
    import fcntl
except ImportError:  # pragma: no cover - fail-closed on non-POSIX hosts (e.g. native Windows)
    fcntl = None  # type: ignore[assignment]


RECOVERY_PHASE_ORDER: tuple[str, ...] = (
    "PHASE_1_WAL_RECONCILIATION",
    "PHASE_2_CHECKPOINT_AND_TRACE_VERIFICATION",
    "PHASE_3_EVIDENCE_DIGEST_AND_ANCHOR_VERIFICATION",
    "PHASE_4_CONTEXT_RECONSTRUCTION_AND_CACHE_RESET",
)

# Exact 11 authoritative M7 standard trace events matching design/P04-PRE-A04/CONTRACT.json (L638),
# design/P04-PRE-A05/CONTRACT.json (L389), and G-R1 A05 STANDARD_TRACE_EVENT_TYPES.
# Approval pause semantics are carried on tool_audit(decision="APPROVAL_REQUIRED") and
# state_transition(state="WAITING_APPROVAL"); cancellation is carried on state_transition.
STANDARD_M7_TRACE_EVENTS: frozenset[str] = frozenset(
    {
        "run_metadata",
        "state_transition",
        "model_decision",
        "tool_call_intent",
        "tool_audit",
        "approval_response",
        "tool_outcome",
        "simulated_crash",
        "checkpoint_resumed",
        "verification_result",
        "final_summary",
    }
)

# Aligned with design/P04-PRE-A05/CONTRACT.json::p05_trace_event_extensions_candidate.
# Cross-module formal closure of IC01-CF-07 remains OPEN pending independent A05 audit.
NON_M_REG_CONTEXT_TRACE_EVENTS: frozenset[str] = frozenset(
    {
        "evidence_cache_hit",
        "evidence_retrieval",
    }
)

ALLOWED_TRACE_EVENTS: frozenset[str] = STANDARD_M7_TRACE_EVENTS | NON_M_REG_CONTEXT_TRACE_EVENTS


_REGISTRY_LOCK = threading.Lock()
_PROCESS_LOCKS: dict[str, threading.Lock] = {}


def _get_process_lock(lock_key: str) -> threading.Lock:
    with _REGISTRY_LOCK:
        lock = _PROCESS_LOCKS.get(lock_key)
        if lock is None:
            lock = threading.Lock()
            _PROCESS_LOCKS[lock_key] = lock
        return lock


@dataclasses.dataclass(frozen=True)
class OrderedRecoveryResult:
    """Structured output of fixed 4-phase WAL-first crash recovery."""

    task_id: str
    recovery_phases_executed: tuple[str, ...]
    authoritative_wal_ledger: dict[str, dict[str, Any]]
    consumed_approval_grants: frozenset[str]
    verified_checkpoint: dict[str, Any] | None
    verified_trace_events: list[dict[str, Any]]
    verified_evidence_manifest: dict[str, Any] | None
    reconstructed_context_manager: Any | None
    recovered_wall_clock_origin_sec: float | None
    recovered_budget_counters: dict[str, Any]
    recovered_retry_state: dict[str, Any]
    healed_wal_side_effects: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Lossless dictionary projection preserving every OrderedRecoveryResult field."""
        return {
            "task_id": self.task_id,
            "recovery_phases_executed": list(self.recovery_phases_executed),
            "authoritative_wal_ledger": dict(self.authoritative_wal_ledger),
            "consumed_approval_grants": sorted(self.consumed_approval_grants),
            "verified_checkpoint": self.verified_checkpoint,
            "verified_trace_events": list(self.verified_trace_events),
            "verified_evidence_manifest": self.verified_evidence_manifest,
            "reconstructed_context_manager": self.reconstructed_context_manager,
            "recovered_wall_clock_origin_sec": self.recovered_wall_clock_origin_sec,
            "recovered_budget_counters": dict(self.recovered_budget_counters),
            "recovered_retry_state": dict(self.recovered_retry_state),
            "healed_wal_side_effects": list(self.healed_wal_side_effects),
        }


class StateStoreWAL:
    """Single-writer durable WAL, atomic checkpoint, approval receipt, and hash-chained trace store.

    Authority tier: L1 Authoritative Durable State (sole source of truth for side effects,
    single-use approval consumption, retry counts, and audit history). Derived caches MUST
    NEVER substitute for StateStoreWAL.
    """

    def __init__(
        self,
        artifact_dir: pathlib.Path | str,
        task_id: str,
        explicit_secrets: list[str] | None = None,
        file_prefix: str | None = None,
    ) -> None:
        self.task_id = validate_task_id(task_id)
        self.artifact_dir = pathlib.Path(artifact_dir)
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        self.explicit_secrets = list(explicit_secrets or [])
        prefix_candidate = file_prefix if file_prefix is not None else self.task_id
        self.prefix = validate_task_id(prefix_candidate)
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
        return sorted(
            p for p in self.receipts_dir.glob(f"{self.prefix}_approval_*.used") if p.is_file()
        )

    @contextlib.contextmanager
    def _exclusive_lock(self) -> Iterator[None]:
        if fcntl is None:
            raise PersistenceLockError(
                "PERSISTENCE_LOCK_UNAVAILABLE: POSIX fcntl.flock unavailable for single-writer locking"
            )
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        lock_key = str(self.lock_path.resolve())
        proc_lock = _get_process_lock(lock_key)
        with proc_lock:
            fd = os.open(
                str(self.lock_path),
                os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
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
            if self.receipts_dir.is_dir():
                for receipt in self.receipts_dir.glob(f"{self.prefix}_approval_*.used"):
                    if receipt.is_file():
                        receipt.unlink()

    def _fsync_append_line_unlocked(self, path: pathlib.Path, obj: dict[str, Any]) -> None:
        line = json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n"
        fd = os.open(
            str(path),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0),
            0o644,
        )
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    # ------------------------------------------------------------------
    # Atomic Checkpoint
    # ------------------------------------------------------------------

    def save_checkpoint(self, state: dict[str, Any]) -> None:
        if not isinstance(state, dict) or state.get("task_id") != self.task_id:
            raise CorruptedPersistenceError(
                f"Checkpoint payload task_id must match {self.task_id!r}"
            )
        with self._exclusive_lock():
            payload = redact_secrets(state, self.explicit_secrets)
            raw = (
                json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            tmp_path = self.checkpoint_path.with_suffix(".json.tmp")
            fd = os.open(
                str(tmp_path),
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0),
                0o644,
            )
            try:
                os.write(fd, raw)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, self.checkpoint_path)
            self._fsync_dir(self.artifact_dir)

    def _load_checkpoint_unlocked(self) -> dict[str, Any] | None:
        if not self.checkpoint_path.is_file():
            return None
        try:
            data = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            raise CorruptedPersistenceError(
                f"Corrupted checkpoint file {self.checkpoint_path}: {exc}"
            ) from exc
        if not isinstance(data, dict) or data.get("task_id") != self.task_id:
            raise CorruptedPersistenceError(
                f"Malformed checkpoint structure or task_id mismatch in {self.checkpoint_path}"
            )
        return data

    def load_checkpoint(self) -> dict[str, Any] | None:
        with self._exclusive_lock():
            return self._load_checkpoint_unlocked()

    # ------------------------------------------------------------------
    # Durable 3-Phase WAL (Single-Target + Batch Overwrite + Retry Log)
    # ------------------------------------------------------------------

    def _load_wal_unlocked(self) -> list[dict[str, Any]]:
        if not self.wal_path.is_file():
            return []
        entries: list[dict[str, Any]] = []
        try:
            raw_lines = self.wal_path.read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError) as exc:
            raise CorruptedPersistenceError(f"Unreadable WAL file {self.wal_path}: {exc}") from exc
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
            if obj.get("task_id") != self.task_id:
                raise CorruptedPersistenceError(
                    f"Cross-task WAL contamination at line {idx + 1}: expected {self.task_id!r}, got {obj.get('task_id')!r}"
                )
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
        target_paths: list[str] | None = None,
        target_digests: dict[str, str] | None = None,
        approval_grant_id: str | None = None,
        write_epoch: int | None = None,
    ) -> None:
        record: dict[str, Any] = {
            "ts": round(time.time(), 6),
            "wal_type": "SIDE_EFFECT_INTENT",
            "task_id": self.task_id,
            "side_effect_id": side_effect_id,
            "payload_sha256": payload_sha256,
            "tool_name": tool_name,
            "target_path": target_path,
            "verifiable_local": verifiable_local,
        }
        if target_paths is not None:
            record["target_paths"] = sorted(str(p) for p in target_paths)
        if target_digests is not None:
            record["target_digests"] = {str(k): str(v) for k, v in sorted(target_digests.items())}
        if approval_grant_id is not None:
            record["approval_grant_id"] = str(approval_grant_id)
        if write_epoch is not None:
            record["write_epoch"] = int(write_epoch)
        with self._exclusive_lock():
            self._fsync_append_line_unlocked(
                self.wal_path, redact_secrets(record, self.explicit_secrets)
            )

    def _record_wal_committed_unlocked(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        reconciled_from_disk: bool = False,
        target_digests: dict[str, str] | None = None,
        write_epoch: int | None = None,
    ) -> None:
        record: dict[str, Any] = {
            "ts": round(time.time(), 6),
            "wal_type": "SIDE_EFFECT_COMMITTED",
            "task_id": self.task_id,
            "side_effect_id": side_effect_id,
            "payload_sha256": payload_sha256,
            "reconciled_from_disk": reconciled_from_disk,
        }
        if target_digests is not None:
            record["target_digests"] = {str(k): str(v) for k, v in sorted(target_digests.items())}
        if write_epoch is not None:
            record["write_epoch"] = int(write_epoch)
        self._fsync_append_line_unlocked(
            self.wal_path, redact_secrets(record, self.explicit_secrets)
        )

    def record_wal_committed(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        reconciled_from_disk: bool = False,
        target_digests: dict[str, str] | None = None,
        write_epoch: int | None = None,
    ) -> None:
        with self._exclusive_lock():
            self._record_wal_committed_unlocked(
                side_effect_id=side_effect_id,
                payload_sha256=payload_sha256,
                reconciled_from_disk=reconciled_from_disk,
                target_digests=target_digests,
                write_epoch=write_epoch,
            )

    def record_retry_consumed(
        self,
        *,
        retry_kind: str,
        attempt_index: int,
        max_allowed: int,
        reason_code: str,
        call_id: str | None = None,
    ) -> dict[str, Any]:
        """Durably persist a retry or repair-round consumption in WAL (IC01-CF-06).

        retry_kind: 'TOOL_RETRY' | 'REPAIR_ROUND'
        """
        if retry_kind not in {"TOOL_RETRY", "REPAIR_ROUND"}:
            raise ValueError(f"Unsupported retry_kind: {retry_kind!r}")
        record: dict[str, Any] = {
            "ts": round(time.time(), 6),
            "wal_type": "RETRY_CONSUMED",
            "task_id": self.task_id,
            "retry_kind": retry_kind,
            "attempt_index": int(attempt_index),
            "max_allowed": int(max_allowed),
            "reason_code": str(reason_code),
            "call_id": call_id,
        }
        safe = redact_secrets(record, self.explicit_secrets)
        with self._exclusive_lock():
            self._fsync_append_line_unlocked(self.wal_path, safe)
        return safe

    def get_persisted_retry_counts(self) -> dict[str, int]:
        """Recompute authoritative monotonic retry / repair counts directly from WAL."""
        with self._exclusive_lock():
            return self._compute_wal_retry_counts_unlocked(self._load_wal_unlocked())

    @staticmethod
    def _compute_wal_retry_counts_unlocked(wal_entries: list[dict[str, Any]]) -> dict[str, int]:
        tool_retries = 0
        repair_rounds = 0
        for rec in wal_entries:
            if rec.get("wal_type") == "RETRY_CONSUMED":
                kind = rec.get("retry_kind")
                if kind == "TOOL_RETRY":
                    tool_retries += 1
                elif kind == "REPAIR_ROUND":
                    repair_rounds += 1
        return {
            "retries_used": tool_retries,
            "repair_rounds_used": repair_rounds,
            "total_retry_events": tool_retries + repair_rounds,
        }

    # ------------------------------------------------------------------
    # Single-Use Kernel-Atomic Approval Consumption
    # ------------------------------------------------------------------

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
        """Atomically verify-unconsumed and consume grant_id under flock + O_CREAT|O_EXCL."""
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
                raw = (
                    json.dumps({"grant_id": grant_id, "audit": safe_audit}, sort_keys=True) + "\n"
                ).encode("utf-8")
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

    # ------------------------------------------------------------------
    # Side-Effect Reconciliation (Single-Target + IC01-CF-05 Batch Overwrite)
    # ------------------------------------------------------------------

    def _reconcile_side_effect_unlocked(
        self,
        *,
        wal_entries: list[dict[str, Any]],
        side_effect_id: str,
        payload_sha256: str,
        disk_check_fn: Callable[[str], tuple[str, str | None]],
        verifiable_local: bool = True,
    ) -> tuple[str, str]:
        intents = [
            e
            for e in wal_entries
            if e.get("wal_type") == "SIDE_EFFECT_INTENT" and e.get("side_effect_id") == side_effect_id
        ]
        commits = [
            e
            for e in wal_entries
            if e.get("wal_type") == "SIDE_EFFECT_COMMITTED"
            and e.get("side_effect_id") == side_effect_id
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
            return (
                "SKIPPED_IDEMPOTENT",
                f"Verified committed in WAL and present on disk: {side_effect_id}",
            )

        if commits:
            return (
                "CONFLICT",
                f"SIDE_EFFECT_DISK_MISSING: {side_effect_id} marked COMMITTED in WAL but missing on disk",
            )
        return ("PROCEED_EXECUTE", "Absent on disk; safe to execute side effect once")

    def reconcile_side_effect(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        disk_check_fn: Callable[[str], tuple[str, str | None]],
        verifiable_local: bool = True,
    ) -> tuple[str, str]:
        with self._exclusive_lock():
            wal_entries = self._load_wal_unlocked()
            return self._reconcile_side_effect_unlocked(
                wal_entries=wal_entries,
                side_effect_id=side_effect_id,
                payload_sha256=payload_sha256,
                disk_check_fn=disk_check_fn,
                verifiable_local=verifiable_local,
            )

    def _reconcile_batch_overwrite_unlocked(
        self,
        *,
        wal_entries: list[dict[str, Any]],
        side_effect_id: str,
        payload_sha256: str,
        expected_target_digests: dict[str, str],
        disk_hash_reader_fn: Callable[[str], str | None],
    ) -> tuple[str, str, dict[str, Any]]:
        """3-phase WAL reconciliation for R2 batch_overwrite (IC01-CF-05).

        Return decisions:
          - PROCEED_EXECUTE: no prior INTENT/COMMITTED for side_effect_id
          - SKIPPED_IDEMPOTENT: WAL COMMITTED and every target on disk matches expected SHA-256
          - SKIPPED_RECONCILED_FROM_DISK: WAL INTENT (no COMMITTED) and every target on disk already
            matches expected SHA-256 -> heals WAL COMMITTED without re-writing or replaying grant
          - INTERRUPTED_AFTER_APPROVAL: WAL INTENT exists (crash after approval consumption) with
            zero or partial target writes -> fail-closed, refuses silent grant replay
          - CONFLICT: payload mismatch or WAL COMMITTED with missing/diverged disk files
        """
        intents = [
            e
            for e in wal_entries
            if e.get("wal_type") == "SIDE_EFFECT_INTENT" and e.get("side_effect_id") == side_effect_id
        ]
        commits = [
            e
            for e in wal_entries
            if e.get("wal_type") == "SIDE_EFFECT_COMMITTED"
            and e.get("side_effect_id") == side_effect_id
        ]

        for rec in intents + commits:
            if rec.get("payload_sha256") != payload_sha256:
                return (
                    "CONFLICT",
                    f"SIDE_EFFECT_PAYLOAD_CONFLICT: batch_overwrite {side_effect_id} previously bound to {rec.get('payload_sha256')}",
                    {"expected_payload_sha256": payload_sha256, "prior_payload_sha256": rec.get("payload_sha256")},
                )

        if not intents and not commits:
            return ("PROCEED_EXECUTE", "Fresh R2 batch_overwrite side effect", {})

        matched: list[str] = []
        missing_or_mismatched: dict[str, dict[str, str | None]] = {}
        for rel_path, expected_sha in sorted(expected_target_digests.items()):
            actual_sha = disk_hash_reader_fn(rel_path)
            if actual_sha == expected_sha:
                matched.append(rel_path)
            else:
                missing_or_mismatched[rel_path] = {
                    "expected_sha256": expected_sha,
                    "actual_sha256": actual_sha,
                }

        details = {
            "side_effect_id": side_effect_id,
            "targets_matched": matched,
            "targets_missing_or_mismatched": missing_or_mismatched,
            "prior_approval_grant_ids": sorted(
                {str(i["approval_grant_id"]) for i in intents if i.get("approval_grant_id")}
            ),
        }

        if not missing_or_mismatched:
            if commits:
                return (
                    "SKIPPED_IDEMPOTENT",
                    f"Verified R2 batch_overwrite committed in WAL and all {len(matched)} files match on disk",
                    details,
                )
            self._record_wal_committed_unlocked(
                side_effect_id=side_effect_id,
                payload_sha256=payload_sha256,
                reconciled_from_disk=True,
                target_digests=expected_target_digests,
            )
            return (
                "SKIPPED_RECONCILED_FROM_DISK",
                f"Reconciled all {len(matched)} batch_overwrite files from disk; healed WAL COMMITTED without replaying grant",
                details,
            )

        if commits:
            return (
                "CONFLICT",
                f"SIDE_EFFECT_DISK_MISSING: batch_overwrite {side_effect_id} marked COMMITTED in WAL but {len(missing_or_mismatched)} target(s) missing/mismatched on disk",
                details,
            )

        return (
            "INTERRUPTED_AFTER_APPROVAL",
            f"R2_BATCH_OVERWRITE_INTERRUPTED_AFTER_APPROVAL: {side_effect_id} crashed after INTENT with {len(matched)}/{len(expected_target_digests)} targets written; refusing grant replay (requires fresh explicit approval)",
            details,
        )

    def reconcile_batch_overwrite(
        self,
        *,
        side_effect_id: str,
        payload_sha256: str,
        expected_target_digests: dict[str, str],
        disk_hash_reader_fn: Callable[[str], str | None],
    ) -> tuple[str, str, dict[str, Any]]:
        with self._exclusive_lock():
            wal_entries = self._load_wal_unlocked()
            return self._reconcile_batch_overwrite_unlocked(
                wal_entries=wal_entries,
                side_effect_id=side_effect_id,
                payload_sha256=payload_sha256,
                expected_target_digests=expected_target_digests,
                disk_hash_reader_fn=disk_hash_reader_fn,
            )

    # ------------------------------------------------------------------
    # Hash-Chained Audit Trace (M7 + Non-M_reg Context Events)
    # ------------------------------------------------------------------

    def _read_trace_unlocked(self) -> list[dict[str, Any]]:
        if not self.trace_path.is_file():
            return []
        events: list[dict[str, Any]] = []
        try:
            lines = self.trace_path.read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError) as exc:
            raise CorruptedPersistenceError(f"Unreadable trace file {self.trace_path}: {exc}") from exc
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise CorruptedPersistenceError(
                    f"Truncated or corrupted trace JSONL at line {idx + 1}: {exc}"
                ) from exc
            if not isinstance(obj, dict):
                raise CorruptedPersistenceError(f"Non-object trace record at line {idx + 1}")
            events.append(obj)
        return events

    def verify_trace_chain(self, events: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        """Verify monotonic seq, monotonic ts, task_id binding, and SHA-256 hash chain."""
        records = self.read_trace() if events is None else events
        prev_hash = "GENESIS"
        prev_ts = -1.0
        for expected_seq, rec in enumerate(records):
            if rec.get("seq") != expected_seq:
                raise CorruptedPersistenceError(
                    f"Trace seq discontinuity at index {expected_seq}: got {rec.get('seq')!r}"
                )
            if rec.get("task_id") != self.task_id:
                raise CorruptedPersistenceError(
                    f"Trace task_id mismatch at seq {expected_seq}: got {rec.get('task_id')!r}"
                )
            ts = rec.get("ts")
            if not isinstance(ts, (int, float)) or isinstance(ts, bool) or float(ts) < prev_ts:
                raise CorruptedPersistenceError(
                    f"Trace non-monotonic timestamp at seq {expected_seq}: {ts!r} < {prev_ts!r}"
                )
            if rec.get("prev_hash") != prev_hash:
                raise CorruptedPersistenceError(
                    f"Trace hash chain broken at seq {expected_seq}: expected prev_hash={prev_hash}, got {rec.get('prev_hash')}"
                )
            body = {
                "seq": rec["seq"],
                "ts": rec["ts"],
                "task_id": rec["task_id"],
                "event_type": rec.get("event_type"),
                "prev_hash": rec["prev_hash"],
                "data": rec.get("data"),
            }
            expected_hash = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            if rec.get("event_hash") != expected_hash:
                raise CorruptedPersistenceError(
                    f"Trace event_hash tampered at seq {expected_seq}: expected {expected_hash}, got {rec.get('event_hash')}"
                )
            prev_hash = expected_hash
            prev_ts = float(ts)
        return records

    def _append_trace_unlocked(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        if event_type not in ALLOWED_TRACE_EVENTS:
            raise ValueError(f"UNREGISTERED_TRACE_EVENT_TYPE: {event_type!r}")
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
        event_hash = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
        record = {**body, "event_hash": event_hash}
        self._fsync_append_line_unlocked(self.trace_path, record)
        return record

    def append_trace(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        with self._exclusive_lock():
            return self._append_trace_unlocked(event_type, data)

    def read_trace(self) -> list[dict[str, Any]]:
        with self._exclusive_lock():
            return self._read_trace_unlocked()

    # ------------------------------------------------------------------
    # Fixed 4-Phase WAL-First Recovery (IC01-CF-06)
    # ------------------------------------------------------------------

    def execute_ordered_recovery(
        self,
        *,
        expected_task_spec_sha256: str | None = None,
        disk_reconcilers: dict[str, Callable[[str], tuple[str, str | None]]] | None = None,
        batch_disk_hash_reader: Callable[[str], str | None] | None = None,
        context_manager_cls: Any | None = None,
        evidence_root: pathlib.Path | str | None = None,
        budget_max_input_bytes: int | None = None,
    ) -> OrderedRecoveryResult:
        """Execute strict 4-phase WAL-first crash recovery without reordering or skipping phases.

        Phase 1: WAL reconciliation (authoritative side effects, approval receipts, retry counts)
        Phase 2: Checkpoint & trace hash-chain verification (WAL overrides stale checkpoint state)
        Phase 3: Evidence digest & PinnedFact anchor SHA-256 verification on disk
        Phase 4: ContextManager reconstruction, cold-recovery derived cache reset & budget check
        """
        phases_executed: list[str] = []
        disk_reconcilers = dict(disk_reconcilers or {})

        # ----- PHASE 1: WAL RECONCILIATION (HIGHEST AUTHORITY) -----
        with self._exclusive_lock():
            wal_entries = self._load_wal_unlocked()
            consumed_grants: set[str] = set()
            for receipt_path in self.list_approval_receipts():
                try:
                    rdata = json.loads(receipt_path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                    raise CorruptedPersistenceError(
                        f"Corrupted approval receipt {receipt_path}: {exc}"
                    ) from exc
                if not isinstance(rdata, dict) or not isinstance(rdata.get("grant_id"), str):
                    raise CorruptedPersistenceError(f"Malformed approval receipt {receipt_path}")
                consumed_grants.add(rdata["grant_id"])

            for rec in wal_entries:
                if rec.get("wal_type") == "APPROVAL_CONSUMED" and isinstance(rec.get("grant_id"), str):
                    consumed_grants.add(rec["grant_id"])

            # Group side effects by side_effect_id and reconcile every recorded side effect
            side_effect_meta: dict[str, dict[str, Any]] = {}
            max_wal_write_epoch = 0
            for rec in wal_entries:
                we = rec.get("write_epoch")
                if isinstance(we, int) and not isinstance(we, bool) and we > max_wal_write_epoch:
                    max_wal_write_epoch = we
                wtype = rec.get("wal_type")
                if wtype in {"SIDE_EFFECT_INTENT", "SIDE_EFFECT_COMMITTED"}:
                    sid = str(rec["side_effect_id"])
                    entry = side_effect_meta.setdefault(
                        sid,
                        {
                            "side_effect_id": sid,
                            "tool_name": rec.get("tool_name"),
                            "target_path": rec.get("target_path"),
                            "target_paths": rec.get("target_paths"),
                            "target_digests": rec.get("target_digests"),
                            "verifiable_local": rec.get("verifiable_local", True),
                            "payload_sha256": rec.get("payload_sha256"),
                            "approval_grant_id": rec.get("approval_grant_id"),
                            "has_intent": False,
                            "has_committed": False,
                        },
                    )
                    if rec.get("payload_sha256") != entry["payload_sha256"]:
                        raise SideEffectReconciliationError(
                            "SIDE_EFFECT_PAYLOAD_CONFLICT",
                            f"Conflicting WAL payload hashes for {sid}",
                            details={"side_effect_id": sid},
                        )
                    if wtype == "SIDE_EFFECT_INTENT":
                        entry["has_intent"] = True
                        if rec.get("tool_name"):
                            entry["tool_name"] = rec["tool_name"]
                        if rec.get("target_digests"):
                            entry["target_digests"] = rec["target_digests"]
                        if rec.get("target_paths"):
                            entry["target_paths"] = rec["target_paths"]
                        if rec.get("approval_grant_id"):
                            entry["approval_grant_id"] = rec["approval_grant_id"]
                        if "verifiable_local" in rec:
                            entry["verifiable_local"] = bool(rec["verifiable_local"])
                    else:
                        entry["has_committed"] = True
                        if rec.get("target_digests") and not entry.get("target_digests"):
                            entry["target_digests"] = rec["target_digests"]

            authoritative_ledger: dict[str, dict[str, Any]] = {}
            healed: list[str] = []
            for sid, meta in sorted(side_effect_meta.items()):
                tool_name = meta.get("tool_name")
                payload_sha = str(meta["payload_sha256"])
                if tool_name == "batch_overwrite" and isinstance(meta.get("target_digests"), dict):
                    if batch_disk_hash_reader is None:
                        if meta["has_committed"]:
                            authoritative_ledger[sid] = {**meta, "reconciled_status": "COMMITTED_UNCHECKED_NO_READER"}
                            continue
                        raise SideEffectReconciliationError(
                            "R2_BATCH_OVERWRITE_RECONCILER_REQUIRED",
                            f"Uncommitted R2 batch_overwrite {sid} requires confined disk hash reader for WAL reconciliation",
                            details={"side_effect_id": sid},
                        )
                    dec, detail, det = self._reconcile_batch_overwrite_unlocked(
                        wal_entries=wal_entries,
                        side_effect_id=sid,
                        payload_sha256=payload_sha,
                        expected_target_digests=meta["target_digests"],
                        disk_hash_reader_fn=batch_disk_hash_reader,
                    )
                    if dec == "SKIPPED_RECONCILED_FROM_DISK":
                        healed.append(sid)
                        authoritative_ledger[sid] = {**meta, "has_committed": True, "reconciled_status": dec, "detail": detail}
                    elif dec == "SKIPPED_IDEMPOTENT":
                        authoritative_ledger[sid] = {**meta, "reconciled_status": dec, "detail": detail}
                    else:
                        raise SideEffectReconciliationError(
                            "R2_BATCH_OVERWRITE_INTERRUPTED_AFTER_APPROVAL"
                            if dec == "INTERRUPTED_AFTER_APPROVAL"
                            else "SIDE_EFFECT_PAYLOAD_CONFLICT",
                            detail,
                            details=det,
                        )
                elif not meta.get("verifiable_local", True):
                    dec, detail = self._reconcile_side_effect_unlocked(
                        wal_entries=wal_entries,
                        side_effect_id=sid,
                        payload_sha256=payload_sha,
                        disk_check_fn=lambda _s: ("ABSENT", None),
                        verifiable_local=False,
                    )
                    if dec == "AMBIGUOUS_EXTERNAL":
                        raise SideEffectReconciliationError(
                            "EXTERNAL_SIDE_EFFECT_AMBIGUOUS", detail, details={"side_effect_id": sid}
                        )
                    if dec == "CONFLICT":
                        raise SideEffectReconciliationError(
                            "SIDE_EFFECT_PAYLOAD_CONFLICT", detail, details={"side_effect_id": sid}
                        )
                    authoritative_ledger[sid] = {**meta, "reconciled_status": dec, "detail": detail}
                else:
                    reconciler = disk_reconcilers.get(sid) or (
                        disk_reconcilers.get(str(tool_name)) if tool_name else None
                    ) or disk_reconcilers.get("*")
                    if reconciler is None:
                        if meta["has_committed"]:
                            authoritative_ledger[sid] = {**meta, "reconciled_status": "COMMITTED_WAL_ONLY"}
                            continue
                        authoritative_ledger[sid] = {**meta, "reconciled_status": "PENDING_INTENT_UNRECONCILED"}
                        continue
                    dec, detail = self._reconcile_side_effect_unlocked(
                        wal_entries=wal_entries,
                        side_effect_id=sid,
                        payload_sha256=payload_sha,
                        disk_check_fn=reconciler,
                        verifiable_local=True,
                    )
                    if dec == "CONFLICT":
                        code = (
                            "SIDE_EFFECT_DISK_MISSING"
                            if "SIDE_EFFECT_DISK_MISSING" in detail
                            else "SIDE_EFFECT_PAYLOAD_CONFLICT"
                        )
                        raise SideEffectReconciliationError(code, detail, details={"side_effect_id": sid})
                    if dec == "SKIPPED_RECONCILED_FROM_DISK":
                        healed.append(sid)
                        authoritative_ledger[sid] = {**meta, "has_committed": True, "reconciled_status": dec, "detail": detail}
                    else:
                        authoritative_ledger[sid] = {**meta, "reconciled_status": dec, "detail": detail}

            wal_retry_counts = self._compute_wal_retry_counts_unlocked(wal_entries)
            phases_executed.append("PHASE_1_WAL_RECONCILIATION")

            # ----- PHASE 2: CHECKPOINT & TRACE HASH-CHAIN VERIFICATION -----
            checkpoint = self._load_checkpoint_unlocked()
            trace_events = self._read_trace_unlocked()
            self.verify_trace_chain(trace_events)

            wall_clock_origin: float | None = None
            budget_counters: dict[str, Any] = {}
            retry_state: dict[str, Any] = dict(wal_retry_counts)
            snapshot: dict[str, Any] | None = None

            if checkpoint is not None:
                ckpt_budget = checkpoint.get("budget")
                if isinstance(ckpt_budget, dict):
                    budget_counters = dict(ckpt_budget)
                    origin = ckpt_budget.get("started_epoch_sec")
                    if isinstance(origin, (int, float)) and not isinstance(origin, bool):
                        wall_clock_origin = float(origin)
                    retry_state["retries_used"] = max(
                        wal_retry_counts["retries_used"],
                        int(ckpt_budget.get("retries_used", 0)),
                    )
                    retry_state["repair_rounds_used"] = max(
                        wal_retry_counts["repair_rounds_used"],
                        int(ckpt_budget.get("repair_rounds_used", 0)),
                    )
                    retry_state["failed_attempts_used"] = int(
                        ckpt_budget.get("failed_attempts_used", 0)
                    )
                    retry_state["pending_error_retry"] = bool(
                        ckpt_budget.get("pending_error_retry", False)
                    )
                # Authoritative WAL overrides any stale checkpoint side-effect state
                checkpoint = dict(checkpoint)
                checkpoint["authoritative_wal_side_effects"] = authoritative_ledger
                checkpoint["consumed_approval_grants"] = sorted(consumed_grants)
                checkpoint["reconciled_retry_state"] = dict(retry_state)

                raw_snap = checkpoint.get("context_snapshot")
                if raw_snap is not None:
                    if not isinstance(raw_snap, dict):
                        raise CorruptedPersistenceError("Malformed context_snapshot in checkpoint")
                    if (
                        expected_task_spec_sha256 is not None
                        and raw_snap.get("contract_sha256") != expected_task_spec_sha256
                    ):
                        raise CorruptedPersistenceError(
                            f"Checkpoint contract_sha256 mismatch: expected {expected_task_spec_sha256}, got {raw_snap.get('contract_sha256')}"
                        )
                    snapshot = raw_snap

            phases_executed.append("PHASE_2_CHECKPOINT_AND_TRACE_VERIFICATION")

            # ----- PHASE 3 & PHASE 4: EVIDENCE DIGEST VERIFICATION -> CONTEXT RECONSTRUCTION -----
            reconstructed_ctx = None
            verified_manifest: dict[str, Any] | None = None
            if snapshot is not None:
                if context_manager_cls is None or evidence_root is None:
                    raise CorruptedPersistenceError(
                        "Checkpoint contains context_snapshot but context_manager_cls or evidence_root was not provided for Phase 3/4 verification"
                    )
                snap_epoch = int(snapshot.get("write_epoch", 0))
                effective_min_epoch = max(max_wal_write_epoch, snap_epoch + (1 if healed else 0))
                reconstructed_ctx = context_manager_cls.verify_and_reconstruct_from_snapshot(
                    snapshot=snapshot,
                    authoritative_wal_side_effects=authoritative_ledger,
                    expected_task_spec_sha256=expected_task_spec_sha256,
                    evidence_root=pathlib.Path(evidence_root),
                    min_write_epoch=effective_min_epoch,
                    budget_max_input_bytes=budget_max_input_bytes,
                    state_store=self,
                    explicit_secrets=self.explicit_secrets,
                )
                verified_manifest = reconstructed_ctx.evidence_store.export_manifest()
            phases_executed.append("PHASE_3_EVIDENCE_DIGEST_AND_ANCHOR_VERIFICATION")
            phases_executed.append("PHASE_4_CONTEXT_RECONSTRUCTION_AND_CACHE_RESET")

            self._append_trace_unlocked(
                "checkpoint_resumed",
                {
                    "recovery_phases": list(phases_executed),
                    "wal_side_effects_count": len(authoritative_ledger),
                    "healed_wal_side_effects": list(healed),
                    "consumed_approval_grants_count": len(consumed_grants),
                    "reconciled_retries_used": retry_state.get("retries_used", 0),
                    "reconciled_repair_rounds_used": retry_state.get("repair_rounds_used", 0),
                    "context_reconstructed": reconstructed_ctx is not None,
                    "derived_read_cache_cleared": True,
                },
            )
            verified_trace = self._read_trace_unlocked()

        return OrderedRecoveryResult(
            task_id=self.task_id,
            recovery_phases_executed=tuple(phases_executed),
            authoritative_wal_ledger=authoritative_ledger,
            consumed_approval_grants=frozenset(consumed_grants),
            verified_checkpoint=checkpoint,
            verified_trace_events=verified_trace,
            verified_evidence_manifest=verified_manifest,
            reconstructed_context_manager=reconstructed_ctx,
            recovered_wall_clock_origin_sec=wall_clock_origin,
            recovered_budget_counters=budget_counters,
            recovered_retry_state=retry_state,
            healed_wal_side_effects=tuple(healed),
        )


# R4 backward-compatible alias
StateStore = StateStoreWAL
