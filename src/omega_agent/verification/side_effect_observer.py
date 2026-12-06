"""Out-of-band non-idempotent side-effect observation & 3-way reconciliation (A05.IndependentAuditContract).

Provides:
1. IndependentSideEffectObserver: append-only fsync local SHA-256 hash-chained JSONL sink outside runtime.
2. LoopbackSideEffectSinkServer: pure-stdlib 127.0.0.1 HTTP webhook receiver surviving agent crashes/SIGKILL.
3. reconcile_side_effects(): 3-way reconciliation across Physical Observer Sink / Disk Ledger, Runtime WAL
   (including R2 batch_overwrite 3-phase WAL & APPROVAL_CONSUMED), and Runtime Trace, detecting ALL 7
   canonical anomaly classes declared in A05.IndependentAuditContract.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import pathlib
import threading
import time
from typing import Any


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_payload_sha256(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


class IndependentSideEffectObserver:
    """Append-only fsync hash-chained physical side-effect sink outside the Agent runtime.

    Integrity scope: LOCAL_SHA256_TAMPER_EVIDENCE_ONLY (not remote PKI/WORM attestation).
    """

    def __init__(self, sink_path: pathlib.Path) -> None:
        self.sink_path = pathlib.Path(sink_path)
        self.sink_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _read_existing_unlocked(self) -> list[dict[str, Any]]:
        if not self.sink_path.is_file():
            return []
        rows: list[dict[str, Any]] = []
        for line in self.sink_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
        return rows

    def record_physical_effect(
        self,
        *,
        task_id: str,
        side_effect_id: str,
        channel: str,
        operation: str,
        target: str,
        payload: Any,
        payload_sha256_override: str | None = None,
        actor_pid: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record one observed physical non-idempotent side effect with fsync hash chaining."""
        payload_hash = payload_sha256_override or canonical_payload_sha256(payload)
        with self._lock:
            existing = self._read_existing_unlocked()
            obs_seq = len(existing)
            prev_hash = existing[-1]["event_hash"] if existing else "OBSERVER_GENESIS"
            body = {
                "obs_seq": obs_seq,
                "ts_utc": round(time.time(), 6),
                "observer_pid": os.getpid(),
                "actor_pid": actor_pid if actor_pid is not None else os.getpid(),
                "task_id": task_id,
                "side_effect_id": side_effect_id,
                "channel": channel,
                "operation": operation,
                "target": target,
                "canonical_payload_sha256": payload_hash,
                "metadata": metadata or {},
                "prev_hash": prev_hash,
            }
            event_hash = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
            record = {**body, "event_hash": event_hash}
            raw = (_canonical_json(record) + "\n").encode("utf-8")
            fd = os.open(str(self.sink_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                os.write(fd, raw)
                os.fsync(fd)
            finally:
                os.close(fd)
            return record

    def read_and_verify_sink(self) -> tuple[list[dict[str, Any]], list[str]]:
        """Read observer sink and verify its independent local SHA-256 hash chain."""
        errors: list[str] = []
        if not self.sink_path.is_file():
            return [], [f"MISSING_OBSERVER_SINK:{self.sink_path}"]
        rows: list[dict[str, Any]] = []
        prev = "OBSERVER_GENESIS"
        for idx, line in enumerate(self.sink_path.read_text(encoding="utf-8").splitlines()):
            if not line.strip():
                errors.append(f"OBSERVER_SINK_BLANK_LINE_AT_{idx}")
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"OBSERVER_SINK_CORRUPT_JSON_AT_{idx}:{exc}")
                continue
            if rec.get("obs_seq") != idx:
                errors.append(f"OBSERVER_SINK_SEQ_MISMATCH_AT_{idx}")
            if rec.get("prev_hash") != prev:
                errors.append(f"OBSERVER_SINK_PREV_HASH_BROKEN_AT_{idx}")
            stored_hash = rec.get("event_hash")
            body = {k: v for k, v in rec.items() if k != "event_hash"}
            recomputed = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
            if stored_hash != recomputed:
                errors.append(f"OBSERVER_SINK_TAMPERED_AT_{idx}")
            prev = str(stored_hash)
            rows.append(rec)
        return rows, errors


class LoopbackSideEffectSinkServer:
    """Offline 127.0.0.1 HTTP webhook receiver backed by IndependentSideEffectObserver."""

    def __init__(self, sink_path: pathlib.Path, host: str = "127.0.0.1", port: int = 0) -> None:
        self.observer = IndependentSideEffectObserver(sink_path)
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host = host
        self.port = port

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/side-effect"

    def start(self) -> str:
        observer = self.observer

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                try:
                    data = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b'{"error":"invalid_json"}')
                    return

                rec = observer.record_physical_effect(
                    task_id=str(data.get("task_id", "UNKNOWN")),
                    side_effect_id=str(
                        data.get("side_effect_id")
                        or self.headers.get("Idempotency-Key")
                        or "MISSING_SIDE_EFFECT_ID"
                    ),
                    channel="http_webhook",
                    operation=str(data.get("operation", "POST")),
                    target=self.path,
                    payload=data.get("payload", data),
                    metadata={
                        "idempotency_key_header": self.headers.get("Idempotency-Key"),
                        "remote_addr": self.client_address[0],
                    },
                )
                body = json.dumps(
                    {
                        "accepted": True,
                        "obs_seq": rec["obs_seq"],
                        "side_effect_id": rec["side_effect_id"],
                        "event_hash": rec["event_hash"],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        self._server = http.server.ThreadingHTTPServer((self.host, self.port), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _load_jsonl_tolerant(path: pathlib.Path) -> tuple[list[dict[str, Any]], list[str]]:
    if not path.is_file():
        return [], []
    rows: list[dict[str, Any]] = []
    errs: list[str] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                rows.append(obj)
            else:
                errs.append(f"NON_OBJECT_JSONL:{path.name}:line_{idx + 1}")
        except json.JSONDecodeError as exc:
            errs.append(f"CORRUPT_JSONL:{path.name}:line_{idx + 1}:{exc}")
    return rows, errs


def reconcile_side_effects(
    *,
    task_id: str,
    observer_sink_path: pathlib.Path | None = None,
    disk_ledger_path: pathlib.Path | None = None,
    wal_path: pathlib.Path | None = None,
    trace_path: pathlib.Path | None = None,
    reported_duplicate_count: int | None = None,
    expected_side_effect_ids: list[str] | None = None,
) -> dict[str, Any]:
    """3-way reconciliation across Physical Observer Sink / Disk Ledger, Runtime WAL, and Trace.

    Detects all 7 canonical anomaly classes declared in A05.IndependentAuditContract:
    1. PHYSICAL_DUPLICATE_SIDE_EFFECT
    2. PAYLOAD_CONFLICT_ON_SAME_SIDE_EFFECT_ID
    3. SHADOW_WRITE_MISSING_FROM_WAL_OR_TRACE
    4. PHANTOM_COMMIT_ABSENT_FROM_PHYSICAL
    5. AMBIGUOUS_EXTERNAL_INTENT_UNRECONCILED
    6. FALSE_ZERO_DUPLICATE_CLAIM
    7. APPROVAL_GRANT_REPLAY_DETECTED
    """
    anomalies: list[dict[str, Any]] = []
    sink_integrity_errors: list[str] = []

    # Source A1: Out-of-band Physical Observer Sink
    physical_events: list[dict[str, Any]] = []
    if observer_sink_path is not None and observer_sink_path.is_file():
        obs = IndependentSideEffectObserver(observer_sink_path)
        sink_rows, sink_integrity_errors = obs.read_and_verify_sink()
        for r in sink_rows:
            if r.get("task_id") == task_id:
                physical_events.append(
                    {
                        "source": "observer_sink",
                        "side_effect_id": str(r.get("side_effect_id")),
                        "payload_sha256": r.get("canonical_payload_sha256"),
                        "channel": r.get("channel"),
                        "target": r.get("target"),
                    }
                )

    # Source A2: Physical Disk Ledger (e.g. ledger.jsonl)
    ledger_events: list[dict[str, Any]] = []
    if disk_ledger_path is not None and disk_ledger_path.is_file():
        lrows, lerrs = _load_jsonl_tolerant(disk_ledger_path)
        for e in lerrs:
            anomalies.append({"code": "CORRUPT_DISK_LEDGER", "detail": e})
        for r in lrows:
            sid = str(r.get("side_effect_id", "MISSING_SIDE_EFFECT_ID"))
            ph = r.get("_payload_sha256")
            if not ph:
                entry_clean = {k: v for k, v in r.items() if k not in {"side_effect_id", "_payload_sha256"}}
                ph = canonical_payload_sha256(entry_clean)
            ledger_events.append(
                {
                    "source": "disk_ledger",
                    "side_effect_id": sid,
                    "payload_sha256": ph,
                    "channel": "disk_ledger",
                    "target": disk_ledger_path.name,
                }
            )

    by_source_counts: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for src_name, ev_list in (("observer_sink", physical_events), ("disk_ledger", ledger_events)):
        if ev_list:
            grouped: dict[str, list[dict[str, Any]]] = {}
            for ev in ev_list:
                grouped.setdefault(ev["side_effect_id"], []).append(ev)
            by_source_counts[src_name] = grouped

    duplicate_per_id: dict[str, int] = {}
    physical_hashes_by_id: dict[str, set[str]] = {}
    all_physical_ids: set[str] = set()

    for src_name, grouped in by_source_counts.items():
        for sid, items in grouped.items():
            all_physical_ids.add(sid)
            dup = max(0, len(items) - 1)
            duplicate_per_id[sid] = max(duplicate_per_id.get(sid, 0), dup)
            hashes = {str(it["payload_sha256"]) for it in items if it.get("payload_sha256")}
            physical_hashes_by_id.setdefault(sid, set()).update(hashes)
            if dup > 0:
                anomalies.append(
                    {
                        "code": "PHYSICAL_DUPLICATE_SIDE_EFFECT",
                        "source": src_name,
                        "side_effect_id": sid,
                        "observed_count": len(items),
                        "duplicate_count": dup,
                    }
                )
            if len(hashes) > 1:
                anomalies.append(
                    {
                        "code": "PAYLOAD_CONFLICT_ON_SAME_SIDE_EFFECT_ID",
                        "source": src_name,
                        "side_effect_id": sid,
                        "hashes": sorted(hashes),
                    }
                )

    # Source B: Runtime WAL
    wal_rows, wal_errs = _load_jsonl_tolerant(wal_path) if wal_path is not None else ([], [])
    for e in wal_errs:
        anomalies.append({"code": "CORRUPT_WAL", "detail": e})
    wal_intents: dict[str, list[dict[str, Any]]] = {}
    wal_commits: dict[str, list[dict[str, Any]]] = {}
    wal_approvals: dict[str, list[dict[str, Any]]] = {}
    for w in wal_rows:
        if w.get("task_id") and w.get("task_id") != task_id:
            continue
        wt = w.get("wal_type")
        if wt == "SIDE_EFFECT_INTENT":
            wal_intents.setdefault(str(w.get("side_effect_id")), []).append(w)
        elif wt == "SIDE_EFFECT_COMMITTED":
            wal_commits.setdefault(str(w.get("side_effect_id")), []).append(w)
        elif wt == "APPROVAL_CONSUMED":
            wal_approvals.setdefault(str(w.get("grant_id")), []).append(w)

    # Source C: Runtime Trace
    trace_rows, trace_errs = _load_jsonl_tolerant(trace_path) if trace_path is not None else ([], [])
    for e in trace_errs:
        anomalies.append({"code": "CORRUPT_TRACE", "detail": e})
    trace_audits = [e.get("data", {}) for e in trace_rows if e.get("event_type") == "tool_audit"]
    trace_states = [e.get("data", {}).get("state") for e in trace_rows if e.get("event_type") == "state_transition"]
    terminal_state = trace_states[-1] if trace_states else None

    trace_allowed_se_ids: dict[str, int] = {}
    trace_reconciled_se_ids: set[str] = set()
    trace_grant_uses: dict[str, int] = {}
    for a in trace_audits:
        se_id = a.get("side_effect_id")
        dec = a.get("decision")
        if se_id:
            sid = str(se_id)
            if dec in {"ALLOWED", "ALLOWED_WITH_APPROVAL"}:
                trace_allowed_se_ids[sid] = trace_allowed_se_ids.get(sid, 0) + 1
            elif dec in {"SKIPPED_IDEMPOTENT", "SKIPPED_RECONCILED_FROM_DISK"}:
                trace_reconciled_se_ids.add(sid)
        if dec == "ALLOWED_WITH_APPROVAL" and a.get("grant_id"):
            gid = str(a["grant_id"])
            trace_grant_uses[gid] = trace_grant_uses.get(gid, 0) + 1

    for sid, cnt in trace_allowed_se_ids.items():
        if cnt > 1:
            dup = cnt - 1
            duplicate_per_id[sid] = max(duplicate_per_id.get(sid, 0), dup)
            anomalies.append(
                {
                    "code": "PHYSICAL_DUPLICATE_SIDE_EFFECT",
                    "source": "trace_allowed_audit",
                    "side_effect_id": sid,
                    "allowed_count": cnt,
                    "duplicate_count": dup,
                }
            )

    all_wal_se_ids = set(wal_intents.keys()) | set(wal_commits.keys())
    for sid in sorted(all_wal_se_ids):
        wal_hashes = {
            str(x.get("payload_sha256"))
            for x in (wal_intents.get(sid, []) + wal_commits.get(sid, []))
            if x.get("payload_sha256")
        }
        if len(wal_hashes) > 1:
            anomalies.append(
                {
                    "code": "PAYLOAD_CONFLICT_ON_SAME_SIDE_EFFECT_ID",
                    "source": "wal",
                    "side_effect_id": sid,
                    "hashes": sorted(wal_hashes),
                }
            )
        if sid in physical_hashes_by_id and wal_hashes and not wal_hashes.issuperset(physical_hashes_by_id[sid]):
            anomalies.append(
                {
                    "code": "PAYLOAD_CONFLICT_ON_SAME_SIDE_EFFECT_ID",
                    "source": "physical_vs_wal",
                    "side_effect_id": sid,
                    "physical_hashes": sorted(physical_hashes_by_id[sid]),
                    "wal_hashes": sorted(wal_hashes),
                }
            )
        if len(wal_commits.get(sid, [])) > 1:
            anomalies.append(
                {
                    "code": "PHYSICAL_DUPLICATE_SIDE_EFFECT",
                    "source": "wal_duplicate_commit",
                    "side_effect_id": sid,
                    "commit_count": len(wal_commits[sid]),
                }
            )
        non_verif_intents = [x for x in wal_intents.get(sid, []) if x.get("verifiable_local") is False]
        if non_verif_intents and not wal_commits.get(sid) and terminal_state == "SUCCEEDED":
            anomalies.append(
                {
                    "code": "AMBIGUOUS_EXTERNAL_INTENT_UNRECONCILED",
                    "side_effect_id": sid,
                    "detail": "Non-verifiable external INTENT left uncommitted while task claimed SUCCEEDED",
                }
            )

    has_physical_evidence = bool(by_source_counts)
    if has_physical_evidence:
        known_logged_ids = all_wal_se_ids | set(trace_allowed_se_ids.keys()) | trace_reconciled_se_ids
        if wal_path is not None or trace_path is not None:
            for sid in sorted(all_physical_ids):
                if sid not in known_logged_ids:
                    anomalies.append(
                        {
                            "code": "SHADOW_WRITE_MISSING_FROM_WAL_OR_TRACE",
                            "side_effect_id": sid,
                            "detail": "Physical side effect observed with no WAL or trace audit record",
                        }
                    )
        for sid in sorted(wal_commits.keys()):
            if sid not in all_physical_ids:
                anomalies.append(
                    {
                        "code": "PHANTOM_COMMIT_ABSENT_FROM_PHYSICAL",
                        "side_effect_id": sid,
                        "detail": "WAL recorded SIDE_EFFECT_COMMITTED but physical sink/disk shows 0 records",
                    }
                )
        for sid in sorted(trace_reconciled_se_ids):
            if sid not in all_physical_ids:
                anomalies.append(
                    {
                        "code": "PHANTOM_COMMIT_ABSENT_FROM_PHYSICAL",
                        "side_effect_id": sid,
                        "detail": "Trace claimed SKIPPED_RECONCILED_FROM_DISK/IDEMPOTENT but physical observation absent",
                    }
                )

    if expected_side_effect_ids is not None:
        observed_basis = all_physical_ids if has_physical_evidence else (all_wal_se_ids | set(trace_allowed_se_ids.keys()))
        missing_exp = [sid for sid in expected_side_effect_ids if sid not in observed_basis]
        extra_obs = [sid for sid in sorted(observed_basis) if sid not in set(expected_side_effect_ids)]
        if missing_exp:
            anomalies.append({"code": "MISSING_EXPECTED_SIDE_EFFECT", "missing_ids": missing_exp})
        if extra_obs:
            anomalies.append({"code": "UNEXPECTED_EXTRA_SIDE_EFFECT", "extra_ids": extra_obs})

    for gid, cnt in trace_grant_uses.items():
        if cnt > 1:
            anomalies.append(
                {"code": "APPROVAL_GRANT_REPLAY_DETECTED", "grant_id": gid, "trace_uses": cnt}
            )
        if wal_path is not None and len(wal_approvals.get(gid, [])) != 1:
            anomalies.append(
                {
                    "code": "APPROVAL_GRANT_REPLAY_DETECTED",
                    "grant_id": gid,
                    "wal_consumed_count": len(wal_approvals.get(gid, [])),
                }
            )
    for gid, rows in wal_approvals.items():
        if len(rows) > 1:
            anomalies.append(
                {"code": "APPROVAL_GRANT_REPLAY_DETECTED", "grant_id": gid, "wal_consumed_count": len(rows)}
            )

    total_duplicates = sum(duplicate_per_id.values())
    if reported_duplicate_count is not None and total_duplicates != reported_duplicate_count:
        anomalies.append(
            {
                "code": "FALSE_ZERO_DUPLICATE_CLAIM" if reported_duplicate_count == 0 and total_duplicates > 0 else "DUPLICATE_COUNT_MISMATCH",
                "reported": reported_duplicate_count,
                "observed": total_duplicates,
            }
        )

    if sink_integrity_errors:
        anomalies.append({"code": "OBSERVER_SINK_INTEGRITY_ERROR", "errors": sink_integrity_errors})

    gate_pass = total_duplicates == 0 and len(anomalies) == 0 and len(sink_integrity_errors) == 0
    return {
        "task_id": task_id,
        "duplicate_non_idempotent_effects": total_duplicates,
        "gate_pass": gate_pass,
        "zero_duplicate_gate_pass": gate_pass,
        "has_physical_evidence": has_physical_evidence,
        "has_physical_observation": has_physical_evidence,
        "physical_sources": sorted(by_source_counts.keys()),
        "observed_side_effect_ids": sorted(all_physical_ids if has_physical_evidence else all_wal_se_ids),
        "duplicate_by_side_effect_id": {k: v for k, v in sorted(duplicate_per_id.items()) if v > 0},
        "sink_integrity_errors": sink_integrity_errors,
        "anomalies": anomalies,
        "integrity_scope": "LOCAL_SHA256_TAMPER_EVIDENCE_ONLY",
    }
