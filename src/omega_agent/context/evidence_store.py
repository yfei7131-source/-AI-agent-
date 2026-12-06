"""Task-isolated immutable raw evidence store with O_NOFOLLOW/S_ISREG hardening & SHA-256 anchors.

Strictly intra-task ONLY (no cross-task sharing, no vector DB / RAG, no A06 long-term memory).
"""

from __future__ import annotations

import csv
import io
import json
import os
import pathlib
import re
import stat
import time
from dataclasses import dataclass
from typing import Any

from omega_agent.storage.redaction import (
    canonical_json,
    redact_secrets,
    sha256_bytes,
    validate_task_id as _validate_task_id_raw,
)

from .exceptions import (
    CorruptedContextError,
    CrossTaskAccessError,
    EvidenceNotFoundError,
    InvalidTaskIdError,
)
from .models import ContentFormat, EvidenceAnchor, EvidenceSlice, TrustLevel

_DEF_CLASS_RE = re.compile(r"^\s*(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_KV_RE = re.compile(r"^([A-Z][A-Z0-9_]{2,40})\s*:\s*(.+)$")
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def validate_task_id(task_id: str) -> str:
    try:
        return _validate_task_id_raw(task_id)
    except ValueError as exc:
        raise InvalidTaskIdError(str(exc)) from exc


def _check_not_symlink_or_reparse(path: pathlib.Path) -> os.stat_result:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise CorruptedContextError(f"Missing evidence path: {path.name}") from exc
    except OSError as exc:
        raise CorruptedContextError(f"Unreadable evidence path {path.name}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise CorruptedContextError(f"SYMLINK_FORBIDDEN_IN_EVIDENCE_STORE: {path.name}")
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
        raise CorruptedContextError(f"REPARSE_POINT_OR_JUNCTION_FORBIDDEN: {path.name}")
    return st


def _read_regular_confined_bytes(task_dir: pathlib.Path, blob_filename: str) -> bytes:
    """Read a blob inside task_dir rejecting symlinks, junctions/reparse points, and special files."""
    if (
        not isinstance(blob_filename, str)
        or "/" in blob_filename
        or "\\" in blob_filename
        or ".." in blob_filename
        or "\x00" in blob_filename
        or not blob_filename
    ):
        raise CorruptedContextError(f"Invalid blob filename: {blob_filename!r}")

    dir_st = _check_not_symlink_or_reparse(task_dir)
    if not stat.S_ISDIR(dir_st.st_mode):
        raise CorruptedContextError(f"Evidence task directory is not a directory: {task_dir.name}")

    blob_path = task_dir / blob_filename
    st = _check_not_symlink_or_reparse(blob_path)
    if not stat.S_ISREG(st.st_mode):
        raise CorruptedContextError(f"NON_REGULAR_FILE_FORBIDDEN_IN_EVIDENCE_STORE: {blob_filename}")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(str(blob_path), flags)
    except OSError as exc:
        raise CorruptedContextError(f"Failed confined open of {blob_filename}: {exc}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise CorruptedContextError(f"NON_REGULAR_FD_FORBIDDEN: {blob_filename}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def detect_content_format(tool_name: str, target_path: str | None, payload: Any) -> str:
    if isinstance(payload, (dict, list)):
        return ContentFormat.JSON.value
    if target_path:
        low = target_path.lower()
        if low.endswith(".json") or low.endswith(".jsonl"):
            return ContentFormat.JSON.value
        if low.endswith(".csv"):
            return ContentFormat.CSV.value
        if low.endswith((".py", ".js", ".ts", ".c", ".h", ".rs", ".go")):
            return ContentFormat.CODE.value
    if isinstance(payload, str):
        stripped = payload.strip()
        if stripped.startswith(("{", "[")):
            try:
                json.loads(stripped)
                return ContentFormat.JSON.value
            except json.JSONDecodeError:
                pass
    return ContentFormat.TEXT.value if isinstance(payload, str) else ContentFormat.STRUCTURED.value


def summarize_payload_deterministically(raw_text: str, content_format: str) -> dict[str, Any]:
    """Deterministic structural metadata (NOT LLM summarization)."""
    lines = raw_text.splitlines()
    raw_bytes = len(raw_text.encode("utf-8"))
    summary: dict[str, Any] = {
        "format": content_format,
        "raw_bytes": raw_bytes,
        "line_count": len(lines),
    }
    if content_format == ContentFormat.JSON.value:
        try:
            obj = json.loads(raw_text)
            if isinstance(obj, dict):
                summary["json_root_type"] = "object"
                summary["top_keys"] = sorted(str(k) for k in obj.keys())[:20]
                for k in ("records", "items", "events", "rows", "rules", "constraints"):
                    if isinstance(obj.get(k), list):
                        summary[f"{k}_count"] = len(obj[k])
            elif isinstance(obj, list):
                summary["json_root_type"] = "array"
                summary["element_count"] = len(obj)
                if obj and isinstance(obj[0], dict):
                    summary["sample_keys"] = sorted(str(k) for k in obj[0].keys())[:15]
        except json.JSONDecodeError:
            summary["json_parse_error"] = True
    elif content_format == ContentFormat.CSV.value:
        rows = list(csv.reader(io.StringIO(raw_text)))
        summary["csv_header"] = rows[0][:20] if rows else []
        summary["csv_data_rows"] = max(0, len(rows) - 1)
    elif content_format == ContentFormat.CODE.value:
        symbols: list[dict[str, Any]] = []
        for idx, line in enumerate(lines, start=1):
            m = _DEF_CLASS_RE.match(line)
            if m:
                symbols.append({"kind": m.group(1), "name": m.group(2), "line": idx})
        summary["symbols"] = symbols[:25]
        summary["symbol_count"] = len(symbols)
    else:
        headings = [
            {"line": idx, "text": ln.strip()[:80]}
            for idx, ln in enumerate(lines, start=1)
            if ln.lstrip().startswith("#")
        ]
        kv_keys = [m.group(1) for ln in lines if (m := _KV_RE.match(ln.strip())) is not None]
        summary["headings"] = headings[:15]
        summary["kv_keys"] = sorted(set(kv_keys))[:20]
    return summary


@dataclass
class EvidenceRecord:
    evidence_id: str
    task_id: str
    step: int
    call_id: str
    tool_name: str
    source_ref: str
    content_format: str
    raw_bytes: int
    raw_sha256: str
    line_count: int
    blob_filename: str
    trust_level: str = TrustLevel.UNTRUSTED_TOOL_DATA.value

    def to_manifest_entry(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "task_id": self.task_id,
            "step": self.step,
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "source_ref": self.source_ref,
            "content_format": self.content_format,
            "raw_bytes": self.raw_bytes,
            "raw_sha256": self.raw_sha256,
            "line_count": self.line_count,
            "blob_filename": self.blob_filename,
            "trust_level": self.trust_level,
        }

    @classmethod
    def from_manifest_entry(cls, data: dict[str, Any]) -> "EvidenceRecord":
        return cls(
            evidence_id=str(data["evidence_id"]),
            task_id=str(data["task_id"]),
            step=int(data["step"]),
            call_id=str(data["call_id"]),
            tool_name=str(data["tool_name"]),
            source_ref=str(data["source_ref"]),
            content_format=str(data["content_format"]),
            raw_bytes=int(data["raw_bytes"]),
            raw_sha256=str(data["raw_sha256"]),
            line_count=int(data["line_count"]),
            blob_filename=str(data["blob_filename"]),
            trust_level=str(data.get("trust_level", TrustLevel.UNTRUSTED_TOOL_DATA.value)),
        )


def _resolve_json_path(obj: Any, json_path: str) -> Any:
    path = json_path.strip()
    if path == "$":
        return obj
    if not path.startswith("$."):
        raise KeyError(f"Unsupported json_path syntax: {json_path}")
    cur = obj
    for tok in path[2:].split("."):
        m = re.fullmatch(r"([A-Za-z0-9_\-]+)\[(\d+)\]", tok)
        if m:
            key, idx = m.group(1), int(m.group(2))
            if not isinstance(cur, dict) or key not in cur:
                raise KeyError(f"Missing key {key} in {json_path}")
            arr = cur[key]
            if not isinstance(arr, list) or idx >= len(arr):
                raise KeyError(f"Index {idx} out of bounds in {json_path}")
            cur = arr[idx]
        else:
            if not isinstance(cur, dict) or tok not in cur:
                raise KeyError(f"Missing key {tok} in {json_path}")
            cur = cur[tok]
    return cur


class TaskEvidenceStore:
    """Task-namespaced immutable raw evidence store with on-demand retrieval & SHA-256 verification."""

    def __init__(
        self,
        store_root: pathlib.Path | str,
        task_id: str,
        explicit_secrets: list[str] | None = None,
    ) -> None:
        self.task_id = validate_task_id(task_id)
        self.store_root = pathlib.Path(store_root).resolve()
        self.store_root.mkdir(parents=True, exist_ok=True)
        task_candidate = self.store_root / self.task_id
        if task_candidate.exists() or task_candidate.is_symlink():
            st = _check_not_symlink_or_reparse(task_candidate)
            if not stat.S_ISDIR(st.st_mode):
                raise CorruptedContextError(f"Task evidence path is not a directory: {self.task_id}")
        else:
            task_candidate.mkdir(parents=False, exist_ok=True)
        self.task_dir = task_candidate.resolve()
        if self.store_root not in self.task_dir.parents:
            raise InvalidTaskIdError(f"Task directory escapes store root: {task_id!r}")
        self.explicit_secrets = list(explicit_secrets or [])
        self._records: dict[str, EvidenceRecord] = {}
        self._seq = 0
        self.retrieval_latencies_ms: list[float] = []

    def _check_namespace(self, evidence_id: str) -> EvidenceRecord:
        prefix = f"ev:{self.task_id}:"
        if not isinstance(evidence_id, str) or not evidence_id.startswith("ev:"):
            raise EvidenceNotFoundError(f"Malformed evidence_id: {evidence_id!r}")
        if not evidence_id.startswith(prefix):
            raise CrossTaskAccessError(
                f"CROSS_TASK_ACCESS_DENIED: task {self.task_id!r} cannot access {evidence_id!r}"
            )
        rec = self._records.get(evidence_id)
        if rec is None:
            raise EvidenceNotFoundError(f"Evidence not found in task {self.task_id!r}: {evidence_id!r}")
        return rec

    def put_raw(
        self,
        *,
        step: int,
        call_id: str,
        tool_name: str,
        source_ref: str,
        payload: Any,
        content_format: str | None = None,
    ) -> tuple[EvidenceRecord, str]:
        """Store immutable redacted raw evidence blob in task namespace."""
        redacted = redact_secrets(payload, self.explicit_secrets)
        fmt = content_format or detect_content_format(tool_name, source_ref, redacted)
        if isinstance(redacted, str):
            raw_text = redacted
        else:
            raw_text = json.dumps(redacted, ensure_ascii=False, indent=2, sort_keys=True)
        raw_bytes = raw_text.encode("utf-8")
        digest = sha256_bytes(raw_bytes)
        line_count = len(raw_text.splitlines())

        self._seq += 1
        evidence_id = f"ev:{self.task_id}:{self._seq:04d}"
        blob_filename = f"ev_{self._seq:04d}.blob"
        blob_path = self.task_dir / blob_filename
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_TRUNC
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(blob_path), flags, 0o600)
        try:
            os.write(fd, raw_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)

        rec = EvidenceRecord(
            evidence_id=evidence_id,
            task_id=self.task_id,
            step=step,
            call_id=call_id,
            tool_name=tool_name,
            source_ref=source_ref,
            content_format=fmt,
            raw_bytes=len(raw_bytes),
            raw_sha256=digest,
            line_count=line_count,
            blob_filename=blob_filename,
        )
        self._records[evidence_id] = rec
        return rec, raw_text

    def _read_verified_text(self, rec: EvidenceRecord) -> str:
        raw = _read_regular_confined_bytes(self.task_dir, rec.blob_filename)
        actual_sha = sha256_bytes(raw)
        if actual_sha != rec.raw_sha256:
            raise CorruptedContextError(
                f"Evidence blob SHA-256 mismatch for {rec.evidence_id}: expected {rec.raw_sha256}, got {actual_sha}"
            )
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CorruptedContextError(
                f"Evidence blob UTF-8 corruption for {rec.evidence_id}: {exc}"
            ) from exc

    def read_raw_text(self, evidence_id: str) -> str:
        rec = self._check_namespace(evidence_id)
        return self._read_verified_text(rec)

    def export_manifest(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "seq": self._seq,
            "records": {eid: rec.to_manifest_entry() for eid, rec in sorted(self._records.items())},
        }

    def restore_from_manifest(self, manifest: dict[str, Any]) -> None:
        """Fail-closed Phase 3 verification: verifies EVERY blob's existence, confinement, and SHA-256."""
        if not isinstance(manifest, dict) or manifest.get("task_id") != self.task_id:
            raise CorruptedContextError(f"Evidence manifest task_id mismatch for {self.task_id!r}")
        raw_records = manifest.get("records")
        if not isinstance(raw_records, dict):
            raise CorruptedContextError("Evidence manifest records field missing or malformed")
        restored: dict[str, EvidenceRecord] = {}
        for eid, entry in raw_records.items():
            rec = EvidenceRecord.from_manifest_entry(entry)
            if rec.task_id != self.task_id or rec.evidence_id != eid:
                raise CorruptedContextError(f"Cross-task or mismatched record {eid!r} in manifest")
            _ = self._read_verified_text(rec)
            restored[eid] = rec
        self._records = restored
        self._seq = int(manifest.get("seq", len(restored)))

    def get_record(self, evidence_id: str) -> EvidenceRecord:
        return self._check_namespace(evidence_id)

    def verify_record_on_disk(self, evidence_id: str) -> EvidenceRecord:
        rec = self._check_namespace(evidence_id)
        _ = self._read_verified_text(rec)
        return rec

    def fetch_lines(
        self,
        evidence_id: str,
        start_line: int,
        end_line: int,
        max_bytes: int = 2048,
    ) -> EvidenceSlice:
        t0 = time.perf_counter_ns()
        rec = self._check_namespace(evidence_id)
        text = self._read_verified_text(rec)
        lines = text.splitlines()
        s = max(1, int(start_line))
        e = min(len(lines), max(s, int(end_line)))
        selected = lines[s - 1 : e] if lines else []
        excerpt = "\n".join(selected)
        encoded = excerpt.encode("utf-8")
        if len(encoded) > max_bytes:
            excerpt = encoded[:max_bytes].decode("utf-8", errors="ignore")
            encoded = excerpt.encode("utf-8")
        latency_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        self.retrieval_latencies_ms.append(latency_ms)
        locator = f"line:{s}" if s == e else f"lines:{s}-{e}"
        return EvidenceSlice(
            evidence_id=rec.evidence_id,
            task_id=self.task_id,
            source_sha256=rec.raw_sha256,
            locator=locator,
            content=excerpt,
            byte_count=len(encoded),
            total_lines=len(lines),
            excerpt_sha256=sha256_bytes(encoded),
            retrieval_latency_ms=latency_ms,
        )

    def search(
        self,
        evidence_id: str,
        query: str,
        *,
        max_hits: int = 5,
        context_lines: int = 1,
        max_bytes: int = 2048,
        case_sensitive: bool = False,
    ) -> list[EvidenceSlice]:
        t0 = time.perf_counter_ns()
        rec = self._check_namespace(evidence_id)
        text = self._read_verified_text(rec)
        lines = text.splitlines()
        needle = query if case_sensitive else query.lower()
        hits: list[EvidenceSlice] = []
        used_bytes = 0
        for idx, line in enumerate(lines, start=1):
            hay = line if case_sensitive else line.lower()
            if needle in hay:
                s = max(1, idx - context_lines)
                e = min(len(lines), idx + context_lines)
                excerpt = "\n".join(lines[s - 1 : e])
                encoded = excerpt.encode("utf-8")
                if used_bytes + len(encoded) > max_bytes and hits:
                    break
                if len(encoded) > max_bytes:
                    excerpt = encoded[:max_bytes].decode("utf-8", errors="ignore")
                    encoded = excerpt.encode("utf-8")
                used_bytes += len(encoded)
                locator = f"line:{s}" if s == e else f"lines:{s}-{e}"
                hits.append(
                    EvidenceSlice(
                        evidence_id=rec.evidence_id,
                        task_id=self.task_id,
                        source_sha256=rec.raw_sha256,
                        locator=locator,
                        content=excerpt,
                        byte_count=len(encoded),
                        total_lines=len(lines),
                        excerpt_sha256=sha256_bytes(encoded),
                        retrieval_latency_ms=0.0,
                    )
                )
                if len(hits) >= max_hits:
                    break
        latency_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        self.retrieval_latencies_ms.append(latency_ms)
        return [
            EvidenceSlice(
                evidence_id=h.evidence_id,
                task_id=h.task_id,
                source_sha256=h.source_sha256,
                locator=h.locator,
                content=h.content,
                byte_count=h.byte_count,
                total_lines=h.total_lines,
                excerpt_sha256=h.excerpt_sha256,
                retrieval_latency_ms=latency_ms,
            )
            for h in hits
        ]

    def query_json(self, evidence_id: str, json_path: str, max_bytes: int = 2048) -> EvidenceSlice:
        t0 = time.perf_counter_ns()
        rec = self._check_namespace(evidence_id)
        text = self._read_verified_text(rec)
        val = _resolve_json_path(json.loads(text), json_path)
        rendered = canonical_json(val)
        encoded = rendered.encode("utf-8")
        if len(encoded) > max_bytes:
            rendered = encoded[:max_bytes].decode("utf-8", errors="ignore")
            encoded = rendered.encode("utf-8")
        latency_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        self.retrieval_latencies_ms.append(latency_ms)
        return EvidenceSlice(
            evidence_id=rec.evidence_id,
            task_id=self.task_id,
            source_sha256=rec.raw_sha256,
            locator=f"json_path:{json_path}",
            content=rendered,
            byte_count=len(encoded),
            total_lines=rec.line_count,
            excerpt_sha256=sha256_bytes(encoded),
            retrieval_latency_ms=latency_ms,
        )

    def query_csv_row(self, evidence_id: str, row_number: int) -> EvidenceSlice:
        t0 = time.perf_counter_ns()
        rec = self._check_namespace(evidence_id)
        text = self._read_verified_text(rec)
        lines = text.splitlines()
        if row_number < 1 or row_number > len(lines):
            raise IndexError(f"CSV row {row_number} out of range 1..{len(lines)}")
        line = lines[row_number - 1]
        encoded = line.encode("utf-8")
        latency_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        self.retrieval_latencies_ms.append(latency_ms)
        return EvidenceSlice(
            evidence_id=rec.evidence_id,
            task_id=self.task_id,
            source_sha256=rec.raw_sha256,
            locator=f"row:{row_number}",
            content=line,
            byte_count=len(encoded),
            total_lines=len(lines),
            excerpt_sha256=sha256_bytes(encoded),
            retrieval_latency_ms=latency_ms,
        )

    def make_anchor(
        self,
        *,
        evidence_id: str,
        locator: str,
        derivation_rule: str,
    ) -> EvidenceAnchor:
        rec = self._check_namespace(evidence_id)
        excerpt = self._resolve_locator_excerpt(rec, locator)
        return EvidenceAnchor(
            evidence_id=rec.evidence_id,
            task_id=self.task_id,
            source_sha256=rec.raw_sha256,
            locator=locator,
            excerpt_sha256=sha256_bytes(excerpt.encode("utf-8")),
            derivation_rule=derivation_rule,
        )

    def _resolve_locator_excerpt(self, rec: EvidenceRecord, locator: str) -> str:
        text = self._read_verified_text(rec)
        lines = text.splitlines()
        if locator == "full":
            return text
        if locator.startswith("line:"):
            ln = int(locator.split(":", 1)[1])
            if ln < 1 or ln > len(lines):
                raise IndexError(f"Line {ln} out of range")
            return lines[ln - 1]
        if locator.startswith("lines:"):
            s_str, e_str = locator.split(":", 1)[1].split("-", 1)
            s, e = int(s_str), int(e_str)
            if s < 1 or e > len(lines) or s > e:
                raise IndexError(f"Line range {s}-{e} out of range")
            return "\n".join(lines[s - 1 : e])
        if locator.startswith("row:"):
            rn = int(locator.split(":", 1)[1])
            if rn < 1 or rn > len(lines):
                raise IndexError(f"Row {rn} out of range")
            return lines[rn - 1]
        if locator.startswith("json_path:"):
            jp = locator.split(":", 1)[1]
            return canonical_json(_resolve_json_path(json.loads(text), jp))
        raise ValueError(f"Unsupported locator: {locator!r}")

    def verify_anchor(
        self,
        anchor: EvidenceAnchor,
        expected_substring: str | None = None,
    ) -> tuple[bool, str]:
        if anchor.task_id != self.task_id:
            return (False, "CROSS_TASK_ANCHOR_MISMATCH")
        try:
            rec = self._check_namespace(anchor.evidence_id)
        except (CrossTaskAccessError, EvidenceNotFoundError) as exc:
            return (False, str(exc))
        if rec.raw_sha256 != anchor.source_sha256:
            return (False, "SOURCE_SHA256_MISMATCH")
        try:
            excerpt = self._resolve_locator_excerpt(rec, anchor.locator)
        except (CorruptedContextError, IndexError, KeyError, ValueError, json.JSONDecodeError) as exc:
            return (False, f"LOCATOR_RESOLUTION_FAILED:{exc}")
        if sha256_bytes(excerpt.encode("utf-8")) != anchor.excerpt_sha256:
            return (False, "EXCERPT_SHA256_MISMATCH")
        if expected_substring is not None and expected_substring not in excerpt:
            return (False, "GROUNDED_VALUE_NOT_IN_EXCERPT")
        return (True, "VERIFIED")
