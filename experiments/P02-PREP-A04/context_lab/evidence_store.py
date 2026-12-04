"""Task-isolated immutable raw evidence store with on-demand retrieval & provenance verification.

Strictly intra-task only (no cross-task sharing, no vector DB / RAG).
"""

from __future__ import annotations

import csv
import io
import json
import pathlib
import re
import time
from dataclasses import dataclass
from typing import Any

from .contracts import (
    ContentFormat,
    EvidenceAnchor,
    EvidenceSlice,
    TrustLevel,
    canonical_json,
    sha256_bytes,
)
from .isolation import redact_sensitive

_VALID_TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_DEF_CLASS_RE = re.compile(r"^\s*(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_KV_RE = re.compile(r"^([A-Z][A-Z0-9_]{2,40})\s*:\s*(.+)$")


class InvalidTaskIdError(ValueError):
    """Raised fail-closed when task_id contains invalid or traversal characters."""


class CrossTaskAccessError(PermissionError):
    """Raised fail-closed when a task attempts to access another task's evidence namespace."""


class CorruptedContextError(RuntimeError):
    """Raised fail-closed when persisted context snapshot or raw evidence blobs fail SHA-256 checks."""


class EvidenceNotFoundError(KeyError):
    """Raised when an evidence_id does not exist in the current task namespace."""


def validate_task_id(task_id: str) -> str:
    if (
        not isinstance(task_id, str)
        or not _VALID_TASK_ID_RE.fullmatch(task_id)
        or task_id in {".", ".."}
        or ".." in task_id
    ):
        raise InvalidTaskIdError(f"INVALID_TASK_ID: {task_id!r}")
    return task_id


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
    """Produce compact, deterministic structural metadata (NOT LLM summarization)."""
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
        reader = csv.reader(io.StringIO(raw_text))
        rows = list(reader)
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
        kv_keys = [
            m.group(1)
            for ln in lines
            if (m := _KV_RE.match(ln.strip())) is not None
        ]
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
    """Resolve simple deterministic JSON paths like '$.schema.max_retries' or '$.records[42].status'."""
    path = json_path.strip()
    if path == "$":
        return obj
    if not path.startswith("$."):
        raise KeyError(f"Unsupported json_path syntax: {json_path}")
    cur = obj
    tokens = path[2:].split(".")
    for tok in tokens:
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
    """Task-namespaced immutable raw evidence store with on-demand retrieval and integrity checks."""

    def __init__(
        self,
        store_root: pathlib.Path,
        task_id: str,
        explicit_secrets: list[str] | None = None,
    ) -> None:
        self.task_id = validate_task_id(task_id)
        self.store_root = pathlib.Path(store_root).resolve()
        self.task_dir = (self.store_root / self.task_id).resolve()
        if self.store_root not in self.task_dir.parents:
            raise InvalidTaskIdError(f"Task directory escapes store root: {task_id!r}")
        self.task_dir.mkdir(parents=True, exist_ok=True)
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
        """Store immutable redacted raw evidence blob in task namespace and return (record, raw_text)."""
        redacted = redact_sensitive(payload, self.explicit_secrets)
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
        blob_path.write_bytes(raw_bytes)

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
        blob_path = (self.task_dir / rec.blob_filename).resolve()
        if self.task_dir not in blob_path.parents or not blob_path.is_file():
            raise CorruptedContextError(f"Missing evidence blob {rec.blob_filename} for {rec.evidence_id}")
        raw = blob_path.read_bytes()
        actual_sha = sha256_bytes(raw)
        if actual_sha != rec.raw_sha256:
            raise CorruptedContextError(
                f"Evidence blob SHA-256 mismatch for {rec.evidence_id}: expected {rec.raw_sha256}, got {actual_sha}"
            )
        return raw.decode("utf-8")

    def export_manifest(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "seq": self._seq,
            "records": {eid: rec.to_manifest_entry() for eid, rec in sorted(self._records.items())},
        }

    def restore_from_manifest(self, manifest: dict[str, Any]) -> None:
        """Fail-closed restore of evidence manifest verifying every blob's SHA-256 on disk."""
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
            # Force full disk existence + SHA-256 integrity verification on recovery
            _ = self._read_verified_text(rec)
            restored[eid] = rec
        self._records = restored
        self._seq = int(manifest.get("seq", len(restored)))

    def get_record(self, evidence_id: str) -> EvidenceRecord:
        return self._check_namespace(evidence_id)

    def fetch_lines(
        self,
        evidence_id: str,
        start_line: int,
        end_line: int,
        max_bytes: int = 2048,
    ) -> EvidenceSlice:
        """On-demand range paging over immutable evidence without re-invoking external tools."""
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
        """Targeted on-demand substring search returning exact line-anchored bounded slices."""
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
        """On-demand structured JSON path lookup anchored to raw evidence."""
        t0 = time.perf_counter_ns()
        rec = self._check_namespace(evidence_id)
        text = self._read_verified_text(rec)
        obj = json.loads(text)
        val = _resolve_json_path(obj, json_path)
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
        """On-demand CSV row retrieval (1-indexed file line where row 1 is header)."""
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
        """Create a cryptographically verifiable EvidenceAnchor resolved directly from raw evidence."""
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
            span = locator.split(":", 1)[1]
            s_str, e_str = span.split("-", 1)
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
            obj = json.loads(text)
            val = _resolve_json_path(obj, jp)
            return canonical_json(val)
        raise ValueError(f"Unsupported locator: {locator!r}")

    def verify_anchor(self, anchor: EvidenceAnchor, expected_substring: str | None = None) -> tuple[bool, str]:
        """Independently verify that a derived summary/fact anchor matches immutable raw evidence."""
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
        actual_excerpt_sha = sha256_bytes(excerpt.encode("utf-8"))
        if actual_excerpt_sha != anchor.excerpt_sha256:
            return (False, "EXCERPT_SHA256_MISMATCH")
        if expected_substring is not None and expected_substring not in excerpt:
            return (False, "GROUNDED_VALUE_NOT_IN_EXCERPT")
        return (True, "VERIFIED")
