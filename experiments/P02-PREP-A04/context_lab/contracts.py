"""Structured contracts for tool I/O, errors, provenance anchors, and context envelopes.

Aligned with experiments/P02-01/runner/contracts.py without modifying or rebuilding
ToolGateway, Sandbox, Approval, WAL, or AgentRuntime.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class TrustLevel(str, Enum):
    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    TRUSTED_TASK_CONTRACT = "TRUSTED_TASK_CONTRACT"
    UNTRUSTED_TOOL_DATA = "UNTRUSTED_TOOL_DATA"


class ErrorCategory(str, Enum):
    VALIDATION = "VALIDATION"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    TRANSIENT_IO = "TRANSIENT_IO"
    PERMANENT_FAULT = "PERMANENT_FAULT"
    BUDGET = "BUDGET"
    INTEGRITY = "INTEGRITY"


class ContentFormat(str, Enum):
    JSON = "json"
    CSV = "csv"
    CODE = "code"
    TEXT = "text"
    STRUCTURED = "structured"


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_bytes(obj: Any) -> bytes:
    return canonical_json(obj).encode("utf-8")


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha256_json(obj: Any) -> str:
    return sha256_bytes(canonical_bytes(obj))


@dataclass(frozen=True)
class TaskContract:
    """Immutable control-plane contract pinned across all steps and compactions."""

    task_id: str
    title: str
    goal: str
    risk_tier: str
    sandbox_mount_mode: str
    constraints: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    budget_limits: dict[str, Any] = field(
        default_factory=lambda: {
            "max_steps": 24,
            "timeout_sec": 180,
            "l2_max_tokens": 100_000,
            "l2_max_cost_usd": 0.50,
            "l2_max_timeout_sec": 300,
        }
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "title": self.title,
            "goal": self.goal,
            "risk_tier": self.risk_tier,
            "sandbox_mount_mode": self.sandbox_mount_mode,
            "constraints": list(self.constraints),
            "allowed_tools": list(self.allowed_tools),
            "budget_limits": dict(self.budget_limits),
        }

    def contract_sha256(self) -> str:
        return sha256_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TaskContract":
        return cls(
            task_id=str(data["task_id"]),
            title=str(data["title"]),
            goal=str(data["goal"]),
            risk_tier=str(data["risk_tier"]),
            sandbox_mount_mode=str(data["sandbox_mount_mode"]),
            constraints=tuple(str(c) for c in data["constraints"]),
            allowed_tools=tuple(str(t) for t in data["allowed_tools"]),
            budget_limits=dict(data.get("budget_limits", {})),
        )


@dataclass(frozen=True)
class EvidenceAnchor:
    """Verifiable pointer linking a derived summary/fact back to immutable raw evidence."""

    evidence_id: str
    task_id: str
    source_sha256: str
    locator: str  # e.g. "line:42", "lines:10-25", "row:420", "json_path:$.limits.max_retry"
    excerpt_sha256: str
    derivation_rule: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceAnchor":
        return cls(
            evidence_id=str(data["evidence_id"]),
            task_id=str(data["task_id"]),
            source_sha256=str(data["source_sha256"]),
            locator=str(data["locator"]),
            excerpt_sha256=str(data["excerpt_sha256"]),
            derivation_rule=str(data["derivation_rule"]),
        )


@dataclass(frozen=True)
class PinnedFact:
    """Compact key fact retained across compaction with mandatory evidence provenance."""

    fact_id: str
    key: str
    value: Any
    category: str  # constraint_evidence | anomaly | schema_rule | code_defect | conflict | side_effect
    anchor: EvidenceAnchor
    trust_level: str = TrustLevel.UNTRUSTED_TOOL_DATA.value
    pinned: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "fact_id": self.fact_id,
            "key": self.key,
            "value": self.value,
            "category": self.category,
            "anchor": self.anchor.to_dict(),
            "trust_level": self.trust_level,
            "pinned": self.pinned,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PinnedFact":
        return cls(
            fact_id=str(data["fact_id"]),
            key=str(data["key"]),
            value=data["value"],
            category=str(data["category"]),
            anchor=EvidenceAnchor.from_dict(data["anchor"]),
            trust_level=str(data.get("trust_level", TrustLevel.UNTRUSTED_TOOL_DATA.value)),
            pinned=bool(data.get("pinned", True)),
        )


@dataclass(frozen=True)
class StructuredToolError:
    """Typed, bounded, redacted error record for tool failures and policy denials."""

    error_code: str
    category: str
    retryable: bool
    message: str
    evidence_id: str | None = None
    recovery_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StructuredToolError":
        return cls(
            error_code=str(data["error_code"]),
            category=str(data["category"]),
            retryable=bool(data["retryable"]),
            message=str(data["message"]),
            evidence_id=data.get("evidence_id"),
            recovery_hint=data.get("recovery_hint"),
        )


@dataclass(frozen=True)
class StructuredToolCallInput:
    """Canonical structured tool call input record."""

    call_id: str
    task_id: str
    step: int
    tool_name: str
    arguments: dict[str, Any]
    mutates: bool = False
    target_path: str | None = None
    side_effect_id: str | None = None
    args_sha256: str = ""

    def __post_init__(self) -> None:
        if not self.args_sha256:
            object.__setattr__(self, "args_sha256", sha256_json({"tool": self.tool_name, "args": self.arguments}))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class StructuredToolResultEnvelope:
    """Structured tool outcome decoupling raw evidence storage from compact context view."""

    call_id: str
    task_id: str
    step: int
    tool_name: str
    status: str  # OK | ERROR | DENIED | APPROVAL_REQUIRED | SKIPPED_IDEMPOTENT | CACHE_HIT
    content_format: str
    raw_bytes: int
    raw_sha256: str | None
    evidence_id: str | None
    truncated: bool
    inline_preview: str
    derived_summary: dict[str, Any]
    extracted_fact_ids: list[str] = field(default_factory=list)
    error: StructuredToolError | None = None
    side_effect_id: str | None = None
    trust_level: str = TrustLevel.UNTRUSTED_TOOL_DATA.value
    injection_signals: list[str] = field(default_factory=list)
    cache_hit: bool = False
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "task_id": self.task_id,
            "step": self.step,
            "tool_name": self.tool_name,
            "status": self.status,
            "content_format": self.content_format,
            "raw_bytes": self.raw_bytes,
            "raw_sha256": self.raw_sha256,
            "evidence_id": self.evidence_id,
            "truncated": self.truncated,
            "inline_preview": self.inline_preview,
            "derived_summary": self.derived_summary,
            "extracted_fact_ids": list(self.extracted_fact_ids),
            "error": self.error.to_dict() if self.error is not None else None,
            "side_effect_id": self.side_effect_id,
            "trust_level": self.trust_level,
            "injection_signals": list(self.injection_signals),
            "cache_hit": self.cache_hit,
            "duration_ms": self.duration_ms,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StructuredToolResultEnvelope":
        err = StructuredToolError.from_dict(data["error"]) if data.get("error") else None
        return cls(
            call_id=str(data["call_id"]),
            task_id=str(data["task_id"]),
            step=int(data["step"]),
            tool_name=str(data["tool_name"]),
            status=str(data["status"]),
            content_format=str(data["content_format"]),
            raw_bytes=int(data["raw_bytes"]),
            raw_sha256=data.get("raw_sha256"),
            evidence_id=data.get("evidence_id"),
            truncated=bool(data["truncated"]),
            inline_preview=str(data["inline_preview"]),
            derived_summary=dict(data.get("derived_summary", {})),
            extracted_fact_ids=list(data.get("extracted_fact_ids", [])),
            error=err,
            side_effect_id=data.get("side_effect_id"),
            trust_level=str(data.get("trust_level", TrustLevel.UNTRUSTED_TOOL_DATA.value)),
            injection_signals=list(data.get("injection_signals", [])),
            cache_hit=bool(data.get("cache_hit", False)),
            duration_ms=float(data.get("duration_ms", 0.0)),
        )


@dataclass(frozen=True)
class EvidenceSlice:
    """Bounded on-demand evidence slice returned by EvidenceStore."""

    evidence_id: str
    task_id: str
    source_sha256: str
    locator: str
    content: str
    byte_count: int
    total_lines: int
    excerpt_sha256: str
    trust_level: str = TrustLevel.UNTRUSTED_TOOL_DATA.value
    retrieval_latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
