"""A04-owned context data models wrapping A01.PublicTypesRegistry without redefining shared types."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from omega_agent.contracts import (
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    TOOL_OUTCOME_STATUSES,
    TaskSpec,
)
from omega_agent.storage.redaction import canonical_sha256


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


@dataclass(frozen=True)
class TaskContract:
    """Immutable control-plane projection of A01 TaskSpec pinned across all compactions."""

    task_id: str
    title: str
    goal: str
    risk_tier: str
    sandbox_mount_mode: str
    constraints: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    budget_limits: dict[str, Any] = field(
        default_factory=lambda: {
            "max_steps": 12,
            "timeout_sec": 120,
            "max_retries": 3,
            "l2_max_tokens": L2_HARD_MAX_TOKENS,
            "l2_max_cost_usd": L2_HARD_MAX_COST_USD,
            "l2_max_timeout_sec": L2_HARD_MAX_TIMEOUT_SEC,
        }
    )

    @classmethod
    def from_task_spec(cls, task: TaskSpec) -> "TaskContract":
        risk_val = task.risk_tier.value if hasattr(task.risk_tier, "value") else str(task.risk_tier)
        return cls(
            task_id=task.task_id,
            title=task.title,
            goal=task.goal,
            risk_tier=risk_val,
            sandbox_mount_mode=task.sandbox_mount_mode,
            constraints=tuple(str(c) for c in task.constraints),
            allowed_tools=tuple(str(t) for t in task.allowed_tools),
            budget_limits={
                "max_steps": task.budget.max_steps,
                "timeout_sec": task.budget.timeout_sec,
                "max_tokens": min(task.budget.max_tokens, L2_HARD_MAX_TOKENS),
                "max_cost_usd": min(task.budget.max_cost_usd, L2_HARD_MAX_COST_USD),
                "max_retries": task.budget.max_retries,
                "l2_max_tokens": L2_HARD_MAX_TOKENS,
                "l2_max_cost_usd": L2_HARD_MAX_COST_USD,
                "l2_max_timeout_sec": L2_HARD_MAX_TIMEOUT_SEC,
            },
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
        return canonical_sha256(self.to_dict())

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
    """Cryptographically verifiable pointer linking a derived fact back to raw evidence."""

    evidence_id: str
    task_id: str
    source_sha256: str
    locator: str  # line:N | lines:A-B | row:N | json_path:$.a.b | full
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
    """Compact key fact retained across compaction with mandatory SHA-256 EvidenceAnchor."""

    fact_id: str
    key: str
    value: Any
    category: str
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
    """Typed, bounded, redacted error summary for tool failures and policy denials."""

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


@dataclass
class StructuredToolResultEnvelope:
    """A04 envelope wrapping frozen R4 ToolOutcome 1-to-1 by call_id.

    Status strictly uses the 5 frozen ToolOutcome statuses (OK | ERROR | DENIED |
    APPROVAL_REQUIRED | SKIPPED_IDEMPOTENT). Derived read-cache hits mark cache_hit=True
    here and NEVER fabricate an external ToolOutcome.
    """

    task_id: str
    call_id: str
    step: int
    tool_name: str
    status: str
    side_effect_id: str | None
    canonical_args_sha256: str
    content_format: str
    raw_bytes: int
    source_sha256: str | None
    evidence_id: str | None
    truncated: bool
    inline_preview: str
    derived_summary: dict[str, Any]
    extracted_fact_ids: list[str] = field(default_factory=list)
    error: StructuredToolError | None = None
    trust_level: str = TrustLevel.UNTRUSTED_TOOL_DATA.value
    injection_signals: list[str] = field(default_factory=list)
    cache_hit: bool = False
    duration_ms: float = 0.0

    def __post_init__(self) -> None:
        if self.status not in TOOL_OUTCOME_STATUSES:
            raise ValueError(
                f"StructuredToolResultEnvelope.status must be one of {sorted(TOOL_OUTCOME_STATUSES)}, got {self.status!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "call_id": self.call_id,
            "step": self.step,
            "tool_name": self.tool_name,
            "status": self.status,
            "side_effect_id": self.side_effect_id,
            "canonical_args_sha256": self.canonical_args_sha256,
            "content_format": self.content_format,
            "raw_bytes": self.raw_bytes,
            "source_sha256": self.source_sha256,
            "evidence_id": self.evidence_id,
            "truncated": self.truncated,
            "inline_preview": self.inline_preview,
            "derived_summary": self.derived_summary,
            "extracted_fact_ids": list(self.extracted_fact_ids),
            "error": self.error.to_dict() if self.error is not None else None,
            "trust_level": self.trust_level,
            "injection_signals": list(self.injection_signals),
            "cache_hit": self.cache_hit,
            "duration_ms": self.duration_ms,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StructuredToolResultEnvelope":
        err = StructuredToolError.from_dict(data["error"]) if data.get("error") else None
        return cls(
            task_id=str(data["task_id"]),
            call_id=str(data["call_id"]),
            step=int(data["step"]),
            tool_name=str(data["tool_name"]),
            status=str(data["status"]),
            side_effect_id=data.get("side_effect_id"),
            canonical_args_sha256=str(data["canonical_args_sha256"]),
            content_format=str(data["content_format"]),
            raw_bytes=int(data["raw_bytes"]),
            source_sha256=data.get("source_sha256"),
            evidence_id=data.get("evidence_id"),
            truncated=bool(data["truncated"]),
            inline_preview=str(data["inline_preview"]),
            derived_summary=dict(data.get("derived_summary", {})),
            extracted_fact_ids=list(data.get("extracted_fact_ids", [])),
            error=err,
            trust_level=str(data.get("trust_level", TrustLevel.UNTRUSTED_TOOL_DATA.value)),
            injection_signals=list(data.get("injection_signals", [])),
            cache_hit=bool(data.get("cache_hit", False)),
            duration_ms=float(data.get("duration_ms", 0.0)),
        )


@dataclass(frozen=True)
class EvidenceSlice:
    """Bounded on-demand read-only slice returned by TaskEvidenceStore."""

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
