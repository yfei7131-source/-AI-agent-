"""A04-owned context data models wrapping A01.PublicTypesRegistry without redefining shared types."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import asdict, dataclass, field
from enum import Enum
import math
from types import MappingProxyType
from typing import Any

from omega_agent.contracts import (
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    TOOL_OUTCOME_STATUSES,
    TaskSpec,
)
from omega_agent.storage.redaction import canonical_sha256


class _FrozenJsonMapping(Mapping[str, Any]):
    """Read-only, deeply frozen JSON-object mapping backed by a private MappingProxyType.

    Supports standard read-only mapping access, equality with ordinary dicts, copy/deepcopy,
    pickle, and hashing while rejecting item assignment/deletion, attribute mutation, and
    mutating dict methods.
    """

    __slots__ = ("_proxy",)

    def __init__(self, private_frozen_dict: dict[str, Any]) -> None:
        object.__setattr__(self, "_proxy", MappingProxyType(private_frozen_dict))

    def __getitem__(self, key: str) -> Any:
        return self._proxy[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._proxy)

    def __len__(self) -> int:
        return len(self._proxy)

    def __contains__(self, key: object) -> bool:
        return key in self._proxy

    def __repr__(self) -> str:
        return f"_FrozenJsonMapping({dict(self._proxy)!r})"

    def __hash__(self) -> int:
        return hash(tuple(sorted(self._proxy.items())))

    def __setattr__(self, name: str, value: Any) -> None:
        raise TypeError("_FrozenJsonMapping is immutable")

    def __delattr__(self, name: str) -> None:
        raise TypeError("_FrozenJsonMapping is immutable")

    def copy(self) -> dict[str, Any]:
        return _thaw_json_value(self)

    def __or__(self, other: Any) -> dict[str, Any]:
        if isinstance(other, Mapping):
            merged = _thaw_json_value(self)
            merged.update(_thaw_json_value(other) if isinstance(other, _FrozenJsonMapping) else dict(other))
            return merged
        return NotImplemented

    def __ror__(self, other: Any) -> dict[str, Any]:
        if isinstance(other, Mapping):
            merged = _thaw_json_value(other) if isinstance(other, _FrozenJsonMapping) else dict(other)
            merged.update(_thaw_json_value(self))
            return merged
        return NotImplemented

    def __copy__(self) -> "_FrozenJsonMapping":
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> "_FrozenJsonMapping":
        return self

    def __reduce__(self) -> tuple[Any, ...]:
        return (_unpickle_frozen_json_mapping, (_thaw_json_value(self),))


def _unpickle_frozen_json_mapping(raw: dict[str, Any]) -> _FrozenJsonMapping:
    return _freeze_json_mapping(raw)


def _freeze_json_value(value: Any, *, seen: set[int], path: str) -> Any:
    """Recursively validate and freeze supported JSON values without silent coercion."""
    if value is None:
        return None
    vtype = type(value)
    if vtype is bool or vtype is int or vtype is str:
        return value
    if vtype is float:
        if not math.isfinite(value):
            raise ValueError(
                f"Non-finite float is not allowed in TaskContract.budget_limits at {path}: {value!r}"
            )
        return value
    if isinstance(value, _FrozenJsonMapping):
        return value
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in seen:
            raise ValueError(f"Cyclic reference detected in TaskContract.budget_limits at {path}")
        seen.add(obj_id)
        try:
            frozen_dict: dict[str, Any] = {}
            for k, v in value.items():
                if type(k) is not str:
                    raise TypeError(
                        f"TaskContract.budget_limits keys must be str at {path}, got {type(k).__name__!r}"
                    )
                frozen_dict[k] = _freeze_json_value(v, seen=seen, path=f"{path}.{k}")
            return _FrozenJsonMapping(frozen_dict)
        finally:
            seen.remove(obj_id)
    if vtype is list or vtype is tuple:
        obj_id = id(value)
        if obj_id in seen:
            raise ValueError(f"Cyclic reference detected in TaskContract.budget_limits at {path}")
        seen.add(obj_id)
        try:
            return tuple(
                _freeze_json_value(item, seen=seen, path=f"{path}[{idx}]")
                for idx, item in enumerate(value)
            )
        finally:
            seen.remove(obj_id)
    raise TypeError(
        f"Unsupported value type {vtype.__name__!r} in TaskContract.budget_limits at {path}; "
        "only finite JSON scalars, mappings with str keys, and lists/tuples are allowed"
    )


def _freeze_json_mapping(mapping: Any, *, path: str = "budget_limits") -> _FrozenJsonMapping:
    if isinstance(mapping, _FrozenJsonMapping):
        return mapping
    if not isinstance(mapping, Mapping):
        raise TypeError(
            f"TaskContract.{path} must be a mapping, got {type(mapping).__name__!r}"
        )
    frozen = _freeze_json_value(mapping, seen=set(), path=path)
    assert isinstance(frozen, _FrozenJsonMapping)
    return frozen


def _thaw_json_value(value: Any) -> Any:
    """Return a fresh, detached, JSON-serializable ordinary dict/list copy of frozen JSON data."""
    if isinstance(value, Mapping):
        return {k: _thaw_json_value(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_json_value(item) for item in value]
    return value


def _validate_strict_str(value: Any, field_name: str) -> str:
    if type(value) is str:
        return value
    if isinstance(value, Enum) and type(value.value) is str:
        return value.value
    raise TypeError(
        f"TaskContract.{field_name} must be str, got {type(value).__name__!r}"
    )


def _validate_str_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if type(value) not in (tuple, list):
        raise TypeError(
            f"TaskContract.{field_name} must be a tuple or list of str, got {type(value).__name__!r}"
        )
    items: list[str] = []
    for idx, item in enumerate(value):
        if type(item) is not str:
            raise TypeError(
                f"TaskContract.{field_name}[{idx}] must be str, got {type(item).__name__!r}"
            )
        items.append(item)
    return tuple(items)


def _default_budget_limits() -> Mapping[str, Any]:
    return _freeze_json_mapping(
        {
            "max_steps": 12,
            "timeout_sec": 120,
            "max_retries": 3,
            "l2_max_tokens": L2_HARD_MAX_TOKENS,
            "l2_max_cost_usd": L2_HARD_MAX_COST_USD,
            "l2_max_timeout_sec": L2_HARD_MAX_TIMEOUT_SEC,
        }
    )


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
    """Deeply immutable control-plane projection of A01 TaskSpec pinned across all compactions."""

    task_id: str
    title: str
    goal: str
    risk_tier: str
    sandbox_mount_mode: str
    constraints: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    budget_limits: Mapping[str, Any] = field(default_factory=_default_budget_limits)

    def __post_init__(self) -> None:
        object.__setattr__(self, "task_id", _validate_strict_str(self.task_id, "task_id"))
        object.__setattr__(self, "title", _validate_strict_str(self.title, "title"))
        object.__setattr__(self, "goal", _validate_strict_str(self.goal, "goal"))
        object.__setattr__(self, "risk_tier", _validate_strict_str(self.risk_tier, "risk_tier"))
        object.__setattr__(
            self,
            "sandbox_mount_mode",
            _validate_strict_str(self.sandbox_mount_mode, "sandbox_mount_mode"),
        )
        object.__setattr__(self, "constraints", _validate_str_tuple(self.constraints, "constraints"))
        object.__setattr__(self, "allowed_tools", _validate_str_tuple(self.allowed_tools, "allowed_tools"))
        object.__setattr__(self, "budget_limits", _freeze_json_mapping(self.budget_limits))

    @classmethod
    def from_task_spec(cls, task: TaskSpec) -> "TaskContract":
        risk_val = task.risk_tier.value if hasattr(task.risk_tier, "value") else task.risk_tier
        return cls(
            task_id=task.task_id,
            title=task.title,
            goal=task.goal,
            risk_tier=risk_val,
            sandbox_mount_mode=task.sandbox_mount_mode,
            constraints=_validate_str_tuple(task.constraints, "constraints"),
            allowed_tools=_validate_str_tuple(task.allowed_tools, "allowed_tools"),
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
            "budget_limits": _thaw_json_value(self.budget_limits),
        }

    def contract_sha256(self) -> str:
        return canonical_sha256(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TaskContract":
        if not isinstance(data, Mapping):
            raise TypeError(f"TaskContract.from_dict expects a mapping, got {type(data).__name__!r}")
        raw_budget = data["budget_limits"] if "budget_limits" in data else {}
        return cls(
            task_id=data["task_id"],
            title=data["title"],
            goal=data["goal"],
            risk_tier=data["risk_tier"],
            sandbox_mount_mode=data["sandbox_mount_mode"],
            constraints=data["constraints"],
            allowed_tools=data["allowed_tools"],
            budget_limits=raw_budget,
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
