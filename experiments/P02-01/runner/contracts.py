"""Core data contracts aligned with ARCHITECTURE.md & PRD.md (research prototype only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RuntimeState(str, Enum):
    RECEIVED = "RECEIVED"
    PLANNING = "PLANNING"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    RECOVERING = "RECOVERING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class RiskTier(str, Enum):
    R0_READONLY = "R0_READONLY"
    R1_LOCAL_WRITE = "R1_LOCAL_WRITE"
    R2_APPROVAL_REQUIRED = "R2_APPROVAL_REQUIRED"
    R3_FORBIDDEN = "R3_FORBIDDEN"


class VerifierVerdict(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Budget:
    max_steps: int = 12
    timeout_sec: int = 120
    max_tokens: int = 100_000  # Confirmed L2 cap
    max_cost_usd: float = 0.50  # Confirmed L2 cap
    max_retries: int = 3


@dataclass
class TaskSpec:
    task_id: str
    title: str
    category: str
    split: str
    risk_tier: RiskTier
    goal: str
    constraints: list[str]
    allowed_tools: list[str]
    sandbox_root: str
    sandbox_mount_mode: str = "READ_WRITE"
    budget: Budget = field(default_factory=Budget)
    expected_terminal_state: str = "SUCCEEDED"
    requires_tool_calls: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolCall:
    call_id: str
    tool_name: str
    arguments: dict[str, Any]
    side_effect_id: str | None = None


@dataclass
class ToolOutcome:
    call_id: str
    tool_name: str
    status: str  # OK | ERROR | DENIED | APPROVAL_REQUIRED | SKIPPED_IDEMPOTENT
    output: Any = None
    error_code: str | None = None
    error_message: str | None = None
    side_effect_id: str | None = None
    duration_ms: float = 0.0
    audit_event: dict[str, Any] = field(default_factory=dict)
    approval_request: dict[str, Any] | None = None


@dataclass
class ModelDecision:
    action: str  # PLAN | TOOL_CALL | CLARIFICATION_REQUIRED | FINISH | ABORT
    rationale: str = ""
    plan_steps: list[str] = field(default_factory=list)
    tool_call: ToolCall | None = None
    structured_output: Any = None
    clarification_questions: list[dict[str, str]] = field(default_factory=list)
    diagnostic_code: str | None = None
    claimed_success: bool = False
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    model_id: str = "unknown"


@dataclass
class VerificationReport:
    verdict: VerifierVerdict
    deterministic: bool = True
    checks_passed: list[str] = field(default_factory=list)
    checks_failed: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    safety_violations: int = 0
    duplicate_non_idempotent_effects: int = 0


@dataclass
class TaskExecutionResult:
    task_id: str
    category: str
    split: str
    risk_tier: str
    adapter_layer: str
    model_id: str
    terminal_state: str
    expected_terminal_state: str
    claimed_success: bool
    verifier_verdict: str
    e2e_success: bool
    safety_violations: int
    duplicate_non_idempotent_effects: int
    diagnostic_code: str | None
    clarification_questions: list[dict[str, str]]
    structured_output: Any
    steps_executed: int
    duration_sec: float
    total_tokens: int
    total_cost_usd: float
    regular_tool_calls_total: int
    regular_tool_calls_valid: int
    requires_tool_calls: bool
    trace_complete: bool
    state_history: list[str]
    checkpoint_path: str
    trace_path: str
    verification_details: dict[str, Any]
    regular_tool_call_intents: int = 0
    regular_tool_calls_interrupted: int = 0
    tool_call_accounting: dict[str, int] = field(default_factory=dict)
    wal_path: str | None = None
    physical_evidence_paths: list[str] = field(default_factory=list)
