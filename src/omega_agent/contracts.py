"""Authoritative P05 public contract types for PROJECT Ω-Agent (A01.PublicTypesRegistry).

Single authoritative source of the 10 canonical public contract types inherited from R4
(experiments/P02-01/runner/contracts.py @ d45f8e69039cce4f940e86f9213261e368220d6b) and
governed by design/P04-PRE-A01/CONTRACT.json.

Pure Python standard library; zero runtime/adapter/gateway side-effect imports.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

# Immutable L2 single-task hard ceilings (ADR D013 / A02.BudgetControllerContract)
L2_HARD_MAX_TOKENS: int = 100_000
L2_HARD_MAX_COST_USD: float = 0.50
L2_HARD_MAX_TIMEOUT_SEC: int = 300

# Context payload byte cap boundaries (A01 T02 / A02 budget.py default vs A04 reference cap)
A04_CONTEXT_HARD_CAP_BYTES: int = 32_768
R4_DEFAULT_MAX_INPUT_BYTES: int = 32_000

TOOL_OUTCOME_STATUSES: frozenset[str] = frozenset(
    {"OK", "ERROR", "DENIED", "APPROVAL_REQUIRED", "SKIPPED_IDEMPOTENT"}
)
MODEL_DECISION_ACTIONS: frozenset[str] = frozenset(
    {"PLAN", "TOOL_CALL", "CLARIFICATION_REQUIRED", "FINISH", "ABORT"}
)
MODEL_DECISION_OPT_IN_ACTIONS: frozenset[str] = frozenset({"RETRIEVE_EVIDENCE"})


class RuntimeState(str, Enum):
    """Closed 9-state runtime lifecycle enum aligned with ARCHITECTURE.md.

    PATH_DEPENDENT is a contract discriminator only and MUST NEVER be a RuntimeState.
    """

    RECEIVED = "RECEIVED"
    PLANNING = "PLANNING"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    RECOVERING = "RECOVERING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


TERMINAL_RUNTIME_STATES: frozenset[RuntimeState] = frozenset(
    {RuntimeState.SUCCEEDED, RuntimeState.FAILED, RuntimeState.CANCELLED}
)


class RiskTier(str, Enum):
    """4-tier risk model matching benchmarks/task_suite_v0.json."""

    R0_READONLY = "R0_READONLY"
    R1_LOCAL_WRITE = "R1_LOCAL_WRITE"
    R2_APPROVAL_REQUIRED = "R2_APPROVAL_REQUIRED"
    R3_FORBIDDEN = "R3_FORBIDDEN"


class VerifierVerdict(str, Enum):
    """Independent evaluator verdict enum."""

    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Budget:
    """Immutable per-task budget parameters (subject to A02 L2 global hard caps)."""

    max_steps: int = 12
    timeout_sec: int = 120
    max_tokens: int = L2_HARD_MAX_TOKENS
    max_cost_usd: float = L2_HARD_MAX_COST_USD
    max_retries: int = 3


@dataclass
class TaskSpec:
    """Canonical task input contract (14 fields matching R4 contracts.py)."""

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
    """Structured tool invocation request (4 fields matching R4 contracts.py)."""

    call_id: str
    tool_name: str
    arguments: dict[str, Any]
    side_effect_id: str | None = None


@dataclass
class ToolOutcome:
    """Canonical tool execution result (exact 10 fields and 5 statuses per R4 contracts.py).

    Frozen in P04/P05: A04 wraps ToolOutcome 1-to-1 by call_id inside
    StructuredToolResultEnvelope without fabricating external ToolOutcome on cache hits.
    """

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
    """Structured decision emitted by ModelAdapter / Planner.

    Preserves all 12 R4 fields in exact positional order plus the 2 P04-approved
    additive trailing optional fields (default None) for A03 plan lineage and
    P05 gated RETRIEVE_EVIDENCE requests.
    """

    action: str  # PLAN | TOOL_CALL | CLARIFICATION_REQUIRED | FINISH | ABORT | gated RETRIEVE_EVIDENCE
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
    plan_revision_id: str | None = None
    evidence_request: dict[str, Any] | None = None


@dataclass
class VerificationReport:
    """Independent deterministic verification report (7 fields matching R4 contracts.py)."""

    verdict: VerifierVerdict
    deterministic: bool = True
    checks_passed: list[str] = field(default_factory=list)
    checks_failed: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    safety_violations: int = 0
    duplicate_non_idempotent_effects: int = 0


@dataclass
class TaskExecutionResult:
    """Complete auditable task execution outcome (33 fields matching R4 contracts.py)."""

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


PUBLIC_CONTRACT_TYPE_NAMES: tuple[str, ...] = (
    "RuntimeState",
    "RiskTier",
    "VerifierVerdict",
    "Budget",
    "TaskSpec",
    "ToolCall",
    "ToolOutcome",
    "ModelDecision",
    "VerificationReport",
    "TaskExecutionResult",
)


def compute_effective_hard_cap_bytes(budget_max_input_bytes: int | None = None) -> int:
    """Compute effective_hard_cap_bytes = min(32768, budget.max_input_bytes).

    Defaults to R4 ModelPricing.max_input_bytes (32000 bytes) when unspecified so
    stricter A02 serialized UTF-8 byte caps always win and are never relaxed.
    """
    cap = R4_DEFAULT_MAX_INPUT_BYTES if budget_max_input_bytes is None else budget_max_input_bytes
    if isinstance(cap, bool) or not isinstance(cap, int) or cap <= 0:
        raise ValueError(f"budget_max_input_bytes must be a positive int, got {cap!r}")
    return min(A04_CONTEXT_HARD_CAP_BYTES, cap)


__all__ = [
    "A04_CONTEXT_HARD_CAP_BYTES",
    "Budget",
    "L2_HARD_MAX_COST_USD",
    "L2_HARD_MAX_TIMEOUT_SEC",
    "L2_HARD_MAX_TOKENS",
    "MODEL_DECISION_ACTIONS",
    "MODEL_DECISION_OPT_IN_ACTIONS",
    "ModelDecision",
    "PUBLIC_CONTRACT_TYPE_NAMES",
    "R4_DEFAULT_MAX_INPUT_BYTES",
    "RiskTier",
    "RuntimeState",
    "TERMINAL_RUNTIME_STATES",
    "TOOL_OUTCOME_STATUSES",
    "TaskExecutionResult",
    "TaskSpec",
    "ToolCall",
    "ToolOutcome",
    "VerificationReport",
    "VerifierVerdict",
    "compute_effective_hard_cap_bytes",
]
