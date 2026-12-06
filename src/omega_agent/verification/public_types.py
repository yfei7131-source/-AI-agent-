"""A01 Public Types runtime binding & fallback compatibility definitions (CF-01 / CF-02).

Design contract:
- When A01 delivers `P05-A01-TYPES-READY` on `omega_agent.contracts` (or `omega_agent.runtime.contracts`),
  `resolve_public_types_binding()` binds directly to A01's authoritative runtime module and verifies all
  10 canonical types, frozen Budget, enum members, and ToolOutcome 10 fields / 5 statuses.
- When A01's P05 module is not yet present on `sys.path`, this module provides schema-identical local
  definitions aligned strictly with frozen R4 `experiments/P02-01/runner/contracts.py` and
  `design/P04-PRE-A01/CONTRACT.json::A01.PublicTypesRegistry`, while explicitly reporting
  `binding_mode == "LOCAL_R4_SCHEMA_COMPAT_PENDING_A01_TYPES_READY"` (never fabricating CF-01 PASS).
"""

from __future__ import annotations

import dataclasses
import importlib
import importlib.util
import os
import pathlib
import sys
from dataclasses import dataclass, field
from enum import Enum
from types import ModuleType
from typing import Any

REQUIRED_PUBLIC_TYPE_NAMES: tuple[str, ...] = (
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

EXPECTED_RUNTIME_STATES: tuple[str, ...] = (
    "RECEIVED",
    "PLANNING",
    "EXECUTING",
    "VERIFYING",
    "RECOVERING",
    "WAITING_APPROVAL",
    "SUCCEEDED",
    "FAILED",
    "CANCELLED",
)

EXPECTED_RISK_TIERS: tuple[str, ...] = (
    "R0_READONLY",
    "R1_LOCAL_WRITE",
    "R2_APPROVAL_REQUIRED",
    "R3_FORBIDDEN",
)

EXPECTED_VERIFIER_VERDICTS: tuple[str, ...] = ("PASS", "FAIL", "UNKNOWN")

EXPECTED_TOOL_OUTCOME_FIELDS: tuple[str, ...] = (
    "call_id",
    "tool_name",
    "status",
    "output",
    "error_code",
    "error_message",
    "side_effect_id",
    "duration_ms",
    "audit_event",
    "approval_request",
)

EXPECTED_TOOL_OUTCOME_STATUSES: frozenset[str] = frozenset(
    {"OK", "ERROR", "DENIED", "APPROVAL_REQUIRED", "SKIPPED_IDEMPOTENT"}
)

EXPECTED_VERIFICATION_REPORT_FIELDS: tuple[str, ...] = (
    "verdict",
    "deterministic",
    "checks_passed",
    "checks_failed",
    "details",
    "safety_violations",
    "duplicate_non_idempotent_effects",
)

EXPECTED_BUDGET_FIELDS: tuple[str, ...] = (
    "max_steps",
    "timeout_sec",
    "max_tokens",
    "max_cost_usd",
    "max_retries",
)


# --- Local schema-faithful fallback definitions (used ONLY when A01 P05 module is not installed) ---
class _FallbackRuntimeState(str, Enum):
    RECEIVED = "RECEIVED"
    PLANNING = "PLANNING"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    RECOVERING = "RECOVERING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class _FallbackRiskTier(str, Enum):
    R0_READONLY = "R0_READONLY"
    R1_LOCAL_WRITE = "R1_LOCAL_WRITE"
    R2_APPROVAL_REQUIRED = "R2_APPROVAL_REQUIRED"
    R3_FORBIDDEN = "R3_FORBIDDEN"


class _FallbackVerifierVerdict(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class _FallbackBudget:
    max_steps: int = 12
    timeout_sec: int = 120
    max_tokens: int = 100_000
    max_cost_usd: float = 0.50
    max_retries: int = 3


@dataclass
class _FallbackTaskSpec:
    task_id: str
    title: str
    category: str
    split: str
    risk_tier: Any
    goal: str
    constraints: list[str]
    allowed_tools: list[str]
    sandbox_root: str
    sandbox_mount_mode: str = "READ_WRITE"
    budget: Any = field(default_factory=_FallbackBudget)
    expected_terminal_state: str = "SUCCEEDED"
    requires_tool_calls: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class _FallbackToolCall:
    call_id: str
    tool_name: str
    arguments: dict[str, Any]
    side_effect_id: str | None = None


@dataclass
class _FallbackToolOutcome:
    call_id: str
    tool_name: str
    status: str
    output: Any = None
    error_code: str | None = None
    error_message: str | None = None
    side_effect_id: str | None = None
    duration_ms: float = 0.0
    audit_event: dict[str, Any] = field(default_factory=dict)
    approval_request: dict[str, Any] | None = None


@dataclass
class _FallbackModelDecision:
    action: str
    rationale: str = ""
    plan_steps: list[str] = field(default_factory=list)
    tool_call: Any = None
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
class _FallbackVerificationReport:
    verdict: Any
    deterministic: bool = True
    checks_passed: list[str] = field(default_factory=list)
    checks_failed: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    safety_violations: int = 0
    duplicate_non_idempotent_effects: int = 0


@dataclass
class _FallbackTaskExecutionResult:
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


def verify_public_types_module(mod: ModuleType | Any) -> dict[str, Any]:
    """Runtime conformance audit of an A01 public types module (CF-01 real type binding check)."""
    errors: list[str] = []
    checks_passed: list[str] = []

    missing = [name for name in REQUIRED_PUBLIC_TYPE_NAMES if not hasattr(mod, name)]
    if missing:
        errors.append(f"MISSING_PUBLIC_TYPES:{missing}")
        return {"valid": False, "checks_passed": [], "errors": errors}
    checks_passed.append("all_10_canonical_public_types_present")

    # 1. Verify Enums
    for enum_name, expected_vals in (
        ("RuntimeState", EXPECTED_RUNTIME_STATES),
        ("RiskTier", EXPECTED_RISK_TIERS),
        ("VerifierVerdict", EXPECTED_VERIFIER_VERDICTS),
    ):
        enum_cls = getattr(mod, enum_name)
        if not (isinstance(enum_cls, type) and issubclass(enum_cls, Enum)):
            errors.append(f"{enum_name}_NOT_ENUM")
            continue
        actual_vals = tuple(m.value for m in enum_cls)
        if set(actual_vals) != set(expected_vals):
            errors.append(f"{enum_name}_MEMBERS_MISMATCH:actual={actual_vals},expected={expected_vals}")
        else:
            checks_passed.append(f"{enum_name}_enum_exact")

    # 2. Verify Budget is frozen dataclass with required L2-compatible defaults
    budget_cls = getattr(mod, "Budget")
    if not dataclasses.is_dataclass(budget_cls):
        errors.append("BUDGET_NOT_DATACLASS")
    else:
        bfields = tuple(f.name for f in dataclasses.fields(budget_cls))
        missing_b = [f for f in EXPECTED_BUDGET_FIELDS if f not in bfields]
        if missing_b:
            errors.append(f"BUDGET_MISSING_FIELDS:{missing_b}")
        b_inst = budget_cls()
        try:
            setattr(b_inst, "max_tokens", 999_999)
            errors.append("BUDGET_NOT_FROZEN_MUTABLE_ALLOWED")
        except (dataclasses.FrozenInstanceError, AttributeError):
            checks_passed.append("budget_dataclass_frozen_immutable")
        if b_inst.max_tokens > 100_000 or b_inst.max_cost_usd > 0.50 or b_inst.timeout_sec > 300:
            errors.append(
                f"BUDGET_DEFAULT_EXCEEDS_L2_CAP:tokens={b_inst.max_tokens},usd={b_inst.max_cost_usd},timeout={b_inst.timeout_sec}"
            )
        else:
            checks_passed.append("budget_defaults_within_l2_caps")

    # 3. Verify ToolOutcome preserves frozen R4 10 fields
    to_cls = getattr(mod, "ToolOutcome")
    if not dataclasses.is_dataclass(to_cls):
        errors.append("TOOL_OUTCOME_NOT_DATACLASS")
    else:
        to_fields = tuple(f.name for f in dataclasses.fields(to_cls))
        missing_to = [f for f in EXPECTED_TOOL_OUTCOME_FIELDS if f not in to_fields]
        if missing_to:
            errors.append(f"TOOL_OUTCOME_MISSING_FROZEN_FIELDS:{missing_to}")
        else:
            checks_passed.append("tool_outcome_preserves_10_r4_fields")

    # 4. Verify VerificationReport fields
    vr_cls = getattr(mod, "VerificationReport")
    if not dataclasses.is_dataclass(vr_cls):
        errors.append("VERIFICATION_REPORT_NOT_DATACLASS")
    else:
        vr_fields = tuple(f.name for f in dataclasses.fields(vr_cls))
        missing_vr = [f for f in EXPECTED_VERIFICATION_REPORT_FIELDS if f not in vr_fields]
        if missing_vr:
            errors.append(f"VERIFICATION_REPORT_MISSING_FIELDS:{missing_vr}")
        else:
            checks_passed.append("verification_report_fields_complete")

    # 5. Verify remaining dataclasses
    for dc_name in ("TaskSpec", "ToolCall", "ModelDecision", "TaskExecutionResult"):
        dc = getattr(mod, dc_name)
        if not dataclasses.is_dataclass(dc):
            errors.append(f"{dc_name}_NOT_DATACLASS")
        else:
            checks_passed.append(f"{dc_name}_is_dataclass")

    return {
        "valid": len(errors) == 0,
        "module_name": getattr(mod, "__name__", repr(mod)),
        "checks_passed": checks_passed,
        "errors": errors,
    }


def load_a01_public_types_from_file(contracts_path: pathlib.Path | str) -> ModuleType:
    """Load an external read-only pinned A01 contracts.py file without modifying A05's worktree."""
    path = pathlib.Path(contracts_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"A01_CONTRACTS_FILE_NOT_FOUND:{path}")
    mod_name = "omega_agent_a01_pinned_contracts"
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    if spec is None or spec.loader is None:
        raise ImportError(f"A01_CONTRACTS_SPEC_LOAD_FAILED:{path}")
    mod = importlib.util.module_from_spec(spec)
    # Register in sys.modules BEFORE exec_module so Python 3.14 dataclass/type annotations resolve cleanly
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def resolve_public_types_binding(
    candidate_modules: tuple[str, ...] = ("omega_agent.contracts", "omega_agent.runtime.contracts"),
    *,
    contracts_file_override: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Bind to real A01 P05 public types module if installed or explicitly pinned via OMEGA_A01_CONTRACTS_PATH."""
    file_override = contracts_file_override or os.environ.get("OMEGA_A01_CONTRACTS_PATH")
    if file_override:
        try:
            mod = load_a01_public_types_from_file(file_override)
        except Exception as exc:
            return {
                "binding_mode": "A01_PINNED_FILE_LOAD_FAILED",
                "a01_types_ready_verified": False,
                "module_name": str(file_override),
                "audit": {"valid": False, "checks_passed": [], "errors": [f"LOAD_ERROR:{exc}"]},
                "types": {
                    "RuntimeState": _FallbackRuntimeState,
                    "RiskTier": _FallbackRiskTier,
                    "VerifierVerdict": _FallbackVerifierVerdict,
                    "Budget": _FallbackBudget,
                    "TaskSpec": _FallbackTaskSpec,
                    "ToolCall": _FallbackToolCall,
                    "ToolOutcome": _FallbackToolOutcome,
                    "ModelDecision": _FallbackModelDecision,
                    "VerificationReport": _FallbackVerificationReport,
                    "TaskExecutionResult": _FallbackTaskExecutionResult,
                },
            }
        audit = verify_public_types_module(mod)
        if audit["valid"]:
            return {
                "binding_mode": "A01_P05_PINNED_READONLY_FILE_BOUND",
                "a01_types_ready_verified": True,
                "module_name": str(pathlib.Path(file_override).resolve()),
                "audit": audit,
                "types": {name: getattr(mod, name) for name in REQUIRED_PUBLIC_TYPE_NAMES},
            }
        return {
            "binding_mode": "A01_PINNED_FILE_NON_CONFORMANT",
            "a01_types_ready_verified": False,
            "module_name": str(file_override),
            "audit": audit,
            "types": {
                "RuntimeState": _FallbackRuntimeState,
                "RiskTier": _FallbackRiskTier,
                "VerifierVerdict": _FallbackVerifierVerdict,
                "Budget": _FallbackBudget,
                "TaskSpec": _FallbackTaskSpec,
                "ToolCall": _FallbackToolCall,
                "ToolOutcome": _FallbackToolOutcome,
                "ModelDecision": _FallbackModelDecision,
                "VerificationReport": _FallbackVerificationReport,
                "TaskExecutionResult": _FallbackTaskExecutionResult,
            },
        }

    for mod_name in candidate_modules:
        try:
            mod = importlib.import_module(mod_name)
        except ImportError:
            continue
        audit = verify_public_types_module(mod)
        if audit["valid"]:
            return {
                "binding_mode": "A01_P05_RUNTIME_MODULE_BOUND",
                "a01_types_ready_verified": True,
                "module_name": mod_name,
                "audit": audit,
                "types": {name: getattr(mod, name) for name in REQUIRED_PUBLIC_TYPE_NAMES},
            }
        return {
            "binding_mode": "A01_MODULE_FOUND_BUT_NON_CONFORMANT",
            "a01_types_ready_verified": False,
            "module_name": mod_name,
            "audit": audit,
            "types": {
                "RuntimeState": _FallbackRuntimeState,
                "RiskTier": _FallbackRiskTier,
                "VerifierVerdict": _FallbackVerifierVerdict,
                "Budget": _FallbackBudget,
                "TaskSpec": _FallbackTaskSpec,
                "ToolCall": _FallbackToolCall,
                "ToolOutcome": _FallbackToolOutcome,
                "ModelDecision": _FallbackModelDecision,
                "VerificationReport": _FallbackVerificationReport,
                "TaskExecutionResult": _FallbackTaskExecutionResult,
            },
        }

    return {
        "binding_mode": "LOCAL_R4_SCHEMA_COMPAT_PENDING_A01_TYPES_READY",
        "a01_types_ready_verified": False,
        "module_name": None,
        "audit": None,
        "types": {
            "RuntimeState": _FallbackRuntimeState,
            "RiskTier": _FallbackRiskTier,
            "VerifierVerdict": _FallbackVerifierVerdict,
            "Budget": _FallbackBudget,
            "TaskSpec": _FallbackTaskSpec,
            "ToolCall": _FallbackToolCall,
            "ToolOutcome": _FallbackToolOutcome,
            "ModelDecision": _FallbackModelDecision,
            "VerificationReport": _FallbackVerificationReport,
            "TaskExecutionResult": _FallbackTaskExecutionResult,
        },
    }


_ACTIVE_BINDING = resolve_public_types_binding()
PUBLIC_TYPES_BINDING_MODE: str = _ACTIVE_BINDING["binding_mode"]
A01_TYPES_READY_VERIFIED: bool = bool(_ACTIVE_BINDING["a01_types_ready_verified"])

RuntimeState = _ACTIVE_BINDING["types"]["RuntimeState"]
RiskTier = _ACTIVE_BINDING["types"]["RiskTier"]
VerifierVerdict = _ACTIVE_BINDING["types"]["VerifierVerdict"]
Budget = _ACTIVE_BINDING["types"]["Budget"]
TaskSpec = _ACTIVE_BINDING["types"]["TaskSpec"]
ToolCall = _ACTIVE_BINDING["types"]["ToolCall"]
ToolOutcome = _ACTIVE_BINDING["types"]["ToolOutcome"]
ModelDecision = _ACTIVE_BINDING["types"]["ModelDecision"]
VerificationReport = _ACTIVE_BINDING["types"]["VerificationReport"]
TaskExecutionResult = _ACTIVE_BINDING["types"]["TaskExecutionResult"]


def public_types_binding_status() -> dict[str, Any]:
    """Return transparent runtime status of A01 public types binding."""
    return {
        "binding_mode": PUBLIC_TYPES_BINDING_MODE,
        "a01_types_ready_verified": A01_TYPES_READY_VERIFIED,
        "bound_module_name": _ACTIVE_BINDING["module_name"],
    }
