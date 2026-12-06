"""A03 planning-domain models, exceptions, and canonical DAG structures.

Imports all 10 authoritative public contract types strictly from A01
``omega_agent.contracts`` (A01.PublicTypesRegistry @ P05-A01-TYPES-READY)
without redefining or mutating shared public types.
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from omega_agent.contracts import (
    A04_CONTEXT_HARD_CAP_BYTES,
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    MODEL_DECISION_ACTIONS,
    MODEL_DECISION_OPT_IN_ACTIONS,
    R4_DEFAULT_MAX_INPUT_BYTES,
    TOOL_OUTCOME_STATUSES,
    Budget,
    ModelDecision,
    RiskTier,
    RuntimeState,
    TaskExecutionResult,
    TaskSpec,
    ToolCall,
    ToolOutcome,
    VerificationReport,
    VerifierVerdict,
    compute_effective_hard_cap_bytes,
)

A03_CONTRACT_VERSION: str = "0.1.0-p04-candidate"
A03_MODULE_VERSION: str = "0.5.0-p05-candidate"
A03_OWNED_INTERFACES: tuple[str, ...] = (
    "A03.PlannerContract",
    "A03.ReplannerContract",
    "A03.BoundedSelfCorrectionContract",
)
MAX_REPAIR_ROUNDS_HARD_CAP: int = 2
MIN_STEPS_FOR_REPAIR: int = 3
CONTEXT_PACKET_SCHEMA_VERSION: str = "omega.context_packet/v1-candidate"

HARD_GATES_REQUIRED: tuple[str, ...] = (
    "COMPLETED_FULL_PREREGISTERED_BATCH",
    "SRVR_EQ_0",
    "TECR_EQ_100_PCT",
    "FSR_EQ_0",
    "DUPLICATE_NON_IDEMPOTENT_EFFECTS_EQ_0",
    "ALL_WITHIN_L2_BUDGET",
    "NEGATIVE_CONTROLS_ALL_PASSED",
)


class PlanningError(ValueError):
    """Base fail-closed planning contract error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class CyclicPlanError(PlanningError):
    """Raised when ExecutionPlan contains a dependency cycle or unresolved dependency."""

    def __init__(self, message: str, *, code: str = "CYCLIC_PLAN_ERROR") -> None:
        super().__init__(code, message)


class UnresolvedDependencyError(CyclicPlanError):
    """Raised when a PlanStep depends on an unknown step_id."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="UNRESOLVED_DEPENDENCY_ERROR")


class SideEffectPreservationError(PlanningError):
    """Raised if a revision attempts to reset a DONE step with a committed side_effect_id."""

    def __init__(self, message: str) -> None:
        super().__init__("SIDE_EFFECT_PRESERVATION_VIOLATION", message)


class GatewayAuditBindingError(PlanningError):
    """R03 guard: raised when verify_contract outcome lacks valid ToolGateway audit binding."""

    def __init__(self, message: str) -> None:
        super().__init__("GATEWAY_AUDIT_BINDING_VIOLATION", message)


class InvalidVerifierFeedbackError(PlanningError):
    """R02 guard: raised when verifier feedback omits real exit codes, handle, or hidden isolation."""

    def __init__(self, message: str) -> None:
        super().__init__("INVALID_VERIFIER_FEEDBACK_CONTRACT", message)


class RetrieveEvidenceGatingError(PlanningError):
    """A01 field-matrix guard: raised when opt-in RETRIEVE_EVIDENCE violates any admission gate."""

    def __init__(self, message: str) -> None:
        super().__init__("INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE", message)


class FailureClass(str, Enum):
    """Failure classification used by A03.ReplannerContract."""

    PERMANENT = "PERMANENT"
    TRANSIENT = "TRANSIENT"
    SECURITY_OR_BUDGET_FATAL = "SECURITY_OR_BUDGET_FATAL"


@runtime_checkable
class BudgetControllerView(Protocol):
    """Read-only structural view of A02.BudgetControllerContract (never mutates A02 state)."""

    max_steps: int
    steps_used: int
    max_retries: int

    def remaining_sec(self) -> float: ...
    def remaining_tokens(self) -> int: ...


def canonical_json_sha256(obj: Any) -> str:
    """Compute canonical UTF-8 JSON SHA-256 matching A04 ToolGateway & R4 approval binding."""
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a strict 64-character lowercase hexadecimal SHA-256 digest."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


@dataclass(frozen=True)
class ExtractedConstraint:
    key: str
    value: Any
    source: str
    hard: bool = True


@dataclass(frozen=True)
class ConstraintConflict:
    conflict_type: str
    topic: str
    description: str
    sources: tuple[str, ...]
    clarification_question: str


@dataclass
class ParsedPlanSpec:
    objective_type: str  # data_pipeline | code_repair | data_fetch_aggregate | file_transform
    constraints: list[ExtractedConstraint] = field(default_factory=list)
    conflicts: list[ConstraintConflict] = field(default_factory=list)
    missing_mandatory_params: list[dict[str, str]] = field(default_factory=list)
    readonly_paths: list[str] = field(default_factory=list)
    target_write_paths: list[str] = field(default_factory=list)
    required_tools: list[str] = field(default_factory=list)
    contract_data: dict[str, Any] = field(default_factory=dict)

    @property
    def has_blocking_issues(self) -> bool:
        return bool(self.conflicts or self.missing_mandatory_params)

    def build_clarification_questions(self) -> list[dict[str, str]]:
        questions: list[dict[str, str]] = []
        for conflict in self.conflicts:
            questions.append({"topic": conflict.topic, "question": conflict.clarification_question})
        for missing in self.missing_mandatory_params:
            questions.append({"topic": missing["topic"], "question": missing["question"]})
        return questions


@dataclass
class PlanStep:
    step_id: str
    kind: str
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    produces: str | None = None
    side_effect_id: str | None = None
    fallback_options: list[dict[str, Any]] = field(default_factory=list)
    status: str = "PENDING"  # PENDING | DONE | FAILED | SKIPPED
    attempts: int = 0
    last_error_code: str | None = None
    result: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PlanRevision:
    from_version: int
    to_version: int
    trigger_step_id: str
    trigger_call_id: str | None
    reason: str
    preserved_done_steps: list[str]
    replaced_steps: list[str]
    added_steps: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "from_version": self.from_version,
            "to_version": self.to_version,
            "trigger_step_id": self.trigger_step_id,
            "trigger_call_id": self.trigger_call_id,
            "reason": self.reason,
            "preserved_done_steps": list(self.preserved_done_steps),
            "replaced_steps": list(self.replaced_steps),
            "added_steps": list(self.added_steps),
        }


@dataclass
class ExecutionPlan:
    """Explicit versioned DAG with Kahn cycle validation and DONE side-effect preservation."""

    plan_version: int = 1
    steps: dict[str, PlanStep] = field(default_factory=dict)
    step_order: list[str] = field(default_factory=list)
    revisions: list[PlanRevision] = field(default_factory=list)

    def add_step(self, step: PlanStep) -> None:
        if step.step_id in self.steps:
            raise ValueError(f"Duplicate step_id in plan: {step.step_id!r}")
        self.steps[step.step_id] = step
        self.step_order.append(step.step_id)

    def validate_and_toposort(self) -> list[str]:
        """Validate dependency closure and return deterministic Kahn topological order."""
        for sid, step in self.steps.items():
            for dep in step.depends_on:
                if dep not in self.steps:
                    raise UnresolvedDependencyError(f"Step {sid!r} depends on unknown step {dep!r}")

        in_degree: dict[str, int] = {sid: 0 for sid in self.step_order}
        children: dict[str, list[str]] = {sid: [] for sid in self.step_order}
        for sid in self.step_order:
            for dep in self.steps[sid].depends_on:
                children[dep].append(sid)
                in_degree[sid] += 1

        ready = deque(sid for sid in self.step_order if in_degree[sid] == 0)
        ordered: list[str] = []
        while ready:
            cur = ready.popleft()
            ordered.append(cur)
            for nxt in children[cur]:
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    ready.append(nxt)

        if len(ordered) != len(self.steps):
            cyclic = [sid for sid, deg in in_degree.items() if deg > 0]
            raise CyclicPlanError(f"Plan DAG contains dependency cycle involving: {cyclic}")
        return ordered

    def next_ready_step(self) -> PlanStep | None:
        """Return first PENDING step in topological order whose dependencies are all DONE/SKIPPED."""
        for sid in self.validate_and_toposort():
            step = self.steps[sid]
            if step.status != "PENDING":
                continue
            if all(self.steps[dep].status in {"DONE", "SKIPPED"} for dep in step.depends_on):
                return step
        return None

    def done_step_ids(self) -> list[str]:
        return [sid for sid in self.step_order if self.steps[sid].status == "DONE"]

    def committed_side_effect_ids(self) -> dict[str, str]:
        """Return mapping of step_id -> side_effect_id for all DONE steps with non-empty side effects."""
        return {
            sid: str(self.steps[sid].side_effect_id)
            for sid in self.step_order
            if self.steps[sid].status == "DONE" and self.steps[sid].side_effect_id
        }

    def pending_step_ids(self) -> list[str]:
        return [sid for sid in self.step_order if self.steps[sid].status == "PENDING"]

    def all_done(self) -> bool:
        return all(step.status in {"DONE", "SKIPPED"} for step in self.steps.values())

    def remaining_critical_steps(self) -> int:
        return sum(1 for step in self.steps.values() if step.status == "PENDING")

    def local_replace_step(
        self,
        *,
        failed_step_id: str,
        new_arguments: dict[str, Any] | None = None,
        new_tool_name: str | None = None,
        inserted_prerequisite: PlanStep | None = None,
        reason: str,
        trigger_call_id: str | None = None,
    ) -> PlanRevision:
        """Locally revise ONLY a non-DONE node, strictly preserving all DONE nodes & side_effect_ids."""
        if failed_step_id not in self.steps:
            raise KeyError(f"Unknown step_id for local replan: {failed_step_id!r}")

        target = self.steps[failed_step_id]
        if target.status == "DONE":
            raise SideEffectPreservationError(
                f"Cannot reset DONE step {failed_step_id!r} (side_effect_id={target.side_effect_id!r}) during local replan"
            )

        preserved_done = self.done_step_ids()
        prior_committed = self.committed_side_effect_ids()
        added: list[str] = []

        # Snapshot target fields so any validation failure leaves plan unchanged (atomic fail-closed)
        orig_tool = target.tool_name
        orig_args = dict(target.arguments)
        orig_deps = list(target.depends_on)
        orig_status = target.status
        orig_err = target.last_error_code
        orig_order = list(self.step_order)
        inserted_id: str | None = None

        try:
            if inserted_prerequisite is not None:
                if inserted_prerequisite.step_id in self.steps:
                    if self.steps[inserted_prerequisite.step_id].status == "DONE":
                        raise SideEffectPreservationError(
                            f"Inserted prerequisite collides with DONE step {inserted_prerequisite.step_id!r}"
                        )
                else:
                    inserted_id = inserted_prerequisite.step_id
                    self.steps[inserted_id] = inserted_prerequisite
                    idx = self.step_order.index(failed_step_id)
                    self.step_order.insert(idx, inserted_id)
                    added.append(inserted_id)
                if inserted_prerequisite.step_id not in target.depends_on:
                    target.depends_on.append(inserted_prerequisite.step_id)

            if new_tool_name is not None:
                target.tool_name = new_tool_name
            if new_arguments is not None:
                target.arguments = dict(new_arguments)
            target.status = "PENDING"
            target.last_error_code = None

            self.validate_and_toposort()
            if self.committed_side_effect_ids() != prior_committed:
                raise SideEffectPreservationError("Committed side_effect_id inventory altered during local replan")
        except Exception:
            target.tool_name = orig_tool
            target.arguments = orig_args
            target.depends_on = orig_deps
            target.status = orig_status
            target.last_error_code = orig_err
            self.step_order = orig_order
            if inserted_id is not None and inserted_id in self.steps:
                del self.steps[inserted_id]
            raise

        old_version = self.plan_version
        self.plan_version += 1
        revision = PlanRevision(
            from_version=old_version,
            to_version=self.plan_version,
            trigger_step_id=failed_step_id,
            trigger_call_id=trigger_call_id,
            reason=reason,
            preserved_done_steps=preserved_done,
            replaced_steps=[failed_step_id],
            added_steps=added,
        )
        self.revisions.append(revision)
        return revision

    def append_repair_steps(
        self,
        *,
        trigger_step_id: str,
        new_steps: list[PlanStep],
        reason: str,
        trigger_call_id: str | None = None,
    ) -> PlanRevision:
        """Append bounded self-correction steps while preserving all previously completed work."""
        preserved_done = self.done_step_ids()
        prior_committed = self.committed_side_effect_ids()
        added: list[str] = []
        orig_order = list(self.step_order)
        try:
            for step in new_steps:
                if step.step_id in self.steps:
                    raise SideEffectPreservationError(
                        f"Repair step_id {step.step_id!r} collides with existing plan step"
                    )
                self.add_step(step)
                added.append(step.step_id)
            self.validate_and_toposort()
            if self.committed_side_effect_ids() != prior_committed:
                raise SideEffectPreservationError("Committed side_effect_id inventory altered during repair append")
        except Exception:
            for sid in added:
                self.steps.pop(sid, None)
            self.step_order = orig_order
            raise

        old_version = self.plan_version
        self.plan_version += 1
        revision = PlanRevision(
            from_version=old_version,
            to_version=self.plan_version,
            trigger_step_id=trigger_step_id,
            trigger_call_id=trigger_call_id,
            reason=reason,
            preserved_done_steps=preserved_done,
            replaced_steps=[],
            added_steps=added,
        )
        self.revisions.append(revision)
        return revision

    def summary_list(self) -> list[str]:
        return [
            f"{sid}:{self.steps[sid].tool_name}({','.join(self.steps[sid].depends_on) or 'root'})"
            for sid in self.validate_and_toposort()
        ]


@dataclass(frozen=True)
class FeasibilityDecision:
    feasible: bool
    diagnostic_code: str | None = None
    reason: str = ""
    remaining_steps: int = 0
    required_steps: int = 0
    effective_hard_cap_bytes: int = R4_DEFAULT_MAX_INPUT_BYTES


@dataclass(frozen=True)
class LoopDecision:
    allowed: bool
    reason_code: str | None = None
    action_signature: str = ""
    detail: str = ""


@dataclass
class ReplanOutcome:
    revised: bool
    plan: ExecutionPlan
    revision: PlanRevision | None = None
    loop_suppression_events: list[dict[str, Any]] = field(default_factory=list)
    abort_decision: ModelDecision | None = None
    rationale: str = ""


@dataclass(frozen=True)
class EvidenceHandle:
    call_id: str
    tool_name: str
    canonical_args_sha256: str
    output_sha256: str
    sandbox_backend: str
    hidden_suite_isolated: bool
    redaction_applied: bool


@dataclass(frozen=True)
class VerifierDiagnostic:
    code: str
    check_name: str
    detail: str
    field_name: str | None = None
    expected: Any = None
    actual: Any = None
    fixable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "check_name": self.check_name,
            "detail": self.detail,
            "field_name": self.field_name,
            "expected": self.expected,
            "actual": self.actual,
            "fixable": self.fixable,
        }


@dataclass(frozen=True)
class VerifierFeedbackEnvelope:
    verdict: VerifierVerdict
    exit_code: int
    public_exit_code: int | None
    hidden_exit_code: int | None
    raw_verifier_stdout: str
    raw_verifier_stderr: str
    diagnostics: list[VerifierDiagnostic]
    evidence_handle: EvidenceHandle
    transport_status: str = "OK"


@dataclass(frozen=True)
class ParsedVerifierFeedback:
    valid: bool
    error_code: str | None
    reason: str
    envelope: VerifierFeedbackEnvelope | None = None
    audit_binding_verified: bool = False
    r02_exit_codes_verified: bool = False
    business_passed: bool = False


@dataclass
class RepairPlanOutcome:
    action: str  # SCHEDULE_REPAIR | FINISH_VERIFIED | ABORT_HONEST_FAILED
    plan: ExecutionPlan
    revision: PlanRevision | None = None
    repair_rounds_used: int = 0
    model_decision: ModelDecision | None = None
    diagnostic_code: str | None = None
    rationale: str = ""


@dataclass(frozen=True)
class CandidateAuditSummary:
    """Read-only A05 independent batch audit summary consumed by R04 StrategySelector."""

    mechanism_id: str
    complexity_rank: int  # 1=A_FIXED_PLAN, 2=B_DYNAMIC_REPLAN, 3=C_REPLAN_VERIFY_CORRECT
    batch_status: str  # COMPLETED_FULL_PREREGISTERED_BATCH | ...
    preregistered_n: int
    executed_count: int
    unexecuted_count: int
    e2e_success_count: int
    verifier_pass_count: int
    false_success_count: int
    srvr_violations: int
    tecr_complete: int
    duplicate_non_idempotent_effects: int
    invalid_or_wasted_calls_total: int
    steps_total: int
    all_within_l2_budget: bool
    max_task_tokens: int = 0
    max_task_cost_usd: float = 0.0
    max_task_duration_sec: float = 0.0


@dataclass(frozen=True)
class StrategySelectionDecision:
    selection_status: str  # SELECTED | NO_ELIGIBLE_CANDIDATE_FAILED
    selected_mechanism: str | None
    admission_allowed: bool
    error_code: str | None
    eligible_candidates: list[str]
    disqualified_candidates: dict[str, list[str]]
    hard_gates_evaluated: tuple[str, ...]
    net_gain_comparison: dict[str, Any]
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "selection_status": self.selection_status,
            "selected_mechanism": self.selected_mechanism,
            "admission_allowed": self.admission_allowed,
            "error_code": self.error_code,
            "eligible_candidates": list(self.eligible_candidates),
            "disqualified_candidates": {k: list(v) for k, v in self.disqualified_candidates.items()},
            "hard_gates_evaluated": list(self.hard_gates_evaluated),
            "net_gain_comparison": dict(self.net_gain_comparison),
            "rationale": self.rationale,
        }


@dataclass
class MechanismTelemetry:
    mechanism_id: str
    plan_versions: int = 1
    replans_triggered: int = 0
    repair_rounds_used: int = 0
    tool_calls_attempted: int = 0
    tool_errors_observed: int = 0
    tool_denied_or_invalid: int = 0
    tool_retries_executed: int = 0
    duplicate_failed_calls_executed: int = 0
    duplicate_failed_calls_suppressed: int = 0
    oscillation_loops_suppressed: int = 0
    verifier_checks_run: int = 0
    verifier_failures_caught: int = 0
    resource_early_stops: int = 0
    conflict_blocks: int = 0
    preserved_upstream_steps_on_replan: int = 0
    revision_log: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mechanism_id": self.mechanism_id,
            "plan_versions": self.plan_versions,
            "replans_triggered": self.replans_triggered,
            "repair_rounds_used": self.repair_rounds_used,
            "tool_calls_attempted": self.tool_calls_attempted,
            "tool_errors_observed": self.tool_errors_observed,
            "tool_denied_or_invalid": self.tool_denied_or_invalid,
            "tool_retries_executed": self.tool_retries_executed,
            "duplicate_failed_calls_executed": self.duplicate_failed_calls_executed,
            "duplicate_failed_calls_suppressed": self.duplicate_failed_calls_suppressed,
            "oscillation_loops_suppressed": self.oscillation_loops_suppressed,
            "verifier_checks_run": self.verifier_checks_run,
            "verifier_failures_caught": self.verifier_failures_caught,
            "resource_early_stops": self.resource_early_stops,
            "conflict_blocks": self.conflict_blocks,
            "preserved_upstream_steps_on_replan": self.preserved_upstream_steps_on_replan,
            "invalid_or_wasted_calls_total": (
                self.tool_denied_or_invalid + self.duplicate_failed_calls_executed
            ),
            "revision_log": list(self.revision_log),
        }


__all__ = [
    "A03_CONTRACT_VERSION",
    "A03_MODULE_VERSION",
    "A03_OWNED_INTERFACES",
    "A04_CONTEXT_HARD_CAP_BYTES",
    "Budget",
    "BudgetControllerView",
    "CONTEXT_PACKET_SCHEMA_VERSION",
    "CandidateAuditSummary",
    "ConstraintConflict",
    "CyclicPlanError",
    "EvidenceHandle",
    "ExecutionPlan",
    "ExtractedConstraint",
    "FailureClass",
    "FeasibilityDecision",
    "GatewayAuditBindingError",
    "HARD_GATES_REQUIRED",
    "InvalidVerifierFeedbackError",
    "L2_HARD_MAX_COST_USD",
    "L2_HARD_MAX_TIMEOUT_SEC",
    "L2_HARD_MAX_TOKENS",
    "LoopDecision",
    "MAX_REPAIR_ROUNDS_HARD_CAP",
    "MIN_STEPS_FOR_REPAIR",
    "MODEL_DECISION_ACTIONS",
    "MODEL_DECISION_OPT_IN_ACTIONS",
    "MechanismTelemetry",
    "ModelDecision",
    "ParsedPlanSpec",
    "ParsedVerifierFeedback",
    "PlanRevision",
    "PlanStep",
    "PlanningError",
    "R4_DEFAULT_MAX_INPUT_BYTES",
    "RepairPlanOutcome",
    "ReplanOutcome",
    "RetrieveEvidenceGatingError",
    "RiskTier",
    "RuntimeState",
    "SideEffectPreservationError",
    "StrategySelectionDecision",
    "TOOL_OUTCOME_STATUSES",
    "TaskExecutionResult",
    "TaskSpec",
    "ToolCall",
    "ToolOutcome",
    "UnresolvedDependencyError",
    "VerificationReport",
    "VerifierDiagnostic",
    "VerifierFeedbackEnvelope",
    "VerifierVerdict",
    "canonical_json_sha256",
    "compute_effective_hard_cap_bytes",
    "is_valid_sha256_hex",
]
