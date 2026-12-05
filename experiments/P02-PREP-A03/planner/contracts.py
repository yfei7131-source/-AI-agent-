"""Planning & dynamic decision data contracts inheriting P02-01 core runtime contracts."""

from __future__ import annotations

import pathlib
import sys
from dataclasses import dataclass, field
from typing import Any

# Reuse P02-01 runner contracts directly without duplicating Runtime/Gateway/Budget/StateStore.
_P02_01_DIR = pathlib.Path(__file__).resolve().parents[2] / "P02-01"
if str(_P02_01_DIR) not in sys.path:
    sys.path.insert(0, str(_P02_01_DIR))

from runner.contracts import (  # noqa: E402, F401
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
)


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
        for c in self.conflicts:
            questions.append({"topic": c.topic, "question": c.clarification_question})
        for m in self.missing_mandatory_params:
            questions.append({"topic": m["topic"], "question": m["question"]})
        return questions


@dataclass
class PlanStep:
    step_id: str
    kind: str  # read | list | fetch | transform_write | write_manifest | append_ledger | run_tests | code_patch | verify_contract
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


@dataclass
class PlanRevision:
    from_version: int
    to_version: int
    trigger_step_id: str
    reason: str
    preserved_done_steps: list[str]
    replaced_steps: list[str]
    added_steps: list[str]


@dataclass
class VerifierDiagnostic:
    code: str
    check_name: str
    detail: str
    field_name: str | None = None
    expected: Any = None
    actual: Any = None
    fixable: bool = True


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
