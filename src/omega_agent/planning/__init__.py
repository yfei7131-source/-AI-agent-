"""PROJECT Ω-Agent formal Layer-1 planning package (Window A03: P05-01-A03).

Implements ONLY A03-owned candidate interfaces:
- A03.PlannerContract (PlanningEngine, SpecAnalyzer, ExecutionPlan, ResourceGuard, StrategySelector)
- A03.ReplannerContract (Replanner, LoopGuard)
- A03.BoundedSelfCorrectionContract (BoundedSelfCorrectionEngine)

Consumes A01.PublicTypesRegistry strictly via ``omega_agent.contracts`` without
redefining shared public types, without implementing a second Evaluator, and
without bypassing A02 security/budget or A04 ToolGateway boundaries.
"""

from __future__ import annotations

from .loop_guard import (
    DETERMINISTIC_PERMANENT_ERRORS,
    SECURITY_OR_BUDGET_FATAL_ERRORS,
    TRANSIENT_RETRYABLE_ERRORS,
    LoopGuard,
    canonical_action_signature,
)
from .models import (
    A03_CONTRACT_VERSION,
    A03_MODULE_VERSION,
    A03_OWNED_INTERFACES,
    CONTEXT_PACKET_SCHEMA_VERSION,
    HARD_GATES_REQUIRED,
    MAX_REPAIR_ROUNDS_HARD_CAP,
    MIN_STEPS_FOR_REPAIR,
    BudgetControllerView,
    CandidateAuditSummary,
    ConstraintConflict,
    CyclicPlanError,
    EvidenceHandle,
    ExecutionPlan,
    ExtractedConstraint,
    FailureClass,
    FeasibilityDecision,
    GatewayAuditBindingError,
    InvalidVerifierFeedbackError,
    LoopDecision,
    MechanismTelemetry,
    ParsedPlanSpec,
    ParsedVerifierFeedback,
    PlanRevision,
    PlanningError,
    PlanStep,
    RepairPlanOutcome,
    ReplanOutcome,
    RetrieveEvidenceGatingError,
    SideEffectPreservationError,
    StrategySelectionDecision,
    UnresolvedDependencyError,
    VerifierDiagnostic,
    VerifierFeedbackEnvelope,
    canonical_json_sha256,
    is_valid_sha256_hex,
)
from .planner import PlanningEngine, create_planning_engine
from .remediation_evidence import (
    HISTORICAL_17_FAILURES,
    HISTORICAL_IC01_HIST_01_STATUS,
    HistoricalFailureRemediationEntry,
    export_17_failure_remediation_matrix,
)
from .replanner import Replanner, match_relocated_file
from .resource_guard import ResourceGuard
from .self_correction import BoundedSelfCorrectionEngine
from .spec_analyzer import SpecAnalyzer
from .strategy_selector import DEFAULT_COMPLEXITY_RANK, StrategySelector
from .synthesizers import (
    repair_data_output_from_diagnostics,
    synthesize_code_patch_from_failures,
    synthesize_data_output,
)

__all__ = [
    "A03_CONTRACT_VERSION",
    "A03_MODULE_VERSION",
    "A03_OWNED_INTERFACES",
    "BoundedSelfCorrectionEngine",
    "BudgetControllerView",
    "CONTEXT_PACKET_SCHEMA_VERSION",
    "CandidateAuditSummary",
    "ConstraintConflict",
    "CyclicPlanError",
    "DEFAULT_COMPLEXITY_RANK",
    "DETERMINISTIC_PERMANENT_ERRORS",
    "EvidenceHandle",
    "ExecutionPlan",
    "ExtractedConstraint",
    "FailureClass",
    "FeasibilityDecision",
    "GatewayAuditBindingError",
    "HARD_GATES_REQUIRED",
    "HISTORICAL_17_FAILURES",
    "HISTORICAL_IC01_HIST_01_STATUS",
    "HistoricalFailureRemediationEntry",
    "InvalidVerifierFeedbackError",
    "LoopDecision",
    "LoopGuard",
    "MAX_REPAIR_ROUNDS_HARD_CAP",
    "MIN_STEPS_FOR_REPAIR",
    "MechanismTelemetry",
    "ParsedPlanSpec",
    "ParsedVerifierFeedback",
    "PlanRevision",
    "PlanStep",
    "PlanningEngine",
    "PlanningError",
    "RepairPlanOutcome",
    "ReplanOutcome",
    "Replanner",
    "ResourceGuard",
    "RetrieveEvidenceGatingError",
    "SECURITY_OR_BUDGET_FATAL_ERRORS",
    "SideEffectPreservationError",
    "SpecAnalyzer",
    "StrategySelectionDecision",
    "StrategySelector",
    "TRANSIENT_RETRYABLE_ERRORS",
    "UnresolvedDependencyError",
    "VerifierDiagnostic",
    "VerifierFeedbackEnvelope",
    "canonical_action_signature",
    "canonical_json_sha256",
    "create_planning_engine",
    "export_17_failure_remediation_matrix",
    "is_valid_sha256_hex",
    "match_relocated_file",
    "repair_data_output_from_diagnostics",
    "synthesize_code_patch_from_failures",
    "synthesize_data_output",
]
