"""PROJECT Ω-Agent package root (P05 candidate foundation).

Intentionally exports ONLY the authoritative public contract types from
``omega_agent.contracts`` so downstream windows (A02-A05) can depend on public
types without eagerly importing runtime or peer subsystems.
"""

from __future__ import annotations

from . import contracts
from .contracts import (
    A04_CONTEXT_HARD_CAP_BYTES,
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    MODEL_DECISION_ACTIONS,
    MODEL_DECISION_OPT_IN_ACTIONS,
    PUBLIC_CONTRACT_TYPE_NAMES,
    R4_DEFAULT_MAX_INPUT_BYTES,
    TERMINAL_RUNTIME_STATES,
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

__version__ = "0.5.0-p05-candidate"

__all__ = [
    "__version__",
    "contracts",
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
