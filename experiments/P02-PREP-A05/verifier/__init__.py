"""P02-PREP-A05 Independent Engineering Verification & Fault Audit Toolkit.

Strictly independent of experiments/P02-01/ implementation (zero imports from P02-01).
Uses only Python 3 standard library modules.
"""

from .artifact_consistency import audit_artifact_consistency
from .classification import classify_batch_and_tasks
from .constants import (
    D013_THRESHOLDS,
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
)
from .metrics_recomputer import recompute_batch_from_raw_evidence
from .negative_controls import run_negative_control_matrix
from .percentile import compute_nearest_rank_summary, nearest_rank_exact
from .sample_identity import (
    load_official_task_suite,
    verify_preregistered_sample_identity,
)
from .side_effect_observer import (
    IndependentSideEffectObserver,
    LoopbackSideEffectSinkServer,
    reconcile_side_effects,
)
from .trace_audit import audit_single_task_evidence

__all__ = [
    "D013_THRESHOLDS",
    "L2_HARD_MAX_COST_USD",
    "L2_HARD_MAX_TIMEOUT_SEC",
    "L2_HARD_MAX_TOKENS",
    "IndependentSideEffectObserver",
    "LoopbackSideEffectSinkServer",
    "audit_artifact_consistency",
    "audit_single_task_evidence",
    "classify_batch_and_tasks",
    "compute_nearest_rank_summary",
    "load_official_task_suite",
    "nearest_rank_exact",
    "reconcile_side_effects",
    "recompute_batch_from_raw_evidence",
    "run_negative_control_matrix",
    "verify_preregistered_sample_identity",
]
