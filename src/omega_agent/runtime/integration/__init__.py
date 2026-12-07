"""Controlled five-window integration helpers for P05-IC01-R1-A01."""

from __future__ import annotations

from .adapters import (
    ADAPTER_DISPOSITION_LEDGER,
    BudgetControllerFactoryAdapter,
    IndependentAuditAdapter,
    TECRVerificationSummary,
)
from .dag import (
    EXPECTED_APPROVED_INIT_EDGE_COUNT,
    InitDependencyEdge,
    InitializationCycleError,
    InitializationDAGError,
    InitializationDAGPlan,
    build_initialization_dag,
    default_repo_root,
    load_authoritative_registry_entries,
)

__all__ = [
    "ADAPTER_DISPOSITION_LEDGER",
    "BudgetControllerFactoryAdapter",
    "EXPECTED_APPROVED_INIT_EDGE_COUNT",
    "IndependentAuditAdapter",
    "InitDependencyEdge",
    "InitializationCycleError",
    "InitializationDAGError",
    "InitializationDAGPlan",
    "TECRVerificationSummary",
    "build_initialization_dag",
    "default_repo_root",
    "load_authoritative_registry_entries",
]
