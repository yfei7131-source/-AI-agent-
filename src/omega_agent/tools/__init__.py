"""A04.ToolGatewayContract formal P05 candidate implementation."""

from __future__ import annotations

from .gateway import ToolGateway
from .protocols import (
    ApprovalAuthorityProtocol,
    BoundConfinedPathGuardProtocol,
    BudgetControllerProtocol,
    CancellationTokenProtocol,
    ConfinedPathGuardProtocol,
    SandboxIsolationProtocol,
    SecurityDependencyMissingError,
    SecurityPolicyProtocol,
    SimulatedCrashInterrupt,
    ToolGatewaySubclassBypassError,
    ToolMetadata,
)
from .registry import TOOL_SCHEMAS

__all__ = [
    "ApprovalAuthorityProtocol",
    "BoundConfinedPathGuardProtocol",
    "BudgetControllerProtocol",
    "CancellationTokenProtocol",
    "ConfinedPathGuardProtocol",
    "SandboxIsolationProtocol",
    "SecurityDependencyMissingError",
    "SecurityPolicyProtocol",
    "SimulatedCrashInterrupt",
    "TOOL_SCHEMAS",
    "ToolGateway",
    "ToolGatewaySubclassBypassError",
    "ToolMetadata",
]
