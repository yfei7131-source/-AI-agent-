"""Typed Protocol interfaces binding A04.ToolGatewayContract to A02 security contracts.

A04 does NOT implement or duplicate A02 security policy, sandbox isolation, HMAC approval
authority, budget enforcement, or confined path guard internals; it consumes them strictly
through these protocols and fails closed whenever any required security dependency is missing.
"""

from __future__ import annotations

import pathlib
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from omega_agent.contracts import RiskTier, TaskSpec, ToolCall


class SecurityDependencyMissingError(RuntimeError):
    """Raised fail-closed when a mandatory A02 or A04 security/storage dependency is absent."""

    error_code: str = "SECURITY_DEPENDENCY_MISSING"

    def __init__(self, dependency_id: str, detail: str = "") -> None:
        msg = f"SECURITY_DEPENDENCY_MISSING:{dependency_id}"
        if detail:
            msg = f"{msg} ({detail})"
        super().__init__(msg)
        self.dependency_id = dependency_id


class ToolGatewaySubclassBypassError(TypeError):
    """Raised if any subclass attempts to override ToolGateway.execute() (blocks R03 bypass)."""

    error_code: str = "TOOL_GATEWAY_EXECUTE_OVERRIDE_FORBIDDEN"


class SimulatedCrashInterrupt(Exception):
    """In-process crash hook for controlled fault testing; real SIGKILL tests use mode='sigkill'."""


@dataclass(frozen=True)
class ToolMetadata:
    """Declarative metadata for every tool registered in A04.ToolGatewayContract."""

    tool_name: str
    required_args: tuple[str, ...]
    risk_tier: RiskTier
    mutates: bool
    mutation_class: str  # STRICT_READONLY | READONLY_VERIFICATION | MAY_MUTATE_INDIRECT | NON_DETERMINISTIC_EXTERNAL | EXPLICIT_WRITE | DURABLE_NON_IDEMPOTENT | FORBIDDEN
    cache_eligible: bool = False
    requires_sandbox: bool = False
    requires_approval: bool = False
    requires_wal: bool = False


@runtime_checkable
class ConfinedPathGuardProtocol(Protocol):
    """A02.ConfinedPathGuardContract (mandatory C03-B initialization dependency)."""

    def validate_relative_parts(self, rel_path: str) -> list[str]: ...

    def open_confined_dir_fd(
        self,
        sandbox_root: pathlib.Path,
        parts: list[str],
        *,
        create: bool = False,
        timeout_sec: float | None = None,
    ) -> int: ...

    def read_confined_text(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
    ) -> str: ...

    def write_confined_text(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        content: str,
        *,
        append: bool = False,
        timeout_sec: float | None = None,
    ) -> int: ...

    def sha256_confined_file(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        *,
        timeout_sec: float | None = None,
    ) -> str: ...


@runtime_checkable
class BoundConfinedPathGuardProtocol(Protocol):
    """Root-bound instance facade of A02.ConfinedPathGuardContract (omega_agent.security.path_guard.ConfinedPathGuard)."""

    sandbox_root: pathlib.Path

    def validate_relative_parts(self, rel_path: str) -> list[str]: ...

    def open_dir_fd(
        self,
        dir_parts: list[str],
        create: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int: ...

    def read_text(
        self,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str: ...

    def write_text(
        self,
        rel_path: str,
        content: str,
        append: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int: ...

    def sha256_file(
        self,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str: ...


@runtime_checkable
class SecurityPolicyProtocol(Protocol):
    """A02.SecurityPolicy runtime precheck boundary."""

    def evaluate_tool_precheck(
        self,
        *,
        task_spec: TaskSpec,
        tool_call: ToolCall,
        canonical_args_sha256: str,
        sandbox_mount_mode: str,
        readonly_subpaths: list[str],
        untrusted_origin_flag: bool = False,
    ) -> Any: ...


@runtime_checkable
class BudgetControllerProtocol(Protocol):
    """A02.BudgetControllerContract runtime budget & timeout precheck boundary."""

    def precheck_tool_call(self, requested_timeout_sec: float = 30.0) -> float: ...


@runtime_checkable
class ApprovalAuthorityProtocol(Protocol):
    """A02.ApprovalAuthorityContract single-use HMAC grant verification boundary."""

    def verify_and_consume(
        self,
        grant: Any,
        *,
        expected_task_id: str,
        expected_call_id: str,
        expected_tool_name: str,
        actual_arguments: dict[str, Any],
        actual_resolved_targets: list[str],
        state_store: Any,
        now: float | None = None,
    ) -> tuple[bool, str]: ...


@runtime_checkable
class SandboxIsolationProtocol(Protocol):
    """A02.SandboxIsolationContract untrusted execution boundary."""

    def run_python(
        self,
        *,
        workspace_root: pathlib.Path,
        python_args: list[str],
        readonly_workspace: bool = False,
        readonly_subpaths: list[str] | None = None,
        limits: Any | None = None,
        cancel_token: Any | None = None,
    ) -> Any: ...


@runtime_checkable
class CancellationTokenProtocol(Protocol):
    """Cooperative cancellation hook (cross-module runtime proof remains OPEN under IC01-CF-08)."""

    def is_cancelled(self) -> bool: ...
