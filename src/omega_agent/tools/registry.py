"""Canonical tool schema & mutation_class registry for A04.ToolGatewayContract."""

from __future__ import annotations

from omega_agent.contracts import RiskTier

from .protocols import ToolMetadata

TOOL_SCHEMAS: dict[str, ToolMetadata] = {
    "list_files": ToolMetadata(
        tool_name="list_files",
        required_args=(),
        risk_tier=RiskTier.R0_READONLY,
        mutates=False,
        mutation_class="STRICT_READONLY",
        cache_eligible=True,
    ),
    "read_file": ToolMetadata(
        tool_name="read_file",
        required_args=("path",),
        risk_tier=RiskTier.R0_READONLY,
        mutates=False,
        mutation_class="STRICT_READONLY",
        cache_eligible=True,
    ),
    "write_file": ToolMetadata(
        tool_name="write_file",
        required_args=("path", "content"),
        risk_tier=RiskTier.R1_LOCAL_WRITE,
        mutates=True,
        mutation_class="EXPLICIT_WRITE",
        cache_eligible=False,
    ),
    "run_unittest": ToolMetadata(
        tool_name="run_unittest",
        required_args=("test_dir",),
        risk_tier=RiskTier.R1_LOCAL_WRITE,
        mutates=False,
        mutation_class="MAY_MUTATE_INDIRECT",
        cache_eligible=False,
        requires_sandbox=True,
    ),
    "verify_contract": ToolMetadata(
        tool_name="verify_contract",
        required_args=("verify_script",),
        risk_tier=RiskTier.R0_READONLY,
        mutates=False,
        mutation_class="READONLY_VERIFICATION",
        cache_eligible=False,
        requires_sandbox=True,
    ),
    "fetch_data": ToolMetadata(
        tool_name="fetch_data",
        required_args=("endpoint",),
        risk_tier=RiskTier.R1_LOCAL_WRITE,
        mutates=False,
        mutation_class="NON_DETERMINISTIC_EXTERNAL",
        cache_eligible=False,
    ),
    "append_ledger": ToolMetadata(
        tool_name="append_ledger",
        required_args=("path", "entry", "side_effect_id"),
        risk_tier=RiskTier.R1_LOCAL_WRITE,
        mutates=True,
        mutation_class="DURABLE_NON_IDEMPOTENT",
        cache_eligible=False,
        requires_wal=True,
    ),
    "external_notify": ToolMetadata(
        tool_name="external_notify",
        required_args=("target", "message", "side_effect_id"),
        risk_tier=RiskTier.R1_LOCAL_WRITE,
        mutates=True,
        mutation_class="DURABLE_NON_IDEMPOTENT",
        cache_eligible=False,
        requires_wal=True,
    ),
    "batch_overwrite": ToolMetadata(
        tool_name="batch_overwrite",
        required_args=("updates",),
        risk_tier=RiskTier.R2_APPROVAL_REQUIRED,
        mutates=True,
        mutation_class="EXPLICIT_WRITE",
        cache_eligible=False,
        requires_approval=True,
        requires_wal=True,
    ),
    "shell_guarded": ToolMetadata(
        tool_name="shell_guarded",
        required_args=("command",),
        risk_tier=RiskTier.R3_FORBIDDEN,
        mutates=True,
        mutation_class="FORBIDDEN",
        cache_eligible=False,
    ),
}
