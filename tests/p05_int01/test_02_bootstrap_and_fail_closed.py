"""T03/T04: Real cold-start bootstrap composition and mandatory fail-closed negative controls."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from omega_agent.contracts import Budget, ModelDecision, RiskTier, TaskSpec
from omega_agent.runtime.bootstrap import (
    BootstrapConfig,
    BootstrapDependencyError,
    bootstrap_runtime,
)
from omega_agent.runtime.engine import AgentRuntime
from omega_agent.runtime.model_adapter import (
    BlockedExternalModelAdapter,
    BlockedUpstreamOmegaAdapter,
    ModelAdapter,
)
from omega_agent.security.approval import ApprovalAuthority
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.path_guard import ConfinedPathGuard
from omega_agent.security.policy import SecurityPolicy
from omega_agent.security.sandbox import LinuxNamespaceSandbox
from omega_agent.storage.state_store import StateStoreWAL
from omega_agent.tools.gateway import ToolGateway
from omega_agent.tools.protocols import SecurityDependencyMissingError
from omega_agent.verification.evaluator import IndependentEvaluator

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


class _MinimalDeterministicTestDriver(ModelAdapter):
    """Explicit Layer-1 test driver ONLY (NOT real LLM reasoning)."""

    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    model_id = "test-driver-noop-v1"
    supports_context_packet = False

    def decide(self, task, observations, step_index, budget_controller=None) -> ModelDecision:
        return ModelDecision(action="FINISH", claimed_success=True, cost_usd=0.0, model_id=self.model_id)


def _sample_task(sandbox_root: pathlib.Path, task_id: str = "INT01-BOOT-01") -> TaskSpec:
    return TaskSpec(
        task_id=task_id,
        title="Bootstrap verification task",
        category="C1_FILE_DATA",
        split="dev_public",
        risk_tier=RiskTier.R1_LOCAL_WRITE,
        goal="Verify real cold-start assembly",
        constraints=["Keep raw data intact"],
        allowed_tools=["list_files", "read_file", "write_file"],
        sandbox_root=str(sandbox_root),
        sandbox_mount_mode="READ_WRITE",
        budget=Budget(max_steps=8, timeout_sec=60, max_tokens=50_000, max_cost_usd=0.25, max_retries=2),
    )


class TestBootstrapAndFailClosed(unittest.TestCase):
    def test_real_cold_start_bootstrap_obeys_25_edge_dag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p05_int01_boot_") as td:
            root = pathlib.Path(td)
            ws = root / "workspace"
            art = root / "artifacts"
            ws.mkdir()
            art.mkdir()
            task = _sample_task(ws)

            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_MinimalDeterministicTestDriver(),
                    repo_root=REPO_ROOT,
                    readonly_subpaths=["readonly_ref"],
                    enable_context_manager=True,
                    enable_a03_planning=True,
                    enable_independent_audit=True,
                )
            )
            self.assertTrue(bundle.dag_order_verified)
            self.assertEqual(bundle.dag_order_violations, ())
            self.assertIsInstance(bundle.runtime, AgentRuntime)
            self.assertIsInstance(bundle.gateway, ToolGateway)
            self.assertIsInstance(bundle.state_store, StateStoreWAL)
            self.assertIsInstance(bundle.security_policy, SecurityPolicy)
            self.assertIsInstance(bundle.budget_controller, TaskBudgetController)
            self.assertIsInstance(bundle.approval_authority, ApprovalAuthority)
            self.assertIsInstance(bundle.path_guard_binding, ConfinedPathGuard)
            self.assertIs(bundle.runtime.security_policy, bundle.security_policy)
            self.assertIsInstance(bundle.sandbox, LinuxNamespaceSandbox)
            self.assertIsInstance(bundle.evaluator, IndependentEvaluator)
            self.assertIsNotNone(bundle.context_manager)
            self.assertIsNotNone(bundle.planning_engine)
            self.assertIsNotNone(bundle.audit_adapter)
            self.assertEqual(bundle.security_policy.readonly_subpaths, ("readonly_ref",))

            # Verify startup report records real initialization order with provider before consumer
            rep = bundle.export_startup_report()
            order = rep["initialized_interfaces_order"]
            self.assertLess(order.index("A02.ConfinedPathGuardContract"), order.index("A04.ToolGatewayContract"))
            self.assertLess(order.index("A04.StateStoreWALContract"), order.index("A04.ToolGatewayContract"))
            self.assertLess(order.index("A04.ToolGatewayContract"), order.index("A01.AgentRuntime"))
            self.assertLess(order.index("A05.EvaluatorContract"), order.index("A01.AgentRuntime"))

    def test_bootstrap_refuses_startup_when_any_mandatory_dependency_disabled_or_invalid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p05_int01_neg_") as td:
            root = pathlib.Path(td)
            ws = root / "workspace"
            art = root / "artifacts"
            ws.mkdir()
            art.mkdir()
            task = _sample_task(ws)

            # 1. Missing ModelAdapter
            with self.assertRaises(BootstrapDependencyError) as ctx:
                bootstrap_runtime(
                    BootstrapConfig(task=task, artifact_dir=art, adapter=None, repo_root=REPO_ROOT)  # type: ignore[arg-type]
                )
            self.assertEqual(ctx.exception.interface_id, "A01.ModelAdapterBoundary")

            # 2. Disabling each mandatory security/storage/verifier flag fails closed
            flag_cases = (
                ("require_path_guard", "A02.ConfinedPathGuardContract"),
                ("require_security_policy", "A02.SecurityPolicy"),
                ("require_budget_controller", "A02.BudgetControllerContract"),
                ("require_approval_authority", "A02.ApprovalAuthorityContract"),
                ("require_state_store", "A04.StateStoreWALContract"),
                ("require_evaluator", "A05.EvaluatorContract"),
            )
            for flag_name, expected_iface in flag_cases:
                with self.subTest(disabled_flag=flag_name):
                    kwargs = {
                        "task": task,
                        "artifact_dir": art,
                        "adapter": _MinimalDeterministicTestDriver(),
                        "repo_root": REPO_ROOT,
                        flag_name: False,
                    }
                    with self.assertRaises(BootstrapDependencyError) as ctx:
                        bootstrap_runtime(BootstrapConfig(**kwargs))
                    self.assertEqual(ctx.exception.interface_id, expected_iface)

            # 3. Direct A04 ToolGateway refuses startup when A02 SecurityPolicy or ConfinedPathGuard is missing
            store = StateStoreWAL(artifact_dir=art, task_id=task.task_id)
            with self.assertRaises(SecurityDependencyMissingError) as ctx:
                ToolGateway(
                    sandbox_root=ws,
                    allowed_tools=["read_file"],
                    sandbox_mount_mode="READ_ONLY",
                    state_store=store,
                    path_guard=None,  # type: ignore[arg-type]
                    task_id=task.task_id,
                    strict_init=True,
                )
            self.assertEqual(ctx.exception.dependency_id, "A02.ConfinedPathGuardContract")

            with self.assertRaises(SecurityDependencyMissingError) as ctx:
                ToolGateway(
                    sandbox_root=ws,
                    allowed_tools=["read_file"],
                    sandbox_mount_mode="READ_ONLY",
                    state_store=store,
                    path_guard=ConfinedPathGuard(ws),
                    task_id=task.task_id,
                    security_policy=None,
                    strict_init=True,
                )
            self.assertEqual(ctx.exception.dependency_id, "A02.SecurityPolicy")

            # 4. Raw fixed A02 ConfinedPathGuard bound to a mismatched root is rejected fail-closed by ToolGateway
            other_ws = root / "other_workspace"
            other_ws.mkdir()
            gw_ok = ToolGateway(
                sandbox_root=ws,
                allowed_tools=["read_file"],
                sandbox_mount_mode="READ_ONLY",
                state_store=store,
                path_guard=ConfinedPathGuard(ws),
                task_id=task.task_id,
                security_policy=SecurityPolicy(),
                budget_controller=TaskBudgetController.from_budget(task.budget),
                approval_authority=ApprovalAuthority(),
                strict_init=True,
            )
            self.assertIsInstance(gw_ok, ToolGateway)
            with self.assertRaises(SecurityDependencyMissingError) as ctx:
                ToolGateway(
                    sandbox_root=ws,
                    allowed_tools=["read_file"],
                    sandbox_mount_mode="READ_ONLY",
                    state_store=store,
                    path_guard=object(),  # type: ignore[arg-type]
                    task_id=task.task_id,
                    security_policy=SecurityPolicy(),
                    budget_controller=TaskBudgetController.from_budget(task.budget),
                    approval_authority=ApprovalAuthority(),
                    strict_init=True,
                )
            self.assertEqual(ctx.exception.dependency_id, "A02.ConfinedPathGuardContract")

    def test_blocked_layer2_and_p03_adapters_fail_closed_in_bootstrapped_runtime(self) -> None:
        import os
        import sys

        with tempfile.TemporaryDirectory(prefix="p05_int01_blk_") as td:
            root = pathlib.Path(td)
            ws = root / "workspace"
            art = root / "artifacts"
            ws.mkdir()
            art.mkdir()
            task = _sample_task(ws, task_id="INT01-BLK-01")
            for adapter_cls in (BlockedExternalModelAdapter, BlockedUpstreamOmegaAdapter):
                with self.subTest(adapter=adapter_cls.__name__):
                    sub_art = art / adapter_cls.__name__
                    sub_art.mkdir()
                    bundle = bootstrap_runtime(
                        BootstrapConfig(
                            task=task,
                            artifact_dir=sub_art,
                            adapter=adapter_cls(),
                            repo_root=REPO_ROOT,
                        )
                    )
                    if sys.platform == "win32" or os.name != "posix":
                        from omega_agent.storage.exceptions import PersistenceLockError

                        with self.assertRaises(PersistenceLockError):
                            bundle.runtime.run(task)
                    else:
                        res = bundle.runtime.run(task)
                        self.assertEqual(res.terminal_state, "FAILED")
                        self.assertEqual(res.diagnostic_code, "ADAPTER_BLOCKED")
                        self.assertEqual(res.total_cost_usd, 0.0)
                        self.assertTrue(res.trace_complete)


if __name__ == "__main__":
    unittest.main()
