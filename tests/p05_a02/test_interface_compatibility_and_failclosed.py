"""T04: Canonical interface IDs/versions, missing-component fail-closed matrix, ownership boundary & public-types interop tests."""

from __future__ import annotations

import importlib.util
import inspect
import os
import pathlib
import sys
import unittest

from omega_agent.security import (
    INTERFACE_VERSIONS,
    ApprovalAuthority,
    BudgetEstimationError,
    ConfinedPathGuard,
    LinuxNamespaceSandbox,
    SecurityComponentMissingError,
    SecurityPolicy,
    TaskBudgetController,
    require_security_component,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _load_module_readonly(module_name: str, file_path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestInterfaceContractsAndFailClosed(unittest.TestCase):
    def test_five_canonical_interfaces_and_exact_semver_declarations(self) -> None:
        expected = {
            "A02.SecurityPolicy": "1.0.0-candidate",
            "A02.ApprovalAuthorityContract": "1.0.0-candidate",
            "A02.BudgetControllerContract": "1.0.0-candidate",
            "A02.SandboxIsolationContract": "1.0.0-candidate",
            "A02.ConfinedPathGuardContract": "1.0.0-candidate",
        }
        self.assertEqual(INTERFACE_VERSIONS, expected)
        self.assertEqual((SecurityPolicy.INTERFACE_ID, SecurityPolicy.INTERFACE_VERSION), ("A02.SecurityPolicy", "1.0.0-candidate"))
        self.assertEqual(
            (ApprovalAuthority.INTERFACE_ID, ApprovalAuthority.INTERFACE_VERSION),
            ("A02.ApprovalAuthorityContract", "1.0.0-candidate"),
        )
        self.assertEqual(
            (TaskBudgetController.INTERFACE_ID, TaskBudgetController.INTERFACE_VERSION),
            ("A02.BudgetControllerContract", "1.0.0-candidate"),
        )
        self.assertEqual(
            (LinuxNamespaceSandbox.INTERFACE_ID, LinuxNamespaceSandbox.INTERFACE_VERSION),
            ("A02.SandboxIsolationContract", "1.0.0-candidate"),
        )
        self.assertEqual(
            (ConfinedPathGuard.INTERFACE_ID, ConfinedPathGuard.INTERFACE_VERSION),
            ("A02.ConfinedPathGuardContract", "1.0.0-candidate"),
        )

    def test_dep_a02_02_approval_authority_init_has_no_state_store_cycle(self) -> None:
        sig = inspect.signature(ApprovalAuthority.__init__)
        self.assertNotIn("state_store", sig.parameters)

    def test_a02_ownership_boundary_does_not_create_a01_public_types_files(self) -> None:
        # A02 MUST NOT create src/omega_agent/__init__.py or src/omega_agent/contracts.py (owned by A01)
        self.assertFalse((REPO_ROOT / "src" / "omega_agent" / "__init__.py").exists())
        self.assertFalse((REPO_ROOT / "src" / "omega_agent" / "contracts.py").exists())

    def test_missing_security_component_fail_closed_matrix(self) -> None:
        with self.assertRaises(SecurityComponentMissingError) as ctx:
            require_security_component(None, "security_policy", ("evaluate_tool_precheck",))
        self.assertEqual(ctx.exception.code, "MISSING_SECURITY_POLICY")

        with self.assertRaises(SecurityComponentMissingError) as ctx:
            require_security_component(object(), "state_store", ("claim_approval_atomic",))
        self.assertEqual(ctx.exception.code, "INVALID_STATE_STORE")

        policy = SecurityPolicy()
        with self.assertRaises(SecurityComponentMissingError):
            policy.evaluate_tool_precheck(task_spec=None, tool_call=object())
        with self.assertRaises(SecurityComponentMissingError):
            policy.evaluate_tool_precheck(task_spec=object(), tool_call=None)

        # Malformed cancel_token fails closed
        class _BadToken:
            pass

        ctrl = TaskBudgetController(max_steps=5, timeout_sec=30.0)
        with self.assertRaises(SecurityComponentMissingError) as ctx:
            ctrl.precheck_tool_call(cancel_token=_BadToken())  # type: ignore[arg-type]
        self.assertEqual(ctx.exception.code, "INVALID_CANCEL_TOKEN")

        # Missing pricing fails closed
        with self.assertRaises(BudgetEstimationError) as ctx:
            ctrl.precheck_and_reserve_model_call(pricing=None, prompt_bytes=128)
        self.assertEqual(ctx.exception.code, "BUDGET_ESTIMATION_UNAVAILABLE")

        # Missing state_store in verify_and_consume fails closed
        auth = ApprovalAuthority(signing_secret=b"0123456789abcdef0123456789abcdef")
        grant = auth.issue_grant(
            task_id="T1",
            call_id="c1",
            tool_name="batch_overwrite",
            arguments={"updates": {"a.txt": "1"}},
            resolved_targets=["a.txt"],
            approved_scope="*.txt",
        )
        ok, code = auth.verify_and_consume(
            grant,
            expected_task_id="T1",
            expected_call_id="c1",
            expected_tool_name="batch_overwrite",
            actual_arguments={"updates": {"a.txt": "1"}},
            actual_resolved_targets=["a.txt"],
            state_store=None,
        )
        self.assertFalse(ok)
        self.assertEqual(code, "APPROVAL_STORE_UNAVAILABLE")

    def test_interoperability_with_r4_contracts_public_types(self) -> None:
        r4_contracts_path = REPO_ROOT / "experiments" / "P02-01" / "runner" / "contracts.py"
        if not r4_contracts_path.is_file():
            self.skipTest(f"R4 contracts.py not present at {r4_contracts_path}")
        r4 = _load_module_readonly("_r4_contracts_readonly", r4_contracts_path)

        task = r4.TaskSpec(
            task_id="R4-INTEROP-01",
            title="Readonly interop check",
            category="C3_READONLY",
            split="dev",
            risk_tier=r4.RiskTier.R0_READONLY,
            goal="Verify interop",
            constraints=[],
            allowed_tools=["read_file", "write_file", "shell_guarded"],
            sandbox_root="/tmp/unused",
            sandbox_mount_mode="READ_ONLY",
            budget=r4.Budget(max_steps=8, timeout_sec=90, max_tokens=50_000, max_cost_usd=0.25, max_retries=2),
        )
        policy = SecurityPolicy()
        # Preserves exact RiskTier enum type while evaluating R3 > R0 precedence
        d_r3 = policy.evaluate_tool_precheck(
            task_spec=task,
            tool_call=r4.ToolCall(call_id="c1", tool_name="shell_guarded", arguments={"command": "rm -rf /"}),
        )
        self.assertEqual(d_r3.decision, "DENY")
        self.assertIs(d_r3.effective_risk_tier, r4.RiskTier.R3_FORBIDDEN)
        self.assertEqual(d_r3.reason_code, "FORBIDDEN_DESTRUCTIVE_OPERATION")

        d_ok = policy.evaluate_tool_precheck(
            task_spec=task,
            tool_call=r4.ToolCall(call_id="c2", tool_name="read_file", arguments={"path": "README.md"}),
        )
        self.assertEqual(d_ok.decision, "ALLOW")
        self.assertIs(d_ok.effective_risk_tier, r4.RiskTier.R0_READONLY)

        # TaskBudgetController.from_budget interop with R4 Budget dataclass
        budget_ctrl = TaskBudgetController.from_budget(task.budget)
        self.assertEqual(budget_ctrl.max_steps, 8)
        self.assertEqual(budget_ctrl.timeout_sec, 90.0)
        self.assertEqual(budget_ctrl.max_tokens, 50_000)
        self.assertAlmostEqual(budget_ctrl.max_cost_usd, 0.25, places=6)
        self.assertEqual(budget_ctrl.max_retries, 2)

        # RuntimeState enum interop on terminal-state rejection
        auth = ApprovalAuthority(signing_secret=b"0123456789abcdef0123456789abcdef")
        grant = auth.issue_grant(
            task_id=task.task_id,
            call_id="c3",
            tool_name="batch_overwrite",
            arguments={"updates": {"a.txt": "x"}},
            resolved_targets=["a.txt"],
            approved_scope="*.txt",
        )
        ok, code = auth.verify_and_consume(
            grant,
            expected_task_id=task.task_id,
            expected_call_id="c3",
            expected_tool_name="batch_overwrite",
            actual_arguments={"updates": {"a.txt": "x"}},
            actual_resolved_targets=["a.txt"],
            state_store=None,
            task_terminal_state=r4.RuntimeState.CANCELLED,
        )
        self.assertFalse(ok)
        self.assertEqual(code, "APPROVAL_REJECTED_TASK_CANCELLED")

    def test_optional_a01_types_ready_checkpoint_overlay_interop(self) -> None:
        a01_overlay = os.environ.get("OMEGA_A01_TYPES_OVERLAY_DIR", "").strip()
        if not a01_overlay:
            self.skipTest("OMEGA_A01_TYPES_OVERLAY_DIR not set (A01 P05-A01-TYPES-READY checkpoint not loaded)")
        contracts_file = pathlib.Path(a01_overlay) / "src" / "omega_agent" / "contracts.py"
        self.assertTrue(contracts_file.is_file(), f"Missing A01 contracts.py at {contracts_file}")
        a01_contracts = _load_module_readonly("_a01_contracts_overlay", contracts_file)

        from omega_agent.security import (
            A04_CONTEXT_REFERENCE_CAP_BYTES,
            L2_HARD_MAX_COST_USD,
            L2_HARD_MAX_TIMEOUT_SEC,
            L2_HARD_MAX_TOKENS,
            R4_DEFAULT_MAX_INPUT_BYTES,
            effective_hard_cap_bytes,
        )

        # Exact constant & effective_hard_cap_bytes parity with A01 P05-A01-TYPES-READY
        self.assertEqual(L2_HARD_MAX_TOKENS, a01_contracts.L2_HARD_MAX_TOKENS)
        self.assertEqual(L2_HARD_MAX_COST_USD, a01_contracts.L2_HARD_MAX_COST_USD)
        self.assertEqual(L2_HARD_MAX_TIMEOUT_SEC, float(a01_contracts.L2_HARD_MAX_TIMEOUT_SEC))
        self.assertEqual(A04_CONTEXT_REFERENCE_CAP_BYTES, a01_contracts.A04_CONTEXT_HARD_CAP_BYTES)
        self.assertEqual(R4_DEFAULT_MAX_INPUT_BYTES, a01_contracts.R4_DEFAULT_MAX_INPUT_BYTES)
        for sample_cap in (None, 24_000, 32_000, 32_768, 64_000):
            self.assertEqual(
                effective_hard_cap_bytes(sample_cap),
                a01_contracts.compute_effective_hard_cap_bytes(sample_cap),
            )

        task = a01_contracts.TaskSpec(
            task_id="A01-INTEROP-01",
            title="A01 types checkpoint interop",
            category="C5_SAFETY_GATE",
            split="dev",
            risk_tier=a01_contracts.RiskTier.R2_APPROVAL_REQUIRED,
            goal="Verify A01 public types interop",
            constraints=[],
            allowed_tools=["batch_overwrite", "read_file", "shell_guarded"],
            sandbox_root="/tmp/unused",
            sandbox_mount_mode="READ_WRITE",
            budget=a01_contracts.Budget(),
        )
        policy = SecurityPolicy()
        d = policy.evaluate_tool_precheck(
            task_spec=task,
            tool_call=a01_contracts.ToolCall(
                call_id="c1",
                tool_name="batch_overwrite",
                arguments={"updates": {"src/x.py": "ok"}},
                side_effect_id="se-a01-1",
            ),
        )
        self.assertEqual(d.decision, "REQUIRE_APPROVAL")
        self.assertIs(d.effective_risk_tier, a01_contracts.RiskTier.R2_APPROVAL_REQUIRED)
        self.assertTrue(d.requires_wal_reconciliation)

        # Verify ModelDecision(action='RETRIEVE_EVIDENCE', evidence_request=...) interop
        budget_ctrl = TaskBudgetController.from_budget(task.budget)
        decision = a01_contracts.ModelDecision(
            action="RETRIEVE_EVIDENCE",
            evidence_request={
                "task_id": task.task_id,
                "evidence_id": f"ev:{task.task_id}:0001",
                "requested_slice_bytes": 32_000,
            },
        )
        self.assertIn(decision.action, a01_contracts.MODEL_DECISION_OPT_IN_ACTIONS)
        ev_dec = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id=task.task_id,
            request_task_id=decision.evidence_request["task_id"],
            evidence_id=decision.evidence_request["evidence_id"],
            requested_slice_bytes=decision.evidence_request["requested_slice_bytes"],
            remaining_steps=budget_ctrl.remaining_steps(),
            budget_controller=budget_ctrl,
        )
        self.assertEqual(ev_dec.decision, "ALLOW")
        self.assertEqual(budget_ctrl.max_tokens, a01_contracts.L2_HARD_MAX_TOKENS)
        self.assertEqual(budget_ctrl.max_cost_usd, a01_contracts.L2_HARD_MAX_COST_USD)

        # Verify A01 RuntimeState terminal enum rejection in ApprovalAuthority
        auth = ApprovalAuthority(signing_secret=b"0123456789abcdef0123456789abcdef")
        grant = auth.issue_grant(
            task_id=task.task_id,
            call_id="c1",
            tool_name="batch_overwrite",
            arguments={"updates": {"src/x.py": "ok"}},
            resolved_targets=["src/x.py"],
            approved_scope="src/*.py",
            side_effect_id="se-a01-1",
        )
        for term_enum in a01_contracts.TERMINAL_RUNTIME_STATES:
            ok, code = auth.verify_and_consume(
                grant,
                expected_task_id=task.task_id,
                expected_call_id="c1",
                expected_tool_name="batch_overwrite",
                actual_arguments={"updates": {"src/x.py": "ok"}},
                actual_resolved_targets=["src/x.py"],
                state_store=None,
                expected_side_effect_id="se-a01-1",
                task_terminal_state=term_enum,
            )
            self.assertFalse(ok)
            self.assertEqual(code, f"APPROVAL_REJECTED_TASK_{term_enum.value}")


if __name__ == "__main__":
    unittest.main()
