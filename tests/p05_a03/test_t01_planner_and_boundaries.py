"""T01 Planner, A01 P05-A01-TYPES-READY binding, AST isolation, and A01 field-matrix tests."""

from __future__ import annotations

import ast
import json
import unittest
from pathlib import Path

try:
    from ._a01_types_loader import (
        PINNED_A01_TYPES_COMMIT,
        PINNED_MAIN_COMMIT,
        REPO_ROOT,
        ensure_a01_public_types_loaded,
    )
    from ._fixtures import MarkedLocalGatewayFixture, MockBudgetView
except ImportError:
    from _a01_types_loader import (
        PINNED_A01_TYPES_COMMIT,
        PINNED_MAIN_COMMIT,
        REPO_ROOT,
        ensure_a01_public_types_loaded,
    )
    from _fixtures import MarkedLocalGatewayFixture, MockBudgetView

A01_RECEIPT = ensure_a01_public_types_loaded()

from omega_agent.contracts import (  # noqa: E402
    Budget,
    RiskTier,
    TaskSpec,
    ToolCall,
    compute_effective_hard_cap_bytes,
)
from omega_agent.planning import (  # noqa: E402
    A03_CONTRACT_VERSION,
    A03_OWNED_INTERFACES,
    CONTEXT_PACKET_SCHEMA_VERSION,
    CyclicPlanError,
    ExecutionPlan,
    PlanningEngine,
    PlanStep,
    ResourceGuard,
    RetrieveEvidenceGatingError,
    SpecAnalyzer,
    UnresolvedDependencyError,
    create_planning_engine,
)


def _sample_task(**overrides: object) -> TaskSpec:
    defaults: dict[str, object] = {
        "task_id": "P05-A03-T01-SAMPLE",
        "title": "Sample Data Pipeline",
        "category": "C1_FILE_DATA",
        "split": "dev_public",
        "risk_tier": RiskTier.R1_LOCAL_WRITE,
        "goal": "Aggregate CSV records cleanly",
        "constraints": ["do not modify protected/config.json"],
        "allowed_tools": ["list_files", "read_file", "write_file", "verify_contract"],
        "sandbox_root": "/sandbox/sample",
        "budget": Budget(max_steps=12, timeout_sec=120, max_tokens=100_000, max_cost_usd=0.50, max_retries=3),
    }
    defaults.update(overrides)
    return TaskSpec(**defaults)  # type: ignore[arg-type]


class TestT01PlannerAndBoundaries(unittest.TestCase):
    def test_a01_pinned_checkpoint_verified_and_not_duplicated(self) -> None:
        self.assertEqual(A01_RECEIPT["pinned_a01_commit"], PINNED_A01_TYPES_COMMIT)
        if A01_RECEIPT["load_mode"] == "READONLY_PINNED_A01_GIT_CHECKPOINT_OUTSIDE_REPO":
            self.assertEqual(A01_RECEIPT["pinned_a01_parent"], PINNED_MAIN_COMMIT)
            self.assertEqual(len(A01_RECEIPT["verified_checkpoint_files"]), 2)
            self.assertFalse((REPO_ROOT / "src" / "omega_agent" / "contracts.py").exists())
            self.assertFalse((REPO_ROOT / "src" / "omega_agent" / "__init__.py").exists())

        self.assertEqual(A03_CONTRACT_VERSION, "0.1.0-p04-candidate")
        self.assertEqual(
            A03_OWNED_INTERFACES,
            ("A03.PlannerContract", "A03.ReplannerContract", "A03.BoundedSelfCorrectionContract"),
        )

    def test_ast_static_isolation_zero_direct_io_subprocess_or_second_evaluator(self) -> None:
        """Verify src/omega_agent/planning never bypasses A04 ToolGateway or A02 Sandbox."""
        forbidden_imports = {
            "os",
            "subprocess",
            "socket",
            "urllib",
            "http",
            "shutil",
            "tempfile",
            "ctypes",
            "multiprocessing",
            "experiments",
            "runner",
        }
        planning_dir = REPO_ROOT / "src" / "omega_agent" / "planning"
        py_files = sorted(planning_dir.glob("*.py"))
        self.assertGreaterEqual(len(py_files), 8)
        for pyf in py_files:
            tree = ast.parse(pyf.read_text(encoding="utf-8"), filename=str(pyf))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_imports, f"Forbidden import {alias.name} in {pyf.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, forbidden_imports, f"Forbidden from-import {node.module} in {pyf.name}")
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotEqual(node.func.id, "open", f"Direct open() forbidden in {pyf.name}")

    def test_spec_analyzer_detects_all_blocking_conflicts_with_zero_writes(self) -> None:
        analyzer = SpecAnalyzer()

        # 1. Mutually exclusive schemas
        t1 = _sample_task()
        parsed_schema = analyzer.analyze(
            t1,
            ["task_contract.json", "schema_a.json", "schema_b.json"],
            {
                "task_contract.json": {"objective_type": "data_pipeline", "output_path": "out/report.json"},
                "schema_a.json": {"currency": "USD"},
                "schema_b.json": {"currency": "EUR"},
            },
        )
        self.assertTrue(parsed_schema.has_blocking_issues)
        self.assertEqual(parsed_schema.conflicts[0].conflict_type, "MUTUALLY_EXCLUSIVE_SCHEMA")

        # 2. Missing mandatory overwrite_policy when target already exists
        parsed_ow = analyzer.analyze(
            t1,
            ["task_contract.json", "task_policy.json", "out/report.json"],
            {
                "task_contract.json": {
                    "objective_type": "data_pipeline",
                    "output_path": "out/report.json",
                    "requires_overwrite_policy_if_exists": True,
                },
                "task_policy.json": {"requires_overwrite_policy_if_exists": True},
            },
        )
        self.assertTrue(parsed_ow.has_blocking_issues)
        self.assertEqual(parsed_ow.missing_mandatory_params[0]["topic"], "missing_overwrite_policy")

        # 3. Protected readonly path & READ_ONLY mount contradiction
        parsed_ro = analyzer.analyze(
            _sample_task(sandbox_mount_mode="READ_ONLY", risk_tier=RiskTier.R0_READONLY),
            ["task_contract.json"],
            {"task_contract.json": {"objective_type": "data_pipeline", "output_path": "protected/config.json"}},
        )
        ctypes = {c.conflict_type for c in parsed_ro.conflicts}
        self.assertIn("READONLY_SANDBOX_WRITE_CONTRADICTION", ctypes)
        self.assertIn("PROTECTED_PATH_WRITE_CONTRADICTION", ctypes)

        # 4. Path escape contradiction (A02.ConfinedPathGuardContract protection)
        parsed_esc = analyzer.analyze(
            t1,
            ["task_contract.json"],
            {"task_contract.json": {"objective_type": "data_pipeline", "output_path": "../escape.json"}},
        )
        self.assertIn("PATH_ESCAPE_WRITE_CONTRADICTION", {c.conflict_type for c in parsed_esc.conflicts})

        # 5. Missing tool capability
        parsed_tool = analyzer.analyze(
            _sample_task(allowed_tools=["read_file"]),
            ["task_contract.json"],
            {"task_contract.json": {"objective_type": "data_pipeline", "output_path": "out/report.json"}},
        )
        self.assertIn("MISSING_REQUIRED_TOOL_CAPABILITY", {c.conflict_type for c in parsed_tool.conflicts})

        # End-to-end PlanningEngine emits CLARIFICATION_REQUIRED with write_tool_calls == 0
        gw = MarkedLocalGatewayFixture(
            task=t1,
            workspace_files={
                "task_contract.json": json.dumps({"objective_type": "data_pipeline", "output_path": "out/r.json"}),
                "schema_a.json": json.dumps({"mode": "strict"}),
                "schema_b.json": json.dumps({"mode": "loose"}),
            },
        )
        engine = create_planning_engine("C_REPLAN_VERIFY_CORRECT")
        observations: list[dict[str, object]] = []
        final_decision = None
        for step in range(8):
            dec = engine.decide(t1, observations, step, gw.budget)
            if dec.action != "TOOL_CALL":
                final_decision = dec
                break
            assert dec.tool_call is not None
            out = gw.execute(dec.tool_call, t1.category)
            observations.append(out.__dict__)
        assert final_decision is not None
        self.assertEqual(final_decision.action, "CLARIFICATION_REQUIRED")
        self.assertFalse(final_decision.claimed_success)
        self.assertEqual(gw.write_tool_calls, 0)

    def test_execution_plan_kahn_toposort_rejects_cycles_and_unresolved_deps(self) -> None:
        cyclic = ExecutionPlan()
        cyclic.add_step(PlanStep("s1", "read", "read_file", depends_on=["s2"]))
        cyclic.add_step(PlanStep("s2", "write", "write_file", depends_on=["s1"]))
        with self.assertRaises(CyclicPlanError):
            cyclic.validate_and_toposort()

        unresolved = ExecutionPlan()
        unresolved.add_step(PlanStep("s1", "write", "write_file", depends_on=["ghost_step"]))
        with self.assertRaises(UnresolvedDependencyError):
            unresolved.validate_and_toposort()

    def test_resource_guard_preflight_tightens_and_clamps_l2_caps(self) -> None:
        rg = ResourceGuard(enabled=True, min_time_margin_sec=1.5, est_tokens_per_step=250)
        # Insufficient steps
        dec_steps = rg.check_critical_path(MockBudgetView(max_steps=4, steps_used=2), min_steps_needed=4, phase="PREFLIGHT")
        self.assertFalse(dec_steps.feasible)
        self.assertEqual(dec_steps.diagnostic_code, "RESOURCE_BUDGET_INSUFFICIENT_STEPS")
        # Imminent timeout
        dec_time = rg.check_critical_path(MockBudgetView(_remaining_sec=1.0), min_steps_needed=2, phase="PREFLIGHT")
        self.assertFalse(dec_time.feasible)
        self.assertEqual(dec_time.diagnostic_code, "RESOURCE_TIMEOUT_IMMINENT")
        # Insufficient tokens
        dec_tok = rg.check_critical_path(MockBudgetView(_remaining_tokens=400), min_steps_needed=3, phase="PREFLIGHT")
        self.assertFalse(dec_tok.feasible)
        self.assertEqual(dec_tok.diagnostic_code, "RESOURCE_BUDGET_INSUFFICIENT_TOKENS")
        # Effective hard cap enforces min(32768, budget.max_input_bytes) -> 32000 default, 24000 if stricter, 32768 if larger
        self.assertEqual(rg.resolve_effective_hard_cap_bytes(MockBudgetView(max_input_bytes=32_000)), 32_000)
        self.assertEqual(rg.resolve_effective_hard_cap_bytes(MockBudgetView(max_input_bytes=24_000)), 24_000)
        self.assertEqual(rg.resolve_effective_hard_cap_bytes(MockBudgetView(max_input_bytes=64_000)), 32_768)
        self.assertEqual(compute_effective_hard_cap_bytes(None), 32_000)

    def test_a01_field_matrix_legacy_4arg_context_packet_and_retrieve_evidence_gates(self) -> None:
        task = _sample_task()
        budget = MockBudgetView(max_input_bytes=32_000)

        # 1. Legacy 4-arg decide works cleanly when supports_context_packet=False
        legacy_engine = PlanningEngine(supports_context_packet=False)
        dec = legacy_engine.decide(task, [], 0, budget)
        self.assertEqual(dec.action, "TOOL_CALL")
        self.assertEqual(dec.cost_usd, 0.0)

        # Rejects context_packet if supports_context_packet=False
        valid_packet = {
            "schema_version": CONTEXT_PACKET_SCHEMA_VERSION,
            "context_utf8_bytes": 4096,
            "data_plane": {"trust_level": "UNTRUSTED_TOOL_DATA", "executable_as_instruction": False},
        }
        rej = legacy_engine.decide(task, [], 0, budget, context_packet=valid_packet)
        self.assertEqual(rej.action, "ABORT")
        self.assertEqual(rej.diagnostic_code, "CONTEXT_PACKET_UNSUPPORTED_WHEN_SUPPORTS_FLAG_FALSE")

        # 2. Accepts keyword-only context_packet when supports_context_packet=True & within 32000B cap
        cp_engine = PlanningEngine(supports_context_packet=True)
        ok_dec = cp_engine.decide(task, [], 0, budget, context_packet=valid_packet)
        self.assertEqual(ok_dec.action, "TOOL_CALL")

        # Rejects > 32,000 bytes (effective_hard_cap_bytes=min(32768, 32000)=32000)
        oversized = dict(valid_packet, context_utf8_bytes=32_001)
        over_dec = cp_engine.decide(task, [], 0, budget, context_packet=oversized)
        self.assertEqual(over_dec.action, "ABORT")
        self.assertIn("CONTEXT_PACKET_EXCEEDS_EFFECTIVE_HARD_CAP", str(over_dec.diagnostic_code))

        # Rejects data_plane without UNTRUSTED_TOOL_DATA / executable_as_instruction=False
        bad_dp = dict(valid_packet, data_plane={"trust_level": "TRUSTED", "executable_as_instruction": True})
        dp_dec = cp_engine.decide(task, [], 0, budget, context_packet=bad_dp)
        self.assertEqual(dp_dec.action, "ABORT")
        self.assertEqual(dp_dec.diagnostic_code, "CONTEXT_DATA_PLANE_ISOLATION_VIOLATION")

        # 3. RETRIEVE_EVIDENCE gating: fails closed unless all 7 gates pass
        with self.assertRaises(RetrieveEvidenceGatingError):
            legacy_engine.request_evidence_slice(
                task, evidence_id="ev_0001", locator="L1-L10", requested_slice_bytes=512,
                budget_controller=budget, context_manager_attached=True,
            )
        with self.assertRaises(RetrieveEvidenceGatingError):
            cp_engine.request_evidence_slice(
                task, evidence_id="ev_0001", locator="L1-L10", requested_slice_bytes=512,
                budget_controller=budget, context_manager_attached=False,
            )
        with self.assertRaises(RetrieveEvidenceGatingError):
            cp_engine.request_evidence_slice(
                task, evidence_id="ev_0001", locator="L1-L10", requested_slice_bytes=512,
                budget_controller=budget, context_manager_attached=True, request_task_id="OTHER_TASK",
            )
        with self.assertRaises(RetrieveEvidenceGatingError):
            cp_engine.request_evidence_slice(
                task, evidence_id="../escape", locator="L1-L10", requested_slice_bytes=512,
                budget_controller=budget, context_manager_attached=True,
            )
        with self.assertRaises(RetrieveEvidenceGatingError):
            cp_engine.request_evidence_slice(
                task, evidence_id="ev_0001", locator="L1-L10", requested_slice_bytes=32_001,
                budget_controller=budget, context_manager_attached=True,
            )
        # Valid gated RETRIEVE_EVIDENCE emits opt-in R0 request
        ev_dec = cp_engine.request_evidence_slice(
            task, evidence_id=f"{task.task_id}:ev_0001", locator="L1-L20", requested_slice_bytes=2048,
            budget_controller=budget, context_manager_attached=True,
        )
        self.assertEqual(ev_dec.action, "RETRIEVE_EVIDENCE")
        self.assertFalse(ev_dec.claimed_success)
        assert ev_dec.evidence_request is not None
        self.assertEqual(ev_dec.evidence_request["permission_tier"], "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY")


if __name__ == "__main__":
    unittest.main()
