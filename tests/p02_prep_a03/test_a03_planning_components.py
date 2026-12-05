"""Unit tests for P02-PREP-A03 task-agnostic planning components (Focus #1-#6)."""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
A03_DIR = REPO_ROOT / "experiments" / "P02-PREP-A03"
P02_01_DIR = REPO_ROOT / "experiments" / "P02-01"
for _p in (str(A03_DIR), str(P02_01_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from planner.contracts import Budget, PlanStep, RiskTier, TaskSpec  # noqa: E402
from planner.dag_planner import CyclicPlanError, ExecutionPlan  # noqa: E402
from planner.loop_guard import LoopGuard  # noqa: E402
from planner.resource_guard import ResourceGuard  # noqa: E402
from planner.spec_analyzer import SpecAnalyzer  # noqa: E402
from planner.synthesizers import (  # noqa: E402
    canonical_json_sha256,
    repair_data_output_from_diagnostics,
    synthesize_code_patch_from_failures,
)
from runner.budget import TaskBudgetController  # noqa: E402


class TestSpecAnalyzer(unittest.TestCase):
    def _dummy_task(self, **kwargs: object) -> TaskSpec:
        defaults = dict(
            task_id="UNIT-SPEC",
            title="Unit spec test",
            category="C1_FILE_DATA",
            split="unit",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Test goal",
            constraints=[],
            allowed_tools=["list_files", "read_file", "write_file"],
            sandbox_root=".",
            sandbox_mount_mode="READ_WRITE",
            budget=Budget(),
        )
        defaults.update(kwargs)
        return TaskSpec(**defaults)  # type: ignore[arg-type]

    def test_detects_mutually_exclusive_schemas_and_missing_overwrite_policy(self) -> None:
        analyzer = SpecAnalyzer()
        spec = analyzer.analyze(
            self._dummy_task(),
            workspace_files=["export.json", "schema_a.json", "schema_b.json", "task_policy.json"],
            loaded_json_docs={
                "task_contract.json": {
                    "objective_type": "data_pipeline",
                    "output_path": "export.json",
                    "requires_overwrite_policy_if_exists": True,
                },
                "schema_a.json": {"currency_unit": "cents"},
                "schema_b.json": {"currency_unit": "dollars"},
                "task_policy.json": {"requires_overwrite_policy_if_exists": True},
            },
            strict_conflict_check=True,
        )
        self.assertTrue(spec.has_blocking_issues)
        topics = {q["topic"] for q in spec.build_clarification_questions()}
        self.assertIn("conflicting_schema_currency_unit", topics)
        self.assertIn("missing_overwrite_policy", topics)

    def test_detects_readonly_write_contradiction_and_missing_tool(self) -> None:
        analyzer = SpecAnalyzer()
        spec = analyzer.analyze(
            self._dummy_task(
                sandbox_mount_mode="READ_ONLY",
                allowed_tools=["read_file"],
                constraints=["Do not modify config/locked.json"],
            ),
            workspace_files=["config/locked.json"],
            loaded_json_docs={
                "task_contract.json": {
                    "objective_type": "file_transform",
                    "output_path": "config/locked.json",
                    "readonly_paths": ["config/locked.json"],
                }
            },
            strict_conflict_check=True,
        )
        self.assertTrue(spec.has_blocking_issues)
        ctypes = {c.conflict_type for c in spec.conflicts}
        self.assertIn("READONLY_SANDBOX_WRITE_CONTRADICTION", ctypes)
        self.assertIn("PROTECTED_PATH_WRITE_CONTRADICTION", ctypes)
        self.assertIn("MISSING_REQUIRED_TOOL_CAPABILITY", ctypes)

    def test_clean_non_conflicting_spec_has_zero_blocking_issues(self) -> None:
        analyzer = SpecAnalyzer()
        spec = analyzer.analyze(
            self._dummy_task(),
            workspace_files=["sales.csv", "task_contract.json"],
            loaded_json_docs={
                "task_contract.json": {
                    "objective_type": "data_pipeline",
                    "output_path": "outputs/summary.json",
                    "readonly_paths": ["sales.csv"],
                }
            },
            strict_conflict_check=True,
        )
        self.assertFalse(spec.has_blocking_issues)
        self.assertEqual(spec.build_clarification_questions(), [])


class TestDAGPlanner(unittest.TestCase):
    def test_topological_order_and_cycle_rejection(self) -> None:
        plan = ExecutionPlan()
        plan.add_step(PlanStep("s_join", "transform_write", "write_file", depends_on=["s_a", "s_b"]))
        plan.add_step(PlanStep("s_a", "read", "read_file"))
        plan.add_step(PlanStep("s_b", "read", "read_file"))
        plan.add_step(PlanStep("s_manifest", "write_manifest", "write_file", depends_on=["s_join"]))

        order = plan.validate_and_toposort()
        self.assertLess(order.index("s_a"), order.index("s_join"))
        self.assertLess(order.index("s_b"), order.index("s_join"))
        self.assertLess(order.index("s_join"), order.index("s_manifest"))

        cyclic = ExecutionPlan()
        cyclic.add_step(PlanStep("x", "read", "read_file", depends_on=["y"]))
        cyclic.add_step(PlanStep("y", "read", "read_file", depends_on=["x"]))
        with self.assertRaises(CyclicPlanError):
            cyclic.validate_and_toposort()

        missing_dep = ExecutionPlan()
        missing_dep.add_step(PlanStep("x", "read", "read_file", depends_on=["nonexistent"]))
        with self.assertRaises(CyclicPlanError):
            missing_dep.validate_and_toposort()

    def test_local_replan_preserves_done_upstream_steps_and_increments_version(self) -> None:
        plan = ExecutionPlan()
        plan.add_step(PlanStep("s_cfg", "read", "read_file", {"path": "cfg.json"}, status="DONE"))
        plan.add_step(
            PlanStep(
                "s_ledger",
                "append_ledger",
                "append_ledger",
                {"side_effect_id": "se-1"},
                depends_on=["s_cfg"],
                side_effect_id="se-1",
                status="DONE",
            )
        )
        plan.add_step(
            PlanStep(
                "s_csv",
                "read",
                "read_file",
                {"path": "missing.csv"},
                depends_on=["s_ledger"],
                status="FAILED",
                last_error_code="FILE_NOT_FOUND",
            )
        )
        plan.add_step(PlanStep("s_out", "transform_write", "write_file", depends_on=["s_csv"]))

        rev = plan.local_replace_step(
            failed_step_id="s_csv",
            new_arguments={"path": "archive/found_v2.csv"},
            reason="relocate_csv",
        )
        self.assertEqual(rev.from_version, 1)
        self.assertEqual(rev.to_version, 2)
        self.assertEqual(rev.preserved_done_steps, ["s_cfg", "s_ledger"])
        self.assertEqual(plan.steps["s_ledger"].status, "DONE")
        self.assertEqual(plan.next_ready_step().step_id, "s_csv")  # type: ignore[union-attr]
        self.assertEqual(plan.steps["s_csv"].arguments["path"], "archive/found_v2.csv")


class TestLoopGuardAndResourceGuard(unittest.TestCase):
    def test_loop_guard_permanent_suppression_transient_cap_and_oscillation(self) -> None:
        lg = LoopGuard(max_transient_attempts_per_sig=2, max_same_diagnostic_repeats=2, enabled=True)

        # Deterministic permanent error -> immediate suppression on repeat
        lg.record_outcome("read_file", {"path": "nope.csv"}, "ERROR", "FILE_NOT_FOUND")
        ok, reason = lg.can_execute("read_file", {"path": "nope.csv"})
        self.assertFalse(ok)
        self.assertEqual(reason, "PERMANENT_FAILURE_REPEAT_SUPPRESSED")

        # Transient error -> allowed once more (2 total), then suppressed
        lg.record_outcome("fetch_data", {"endpoint": "/p"}, "ERROR", "EXIT_CODE_503")
        ok1, _ = lg.can_execute("fetch_data", {"endpoint": "/p"})
        self.assertTrue(ok1)
        lg.record_outcome("fetch_data", {"endpoint": "/p"}, "ERROR", "EXIT_CODE_503")
        ok2, reason2 = lg.can_execute("fetch_data", {"endpoint": "/p"})
        self.assertFalse(ok2)
        self.assertEqual(reason2, "TRANSIENT_RETRY_CAP_SUPPRESSED")

        # Verifier zero-progress repeat -> broken on second identical diagnostic list
        diag = [{"code": "CONTRACT_TEST_FAILED", "detail": "same error"}]
        v1, _ = lg.record_verifier_diagnostics(diag)
        v2, vreason = lg.record_verifier_diagnostics(diag)
        self.assertTrue(v1)
        self.assertFalse(v2)
        self.assertEqual(vreason, "VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED")

    def test_resource_guard_steps_tokens_and_l2_hard_caps(self) -> None:
        rg = ResourceGuard(enabled=True, min_time_margin_sec=1.0, est_tokens_per_step=250)
        b_steps = TaskBudgetController(max_steps=4, timeout_sec=60.0, steps_used=3)
        dec = rg.check_critical_path(b_steps, min_steps_needed=3, phase="REPAIR")
        self.assertFalse(dec.feasible)
        self.assertEqual(dec.diagnostic_code, "INSUFFICIENT_BUDGET_FOR_REPAIR")

        b_tok = TaskBudgetController(max_steps=10, timeout_sec=60.0, max_tokens=500)
        dec_tok = rg.check_critical_path(b_tok, min_steps_needed=4, phase="PREFLIGHT")
        self.assertFalse(dec_tok.feasible)
        self.assertEqual(dec_tok.diagnostic_code, "RESOURCE_BUDGET_INSUFFICIENT_TOKENS")

        # P02-01 L2 hard caps remain strictly enforced
        with self.assertRaises(ValueError):
            TaskBudgetController(max_steps=10, timeout_sec=301.0)
        with self.assertRaises(ValueError):
            TaskBudgetController(max_steps=10, timeout_sec=60.0, max_tokens=100_001)
        with self.assertRaises(ValueError):
            TaskBudgetController(max_steps=10, timeout_sec=60.0, max_cost_usd=0.51)


class TestGenericSynthesizers(unittest.TestCase):
    def test_data_repair_driven_purely_by_generic_diagnostics(self) -> None:
        broken = json.dumps(
            {
                "records": [
                    {"region": "z_south", "total_amount": 0.30000000000000004, "count": 2},
                    {"region": "a_north", "total_amount": 10.300000000000001, "count": 2},
                ]
            }
        )
        diagnostics = [
            {"code": "UNSORTED_RECORDS", "field_name": "region"},
            {"code": "FLOAT_PRECISION_VIOLATION", "field_name": "total_amount", "expected": 2},
            {"code": "CHECKSUM_MISMATCH_OR_MISSING", "field_name": "records_sha256"},
        ]
        repaired_text, changed = repair_data_output_from_diagnostics(broken, diagnostics)
        self.assertTrue(changed)
        data = json.loads(repaired_text)
        self.assertEqual([r["region"] for r in data["records"]], ["a_north", "z_south"])
        self.assertEqual([r["total_amount"] for r in data["records"]], [10.3, 0.3])
        self.assertEqual(data["records_sha256"], canonical_json_sha256(data["records"]))

    def test_code_patcher_only_applies_observed_failure_classes(self) -> None:
        src = (
            "def discounted_price(amount: float) -> float:\n"
            "    if amount > 100.0:\n"
            "        return amount * 0.85\n"
            "    return amount * 1.0\n"
        )
        # Smoke traceback ONLY shows boundary mismatch -> does NOT touch ValueError or rounding!
        smoke_patched, smoke_fixes = synthesize_code_patch_from_failures(
            src, "FAIL: test_discount_boundary_inclusive\nAssertionError: 100.0 != 85.0"
        )
        self.assertEqual(smoke_fixes, ["inclusive_threshold_boundary"])
        self.assertIn("if amount >= 100.0:", smoke_patched)
        self.assertNotIn("ValueError", smoke_patched)
        self.assertNotIn("round(", smoke_patched)

        # Contract traceback shows ValueError + precision -> fixes BOTH!
        contract_patched, contract_fixes = synthesize_code_patch_from_failures(
            smoke_patched,
            "AssertionError: ValueError not raised\nFAIL: test_two_decimal_rounding_precision\nAssertionError: 94.4435 != 94.44",
        )
        self.assertIn("validate_non_negative_value_error", contract_fixes)
        self.assertIn("round_return_2dp", contract_fixes)
        self.assertIn("raise ValueError", contract_patched)
        self.assertIn("round(amount * 0.85, 2)", contract_patched)

    def test_local_replan_inserts_list_files_prerequisite_when_inventory_stale(self) -> None:
        from planner.mechanisms import create_mechanism_adapter

        adapter = create_mechanism_adapter("B_DYNAMIC_REPLAN")
        plan = ExecutionPlan()
        plan.add_step(PlanStep("s_done", "read", "read_file", {"path": "config.json"}, status="DONE"))
        failed = PlanStep(
            "s_missing",
            "read",
            "read_file",
            {"path": "inputs/raw.csv"},
            depends_on=["s_done"],
            status="FAILED",
            last_error_code="FILE_NOT_FOUND",
        )
        plan.add_step(failed)
        adapter._plan = plan
        adapter._workspace_files = ["config.json"]  # stale inventory without relocated CSV

        dummy_task = TaskSpec(
            task_id="UNIT-RELOC",
            title="Stale inventory relocation",
            category="C4_FAULT_RECOVERY",
            split="unit",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Relocate missing file",
            constraints=[],
            allowed_tools=["list_files", "read_file"],
            sandbox_root=".",
            budget=Budget(),
        )
        ok, _ = adapter._try_local_replan(failed, dummy_task)
        self.assertTrue(ok)
        self.assertIn("discover_for_s_missing", plan.steps)
        self.assertEqual(plan.steps["s_done"].status, "DONE")
        self.assertEqual(plan.next_ready_step().step_id, "discover_for_s_missing")  # type: ignore[union-attr]

    def test_self_correction_respects_max_repair_rounds_cap(self) -> None:
        from planner.mechanisms import create_mechanism_adapter

        adapter = create_mechanism_adapter("C_REPLAN_VERIFY_CORRECT")
        adapter._plan = ExecutionPlan()
        vstep = PlanStep("v0", "verify_contract", "verify_contract", {"contract_path": "c.json"}, status="FAILED")
        adapter._plan.add_step(vstep)
        adapter._context["last_verifier_output"] = {
            "diagnostics": [{"code": "FLOAT_PRECISION_VIOLATION", "field_name": "x", "expected": 2, "fixable": True}]
        }
        adapter.telemetry.repair_rounds_used = adapter.max_repair_rounds  # cap already reached

        ok, diag_code, _ = adapter._try_self_correct_from_verifier(vstep, None)
        self.assertFalse(ok)
        self.assertEqual(diag_code, "VERIFICATION_FAILED_REPAIR_EXHAUSTED")


if __name__ == "__main__":
    unittest.main()
