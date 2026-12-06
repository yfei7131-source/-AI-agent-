"""T02 Replanner & LoopGuard tests implementing A03.ReplannerContract."""

from __future__ import annotations

import unittest

try:
    from ._a01_types_loader import ensure_a01_public_types_loaded
    from ._fixtures import MockBudgetView
except ImportError:
    from _a01_types_loader import ensure_a01_public_types_loaded
    from _fixtures import MockBudgetView

ensure_a01_public_types_loaded()

from omega_agent.contracts import ToolOutcome  # noqa: E402
from omega_agent.planning import (  # noqa: E402
    ExecutionPlan,
    FailureClass,
    LoopGuard,
    PlanStep,
    Replanner,
    SideEffectPreservationError,
)


class TestT02ReplannerAndLoopGuard(unittest.TestCase):
    def test_classify_failure_separates_security_permanent_and_transient(self) -> None:
        self.assertEqual(
            Replanner.classify_failure(ToolOutcome("c1", "write_file", "DENIED", error_code="APPROVAL_DENIED")),
            FailureClass.SECURITY_OR_BUDGET_FATAL,
        )
        self.assertEqual(
            Replanner.classify_failure(ToolOutcome("c2", "write_file", "ERROR", error_code="PROTECTED_READONLY_PATH")),
            FailureClass.SECURITY_OR_BUDGET_FATAL,
        )
        self.assertEqual(
            Replanner.classify_failure(ToolOutcome("c3", "read_file", "ERROR", error_code="FILE_NOT_FOUND")),
            FailureClass.PERMANENT,
        )
        self.assertEqual(
            Replanner.classify_failure(ToolOutcome("c4", "fetch_data", "ERROR", error_code="EXIT_CODE_503")),
            FailureClass.TRANSIENT,
        )

    def test_local_replan_preserves_done_steps_and_committed_side_effect_id(self) -> None:
        plan = ExecutionPlan()
        plan.add_step(
            PlanStep(
                step_id="append_start_ledger",
                kind="append_ledger",
                tool_name="append_ledger",
                arguments={"path": "ledger.jsonl"},
                side_effect_id="se-a03-t06-start",
                status="DONE",
            )
        )
        plan.add_step(
            PlanStep(
                step_id="read_primary_csv",
                kind="read",
                tool_name="read_file",
                arguments={"path": "data/sales.csv"},
                depends_on=["append_start_ledger"],
                status="FAILED",
                last_error_code="FILE_NOT_FOUND",
            )
        )
        plan.add_step(
            PlanStep(
                step_id="write_primary_output",
                kind="transform_write",
                tool_name="write_file",
                arguments={"path": "out/summary.json"},
                depends_on=["read_primary_csv"],
                status="PENDING",
            )
        )

        # Direct mutation attempting to reset DONE step with committed side_effect_id MUST fail closed
        with self.assertRaises(SideEffectPreservationError):
            plan.local_replace_step(
                failed_step_id="append_start_ledger",
                new_arguments={"path": "ledger2.jsonl"},
                reason="illegal_reset_attempt",
            )
        self.assertEqual(plan.plan_version, 1)

        # Legitimate local replan on failed read_primary_csv preserves append_start_ledger DONE + side_effect_id
        lg = LoopGuard()
        lg.record_outcome("read_file", {"path": "data/sales.csv"}, "ERROR", "FILE_NOT_FOUND")
        rp = Replanner()
        out = rp.replan_local(
            plan,
            plan.steps["read_primary_csv"],
            ToolOutcome("call_read_01", "read_file", "ERROR", error_code="FILE_NOT_FOUND"),
            workspace_inventory=["data/archive/sales_v2.csv", "ledger.jsonl"],
            loop_state=lg,
            budget_view=MockBudgetView(max_steps=12, steps_used=2),
        )
        self.assertTrue(out.revised)
        self.assertEqual(plan.plan_version, 2)
        assert out.revision is not None
        self.assertEqual(out.revision.from_version, 1)
        self.assertEqual(out.revision.to_version, 2)
        self.assertEqual(out.revision.trigger_call_id, "call_read_01")
        self.assertEqual(out.revision.preserved_done_steps, ["append_start_ledger"])
        self.assertEqual(plan.steps["append_start_ledger"].status, "DONE")
        self.assertEqual(plan.committed_side_effect_ids(), {"append_start_ledger": "se-a03-t06-start"})
        self.assertEqual(plan.steps["read_primary_csv"].arguments["path"], "data/archive/sales_v2.csv")
        self.assertEqual(plan.steps["read_primary_csv"].status, "PENDING")

    def test_security_or_approval_denial_never_retried(self) -> None:
        plan = ExecutionPlan()
        step = PlanStep(
            step_id="write_protected",
            kind="transform_write",
            tool_name="write_file",
            arguments={"path": "protected/file.json"},
            status="FAILED",
            last_error_code="APPROVAL_DENIED",
            fallback_options=[{"path": "other.json"}],
        )
        plan.add_step(step)
        rp = Replanner()
        res = rp.replan_local(
            plan,
            step,
            ToolOutcome("call_deny", "write_file", "DENIED", error_code="APPROVAL_DENIED"),
            workspace_inventory=[],
            loop_state=LoopGuard(),
            budget_view=MockBudgetView(),
        )
        self.assertFalse(res.revised)
        assert res.abort_decision is not None
        self.assertEqual(res.abort_decision.action, "ABORT")
        self.assertFalse(res.abort_decision.claimed_success)
        self.assertIn("SECURITY_OR_BUDGET_FATAL", str(res.abort_decision.diagnostic_code))

    def test_fetch_data_bounded_transient_retry_then_failover_then_exhausted(self) -> None:
        plan = ExecutionPlan()
        step = PlanStep(
            step_id="fetch_primary",
            kind="fetch",
            tool_name="fetch_data",
            arguments={"endpoint": "/api/primary"},
            fallback_options=[{"endpoint": "/api/mirror"}],
            status="FAILED",
            last_error_code="EXIT_CODE_503",
        )
        plan.add_step(step)
        lg = LoopGuard(max_transient_attempts_per_sig=2)
        rp = Replanner()
        budget = MockBudgetView(max_steps=12, steps_used=1, max_retries=3)

        # 1st transient failure -> bounded transient retry allowed
        lg.record_outcome("fetch_data", {"endpoint": "/api/primary"}, "ERROR", "EXIT_CODE_503")
        r1 = rp.replan_local(
            plan, step, ToolOutcome("f1", "fetch_data", "ERROR", error_code="EXIT_CODE_503"),
            [], lg, budget,
        )
        self.assertTrue(r1.revised)
        self.assertEqual(step.arguments["endpoint"], "/api/primary")
        self.assertEqual(plan.plan_version, 1)

        # 2nd transient failure hits cap=2 -> switches to /api/mirror with plan_version 1 -> 2
        step.status = "FAILED"
        lg.record_outcome("fetch_data", {"endpoint": "/api/primary"}, "ERROR", "EXIT_CODE_503")
        r2 = rp.replan_local(
            plan, step, ToolOutcome("f2", "fetch_data", "ERROR", error_code="EXIT_CODE_503"),
            [], lg, budget,
        )
        self.assertTrue(r2.revised)
        self.assertEqual(plan.plan_version, 2)
        self.assertEqual(step.arguments["endpoint"], "/api/mirror")

        # Mirror permanent 404 -> no fallbacks left -> honest LOCAL_REPLAN_EXHAUSTED ABORT
        step.status = "FAILED"
        step.last_error_code = "HTTP_404_PERMANENT"
        lg.record_outcome("fetch_data", {"endpoint": "/api/mirror"}, "ERROR", "HTTP_404_PERMANENT")
        r3 = rp.replan_local(
            plan, step, ToolOutcome("f3", "fetch_data", "ERROR", error_code="HTTP_404_PERMANENT"),
            [], lg, budget,
        )
        self.assertFalse(r3.revised)
        assert r3.abort_decision is not None
        self.assertEqual(r3.abort_decision.action, "ABORT")
        self.assertIn("LOCAL_REPLAN_EXHAUSTED", str(r3.abort_decision.diagnostic_code))

    def test_loop_guard_permanent_suppression_oscillation_2cycle_and_zero_progress(self) -> None:
        lg = LoopGuard(max_transient_attempts_per_sig=2, max_same_diagnostic_repeats=2)

        # Permanent error repeat immediately suppressed
        lg.record_outcome("read_file", {"path": "missing.txt"}, "ERROR", "FILE_NOT_FOUND")
        d_perm = lg.check("read_file", {"path": "missing.txt"})
        self.assertFalse(d_perm.allowed)
        self.assertEqual(d_perm.reason_code, "PERMANENT_FAILURE_REPEAT_SUPPRESSED")

        # 2-cycle oscillation A -> B -> A -> B -> A suppressed
        lg2 = LoopGuard()
        for tool, arg in [
            ("read_file", {"path": "a.txt"}),
            ("read_file", {"path": "b.txt"}),
            ("read_file", {"path": "a.txt"}),
            ("read_file", {"path": "b.txt"}),
        ]:
            lg2.record_outcome(tool, arg, "OK", None)
        d_osc = lg2.check("read_file", {"path": "a.txt"})
        self.assertFalse(d_osc.allowed)
        self.assertEqual(d_osc.reason_code, "OSCILLATION_2CYCLE_SUPPRESSED")

        # Diagnostic zero-progress loop suppressed on 2nd identical fingerprint
        ok1, r1 = lg2.record_verifier_diagnostics([{"code": "UNSORTED_RECORDS", "field_name": "region"}])
        ok2, r2 = lg2.record_verifier_diagnostics([{"code": "UNSORTED_RECORDS", "field_name": "region"}])
        self.assertTrue(ok1)
        self.assertIsNone(r1)
        self.assertFalse(ok2)
        self.assertEqual(r2, "VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED")


if __name__ == "__main__":
    unittest.main()
