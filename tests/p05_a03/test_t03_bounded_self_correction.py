"""T03 BoundedSelfCorrectionContract tests (max<=2 rounds, transport-OK!=business-PASS, honest ABORT)."""

from __future__ import annotations

import hashlib
import json
import unittest

try:
    from ._a01_types_loader import ensure_a01_public_types_loaded
    from ._fixtures import MarkedLocalGatewayFixture, MockBudgetView
except ImportError:
    from _a01_types_loader import ensure_a01_public_types_loaded
    from _fixtures import MarkedLocalGatewayFixture, MockBudgetView

ensure_a01_public_types_loaded()

from omega_agent.contracts import Budget, RiskTier, TaskSpec, ToolOutcome  # noqa: E402
from omega_agent.planning import (  # noqa: E402
    BoundedSelfCorrectionEngine,
    ExecutionPlan,
    LoopGuard,
    PlanStep,
    canonical_json_sha256,
    create_planning_engine,
)


def _c1_task(max_steps: int = 12, max_retries: int = 3) -> TaskSpec:
    return TaskSpec(
        task_id="P05-A03-T03-DATA",
        title="Data Contract Repair",
        category="C1_FILE_DATA",
        split="dev_public",
        risk_tier=RiskTier.R1_LOCAL_WRITE,
        goal="Aggregate and pass contract",
        constraints=[],
        allowed_tools=["list_files", "read_file", "write_file", "verify_contract"],
        sandbox_root="/sandbox/t03",
        budget=Budget(max_steps=max_steps, timeout_sec=120, max_tokens=100_000, max_cost_usd=0.50, max_retries=max_retries),
    )


def _bound_verify_outcome(
    *,
    call_id: str,
    contract_path: str,
    status: str = "OK",
    verdict: str | None = "FAIL",
    exit_code: int = 1,
    diagnostics: list[dict[str, object]] | None = None,
) -> ToolOutcome:
    args_sha = canonical_json_sha256({"contract_path": contract_path})
    stdout = f"[CONTRACT exit_code={exit_code}] verdict={verdict}"
    out_sha = hashlib.sha256(stdout.encode("utf-8")).hexdigest()
    output: dict[str, object] = {
        "exit_code": exit_code,
        "raw_verifier_stdout": stdout,
        "raw_verifier_stderr": "",
        "diagnostics": diagnostics or [],
        "evidence_handle": {
            "call_id": call_id,
            "tool_name": "verify_contract",
            "canonical_args_sha256": args_sha,
            "output_sha256": out_sha,
            "sandbox_backend": "local_test_fixture_readonly_sandbox",
            "hidden_suite_isolated": True,
            "redaction_applied": True,
        },
    }
    if verdict is not None:
        output["verdict"] = verdict
    return ToolOutcome(
        call_id=call_id,
        tool_name="verify_contract",
        status=status,
        output=output,
        audit_event={
            "call_id": call_id,
            "tool_name": "verify_contract",
            "canonical_args_sha256": args_sha,
            "decision": "ALLOWED",
        },
    )


class TestT03BoundedSelfCorrection(unittest.TestCase):
    def test_max_repair_rounds_hard_cap_rejects_above_2(self) -> None:
        with self.assertRaises(ValueError):
            BoundedSelfCorrectionEngine(max_repair_rounds=3)
        with self.assertRaises(ValueError):
            BoundedSelfCorrectionEngine(max_repair_rounds=-1)
        with self.assertRaises(ValueError):
            BoundedSelfCorrectionEngine(max_repair_rounds=True)  # type: ignore[arg-type]

    def test_transport_ok_never_equals_business_pass(self) -> None:
        task = _c1_task()
        sc = BoundedSelfCorrectionEngine(max_repair_rounds=2)
        plan = ExecutionPlan()
        plan.add_step(PlanStep("verify_contract_initial", "verify_contract", "verify_contract", {"contract_path": "c.json"}))

        # ToolOutcome.status == "OK" with verdict == "FAIL" -> NEVER business_passed!
        out_fail = _bound_verify_outcome(
            call_id="vc_01",
            contract_path="c.json",
            status="OK",
            verdict="FAIL",
            exit_code=1,
            diagnostics=[{"code": "UNSORTED_RECORDS", "check_name": "sort", "detail": "unsorted", "fixable": False}],
        )
        parsed = sc.consume_verifier_feedback(
            task, out_fail, expected_call_id="vc_01", expected_args_sha256=canonical_json_sha256({"contract_path": "c.json"})
        )
        self.assertTrue(parsed.valid)
        self.assertFalse(parsed.business_passed)
        res = sc.plan_bounded_repair(
            plan, parsed, repair_rounds_used=0, budget_view=MockBudgetView(),
            failed_verify_step_id="verify_contract_initial", contract={"output_path": "out.json"},
            runtime_context={}, loop_state=LoopGuard(),
        )
        self.assertEqual(res.action, "ABORT_HONEST_FAILED")
        assert res.model_decision is not None
        self.assertEqual(res.model_decision.action, "ABORT")
        self.assertFalse(res.model_decision.claimed_success)
        self.assertEqual(res.diagnostic_code, "VERIFICATION_FAILED_UNFIXABLE")

        # ToolOutcome.status == "OK" with missing verdict -> fail-closed invalid contract, NEVER PASS!
        out_missing_v = _bound_verify_outcome(call_id="vc_02", contract_path="c.json", status="OK", verdict=None, exit_code=0)
        parsed_mv = sc.consume_verifier_feedback(
            task, out_missing_v, expected_call_id="vc_02", expected_args_sha256=canonical_json_sha256({"contract_path": "c.json"})
        )
        self.assertFalse(parsed_mv.valid)
        self.assertFalse(parsed_mv.business_passed)

        # ToolOutcome.status == "OK" with verdict == "UNKNOWN" -> fail-closed honest ABORT!
        out_unk = _bound_verify_outcome(call_id="vc_03", contract_path="c.json", status="OK", verdict="UNKNOWN", exit_code=2)
        parsed_unk = sc.consume_verifier_feedback(
            task, out_unk, expected_call_id="vc_03", expected_args_sha256=canonical_json_sha256({"contract_path": "c.json"})
        )
        self.assertTrue(parsed_unk.valid)
        self.assertFalse(parsed_unk.business_passed)
        res_unk = sc.plan_bounded_repair(
            plan, parsed_unk, repair_rounds_used=0, budget_view=MockBudgetView(),
            failed_verify_step_id="verify_contract_initial", contract={"output_path": "out.json"},
            runtime_context={}, loop_state=LoopGuard(),
        )
        self.assertEqual(res_unk.action, "ABORT_HONEST_FAILED")
        self.assertEqual(res_unk.diagnostic_code, "VERIFICATION_UNKNOWN_FAIL_CLOSED")

    def test_bounded_2_rounds_exhaustion_and_budget_cutoff(self) -> None:
        task = _c1_task()
        sc = BoundedSelfCorrectionEngine(max_repair_rounds=2)
        plan = ExecutionPlan()
        plan.add_step(PlanStep("verify_contract_initial", "verify_contract", "verify_contract", {"contract_path": "c.json"}))
        lg = LoopGuard()
        args_sha = canonical_json_sha256({"contract_path": "c.json"})

        # Round 2 already used -> immediately halts with VERIFICATION_FAILED_REPAIR_EXHAUSTED
        out_fail = _bound_verify_outcome(
            call_id="vc_r2",
            contract_path="c.json",
            verdict="FAIL",
            diagnostics=[{"code": "UNSORTED_RECORDS", "check_name": "sort", "detail": "still unsorted", "field_name": "region", "fixable": True}],
        )
        parsed = sc.consume_verifier_feedback(task, out_fail, expected_call_id="vc_r2", expected_args_sha256=args_sha)
        res_cap = sc.plan_bounded_repair(
            plan, parsed, repair_rounds_used=2, budget_view=MockBudgetView(max_steps=12, steps_used=4),
            failed_verify_step_id="verify_contract_initial",
            contract={"objective_type": "data_pipeline", "output_path": "out.json", "verification_contract_path": "c.json"},
            runtime_context={"last_written_content": json.dumps({"records": [{"region": "b"}, {"region": "a"}]})},
            loop_state=lg,
        )
        self.assertEqual(res_cap.action, "ABORT_HONEST_FAILED")
        self.assertEqual(res_cap.diagnostic_code, "VERIFICATION_FAILED_REPAIR_EXHAUSTED")
        assert res_cap.model_decision is not None
        self.assertFalse(res_cap.model_decision.claimed_success)

        # Budget has only 2 steps left (< 3 needed for repair + verify + FINISH) -> honest INSUFFICIENT_BUDGET_FOR_REPAIR
        res_budget = sc.plan_bounded_repair(
            plan, parsed, repair_rounds_used=0, budget_view=MockBudgetView(max_steps=8, steps_used=6),
            failed_verify_step_id="verify_contract_initial",
            contract={"objective_type": "data_pipeline", "output_path": "out.json", "verification_contract_path": "c.json"},
            runtime_context={"last_written_content": json.dumps({"records": [{"region": "b"}, {"region": "a"}]})},
            loop_state=LoopGuard(),
        )
        self.assertEqual(res_budget.action, "ABORT_HONEST_FAILED")
        self.assertEqual(res_budget.diagnostic_code, "INSUFFICIENT_BUDGET_FOR_REPAIR")

    def test_end_to_end_1_round_data_self_correction_via_gateway_fixture(self) -> None:
        task = _c1_task(max_steps=14)
        contract_doc = {
            "objective_type": "data_pipeline",
            "pipeline_mode": "csv_aggregate",
            "input_files": {"primary_csv": "data/sales.csv"},
            "output_path": "out/summary.json",
            "verification_contract_path": "contracts/output_contract.json",
            "apply_secondary_formatting_in_initial_pass": False,
            "checksum_field": "records_sha256",
        }
        csv_data = "region,amount\nwest,10.126\neast,5.554\n"

        def local_contract_checker(ws: dict[str, str], _args: dict[str, object]) -> dict[str, object]:
            data = json.loads(ws["out/summary.json"])
            recs = data["records"]
            diags: list[dict[str, object]] = []
            if [r["region"] for r in recs] != sorted(r["region"] for r in recs):
                diags.append({"code": "UNSORTED_RECORDS", "check_name": "sort", "detail": "Sort by region", "field_name": "region", "fixable": True})
            if any(round(r["total_amount"], 2) != r["total_amount"] for r in recs):
                diags.append({"code": "FLOAT_PRECISION_VIOLATION", "check_name": "precision", "detail": "Round to 2dp", "field_name": "total_amount", "expected": 2, "fixable": True})
            if data.get("records_sha256") != canonical_json_sha256(recs):
                diags.append({"code": "CHECKSUM_MISMATCH_OR_MISSING", "check_name": "checksum", "detail": "Fix sha", "field_name": "records_sha256", "fixable": True})
            passed = len(diags) == 0
            return {
                "verdict": "PASS" if passed else "FAIL",
                "exit_code": 0 if passed else 1,
                "raw_verifier_stdout": "[DATA_CONTRACT] PASS" if passed else "[DATA_CONTRACT] FAIL",
                "raw_verifier_stderr": "",
                "diagnostics": diags,
            }

        gw = MarkedLocalGatewayFixture(
            task=task,
            workspace_files={"task_contract.json": json.dumps(contract_doc), "data/sales.csv": csv_data},
            verify_handler=local_contract_checker,
        )
        engine = create_planning_engine("C_REPLAN_VERIFY_CORRECT")
        observations: list[dict[str, object]] = []
        terminal_decision = None
        for step in range(14):
            dec = engine.decide(task, observations, step, gw.budget)
            if dec.action != "TOOL_CALL":
                terminal_decision = dec
                break
            assert dec.tool_call is not None
            outcome = gw.execute(dec.tool_call, task.category)
            observations.append(outcome.__dict__)

        assert terminal_decision is not None
        self.assertEqual(terminal_decision.action, "FINISH")
        self.assertTrue(terminal_decision.claimed_success)
        self.assertEqual(engine.telemetry.repair_rounds_used, 1)
        self.assertEqual(engine.telemetry.verifier_checks_run, 2)
        self.assertEqual(engine.telemetry.verifier_failures_caught, 1)
        final_out = json.loads(gw.workspace["out/summary.json"])
        self.assertEqual([r["region"] for r in final_out["records"]], ["east", "west"])
        self.assertEqual(final_out["records"][0]["total_amount"], 5.55)
        self.assertEqual(final_out["records"][1]["total_amount"], 10.13)
        self.assertEqual(final_out["records_sha256"], canonical_json_sha256(final_out["records"]))


if __name__ == "__main__":
    unittest.main()
