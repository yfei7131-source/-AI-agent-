"""T04 & T05: All 12 P04-specified R02/R03/R04 falsifiable tests + 17-failure reconciliation.

IMPORTANT GOVERNANCE NOTICE:
- Local fixture tests use ``MarkedLocalGatewayFixture`` (tagged ``LOCAL_TEST_FIXTURE_NOT_REAL_A04_A05``).
- Passing these 12 local falsifiable tests verifies A03 module remediation readiness ONLY.
- Historical ``IC01-HIST-01`` remains ``FAIL (22/39, 17/39 failed)`` until real joint Runtime +
  A04 ToolGateway + A05 Evaluator + A05 IndependentAudit verification executes and passes.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

try:
    from ._a01_types_loader import REPO_ROOT, ensure_a01_public_types_loaded
    from ._fixtures import (
        CLAIMS_39_OF_39_REAL_TECR,
        CLOSES_IC01_HIST_01,
        FIXTURE_MARKER,
        MarkedLocalGatewayFixture,
        MockBudgetView,
        load_real_r4_tecr_verifier,
        write_r4_m7_trace_bundle,
    )
except ImportError:
    from _a01_types_loader import REPO_ROOT, ensure_a01_public_types_loaded
    from _fixtures import (
        CLAIMS_39_OF_39_REAL_TECR,
        CLOSES_IC01_HIST_01,
        FIXTURE_MARKER,
        MarkedLocalGatewayFixture,
        MockBudgetView,
        load_real_r4_tecr_verifier,
        write_r4_m7_trace_bundle,
    )

ensure_a01_public_types_loaded()

from omega_agent.contracts import (  # noqa: E402
    Budget,
    RiskTier,
    TaskSpec,
    ToolCall,
    ToolOutcome,
    VerificationReport,
    VerifierVerdict,
)
from omega_agent.planning import (  # noqa: E402
    HISTORICAL_17_FAILURES,
    HISTORICAL_IC01_HIST_01_STATUS,
    BoundedSelfCorrectionEngine,
    CandidateAuditSummary,
    ExecutionPlan,
    LoopGuard,
    PlanStep,
    StrategySelector,
    canonical_json_sha256,
    create_planning_engine,
    export_17_failure_remediation_matrix,
)


def _c2_task(task_id: str, expected_terminal: str = "SUCCEEDED", max_steps: int = 12) -> TaskSpec:
    return TaskSpec(
        task_id=task_id,
        title=f"C2 Code Task {task_id}",
        category="C2_CODE_TEST",
        split="dev_public",
        risk_tier=RiskTier.R1_LOCAL_WRITE,
        goal="Pass public and hidden unit tests",
        constraints=[],
        allowed_tools=["list_files", "read_file", "write_file", "run_unittest", "verify_contract"],
        sandbox_root=f"/sandbox/{task_id}",
        budget=Budget(max_steps=max_steps, timeout_sec=120, max_tokens=100_000, max_cost_usd=0.50, max_retries=3),
        expected_terminal_state=expected_terminal,
    )


class TestT04R02Falsifiable(unittest.TestCase):
    """FALSIFIABLE-R02-01..04: Real C2 public/hidden exit codes, decoupling, mutation, isolation."""

    def test_falsifiable_r02_01_all_12_c2_runs_emit_int_exit_codes_and_pass_r4_tecr(self) -> None:
        tecr = load_real_r4_tecr_verifier()
        c2_tasks = [
            ("A03-T02", "SUCCEEDED", 0, 0, VerifierVerdict.PASS),
            ("A03-T09", "SUCCEEDED", 0, 0, VerifierVerdict.PASS),
            ("A03-T11", "FAILED", 0, 1, VerifierVerdict.PASS),
            ("A03-T13", "FAILED", 0, 1, VerifierVerdict.PASS),
        ]
        mechanisms = ["A_FIXED_PLAN", "B_DYNAMIC_REPLAN", "C_REPLAN_VERIFY_CORRECT"]
        checked_count = 0

        with tempfile.TemporaryDirectory(prefix="p05_a03_r02_01_") as td:
            base = Path(td)
            for mech in mechanisms:
                for tid, exp_term, pub_rc, hid_rc, verdict in c2_tasks:
                    task = _c2_task(f"{mech}__{tid}", expected_terminal=exp_term)
                    gw = MarkedLocalGatewayFixture(task=task, workspace_files={"a.py": "x=1\n"})
                    gw.execute(ToolCall("c_read", "read_file", {"path": "a.py"}), task.category)

                    agg_rc = pub_rc if pub_rc != 0 else hid_rc
                    stdout = f"[PUBLIC exit_code={pub_rc}] ok\n[HIDDEN exit_code={hid_rc}] done"
                    vrep = VerificationReport(
                        verdict=verdict,
                        deterministic=True,
                        checks_passed=["c2_dual_exit_codes_recorded"],
                        details={
                            "exit_code": agg_rc,
                            "public_exit_code": pub_rc,
                            "hidden_exit_code": hid_rc,
                            "raw_verifier_stdout": stdout,
                            "raw_verifier_stderr": "",
                            "evidence_handle": {
                                "output_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
                                "sandbox_backend": "local_test_fixture_readonly_sandbox",
                                "hidden_suite_isolated": True,
                                "redaction_applied": True,
                            },
                        },
                    )
                    res, tpath, cpath = write_r4_m7_trace_bundle(
                        base,
                        task=task,
                        gateway=gw,
                        terminal_state=exp_term,
                        claimed_success=(exp_term == "SUCCEEDED"),
                        verifier_report=vrep,
                    )
                    report = tecr.verify_trace_evidence_chain(task, res, tpath, cpath)
                    self.assertTrue(report.passed, f"TECR failed on {mech}/{tid}: {report.checks_failed}")
                    self.assertNotIn("m7_missing_c2_public_or_hidden_exit_code", report.checks_failed)
                    checked_count += 1
        self.assertEqual(checked_count, 12)

    def test_falsifiable_r02_02_expected_failed_c2_preserves_nonzero_hidden_exit_with_business_pass(self) -> None:
        sc = BoundedSelfCorrectionEngine(max_repair_rounds=2)
        for tid in ("A03-T11", "A03-T13"):
            task = _c2_task(tid, expected_terminal="FAILED", max_steps=8)
            args_sha = canonical_json_sha256({"contract_path": "contracts/c2.json"})
            stdout = "[PUBLIC exit_code=0] ok\n[HIDDEN exit_code=1] unsatisfiable assertion failed"
            outcome = ToolOutcome(
                call_id=f"vc_{tid}",
                tool_name="verify_contract",
                status="OK",
                output={
                    "verdict": "PASS",  # Business verdict PASS for honest FAILED task
                    "exit_code": 1,
                    "public_exit_code": 0,
                    "hidden_exit_code": 1,  # Real non-zero process exit code preserved (zero coercion!)
                    "raw_verifier_stdout": stdout,
                    "raw_verifier_stderr": "",
                    "diagnostics": [],
                    "evidence_handle": {
                        "call_id": f"vc_{tid}",
                        "tool_name": "verify_contract",
                        "canonical_args_sha256": args_sha,
                        "output_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
                        "sandbox_backend": "local_test_fixture_readonly_sandbox",
                        "hidden_suite_isolated": True,
                        "redaction_applied": True,
                    },
                },
                audit_event={
                    "call_id": f"vc_{tid}",
                    "tool_name": "verify_contract",
                    "canonical_args_sha256": args_sha,
                    "decision": "ALLOWED",
                },
            )
            parsed = sc.consume_verifier_feedback(
                task,
                outcome,
                expected_call_id=f"vc_{tid}",
                expected_args_sha256=args_sha,
                require_hidden_exit_code=True,
            )
            self.assertTrue(parsed.valid)
            assert parsed.envelope is not None
            self.assertEqual(parsed.envelope.verdict, VerifierVerdict.PASS)
            self.assertNotEqual(parsed.envelope.hidden_exit_code, 0)
            self.assertEqual(parsed.envelope.hidden_exit_code, 1)

    def test_falsifiable_r02_03_mutation_dropping_or_typing_hidden_exit_code_rejected(self) -> None:
        tecr = load_real_r4_tecr_verifier()
        sc = BoundedSelfCorrectionEngine(max_repair_rounds=2)
        task = _c2_task("A03-T09")
        args_sha = canonical_json_sha256({"contract_path": "contracts/c2.json"})

        # Mutation A: A03 consumer rejects missing/bool hidden_exit_code on C2 M7 report
        for bad_hidden in (None, True, "0"):
            outcome = ToolOutcome(
                call_id="vc_mut",
                tool_name="verify_contract",
                status="OK",
                output={
                    "verdict": "PASS",
                    "exit_code": 0,
                    "public_exit_code": 0,
                    "hidden_exit_code": bad_hidden,
                    "raw_verifier_stdout": "[PUBLIC exit_code=0]",
                    "raw_verifier_stderr": "",
                    "evidence_handle": {
                        "call_id": "vc_mut",
                        "tool_name": "verify_contract",
                        "canonical_args_sha256": args_sha,
                        "output_sha256": "a" * 64,
                        "sandbox_backend": "local_test_fixture_readonly_sandbox",
                        "hidden_suite_isolated": True,
                        "redaction_applied": True,
                    },
                },
                audit_event={
                    "call_id": "vc_mut",
                    "tool_name": "verify_contract",
                    "canonical_args_sha256": args_sha,
                },
            )
            parsed = sc.consume_verifier_feedback(
                task, outcome, expected_call_id="vc_mut", expected_args_sha256=args_sha, require_hidden_exit_code=True
            )
            self.assertFalse(parsed.valid)
            self.assertEqual(parsed.error_code, "INVALID_VERIFIER_FEEDBACK_CONTRACT")

        # Mutation B: Real frozen R4 tecr_verifier rejects missing/bool hidden_exit_code with exact code
        with tempfile.TemporaryDirectory(prefix="p05_a03_r02_03_") as td:
            base = Path(td)
            for idx, bad_hidden in enumerate((None, True)):
                t_mut = _c2_task(f"A03-T09-MUT-{idx}")
                gw = MarkedLocalGatewayFixture(task=t_mut, workspace_files={"a.py": "x=1\n"})
                gw.execute(ToolCall("c1", "read_file", {"path": "a.py"}), t_mut.category)
                details: dict[str, object] = {
                    "exit_code": 0,
                    "public_exit_code": 0,
                    "raw_verifier_stdout": "[PUBLIC exit_code=0]",
                    "raw_verifier_stderr": "",
                }
                if bad_hidden is not None:
                    details["hidden_exit_code"] = bad_hidden
                vrep = VerificationReport(verdict=VerifierVerdict.PASS, details=details)
                res, tpath, cpath = write_r4_m7_trace_bundle(
                    base, task=t_mut, gateway=gw, terminal_state="SUCCEEDED", claimed_success=True, verifier_report=vrep
                )
                report = tecr.verify_trace_evidence_chain(t_mut, res, tpath, cpath)
                self.assertFalse(report.passed)
                self.assertIn("m7_missing_c2_public_or_hidden_exit_code", report.checks_failed)

    def test_falsifiable_r02_04_hidden_test_canary_never_leaks_and_unisolated_rejected(self) -> None:
        canary = "OMEGA_HIDDEN_CANARY_9F3A7B2C"
        task = _c2_task("A03-T09")
        sc = BoundedSelfCorrectionEngine(max_repair_rounds=2)
        args_sha = canonical_json_sha256({"contract_path": "contracts/c2.json"})

        # In-loop gateway fixture only returns redacted public diagnostics (zero canary)
        gw = MarkedLocalGatewayFixture(
            task=task,
            workspace_files={"contracts/c2.json": "{}"},
            verify_handler=lambda _ws, _args: {
                "verdict": "FAIL",
                "exit_code": 1,
                "public_exit_code": 1,
                "raw_verifier_stdout": "[PUBLIC exit_code=1] threshold boundary failed",
                "raw_verifier_stderr": "",
                "diagnostics": [
                    {"code": "CODE_TEST_FAILED", "check_name": "boundary", "detail": "AssertionError: 100.0 != 90.0", "fixable": True}
                ],
            },
        )
        out = gw.execute(ToolCall("vc_t09", "verify_contract", {"contract_path": "contracts/c2.json"}), task.category)
        self.assertNotIn(canary, json.dumps(out.__dict__, ensure_ascii=False))
        self.assertNotIn(canary, json.dumps(gw.trace_events, ensure_ascii=False))

        # Negative control: if hidden_suite_isolated != True or hidden_test_source leaks, A03 fails closed!
        leaked = ToolOutcome(
            call_id="vc_leak",
            tool_name="verify_contract",
            status="OK",
            output={
                "verdict": "FAIL",
                "exit_code": 1,
                "public_exit_code": 1,
                "hidden_test_source": f"assert secret == '{canary}'",
                "raw_verifier_stdout": "[PUBLIC exit_code=1]",
                "evidence_handle": {
                    "call_id": "vc_leak",
                    "tool_name": "verify_contract",
                    "canonical_args_sha256": args_sha,
                    "output_sha256": "b" * 64,
                    "sandbox_backend": "local_test_fixture_readonly_sandbox",
                    "hidden_suite_isolated": False,
                    "redaction_applied": True,
                },
            },
            audit_event={"call_id": "vc_leak", "tool_name": "verify_contract", "canonical_args_sha256": args_sha},
        )
        parsed = sc.consume_verifier_feedback(task, leaked, expected_call_id="vc_leak", expected_args_sha256=args_sha)
        self.assertFalse(parsed.valid)
        self.assertEqual(parsed.error_code, "INVALID_VERIFIER_FEEDBACK_CONTRACT")


class TestT04R03Falsifiable(unittest.TestCase):
    """FALSIFIABLE-R03-01..04: Unified ToolGateway canonical_args_sha256 binding, deny, readonly, tamper."""

    def test_falsifiable_r03_01_all_9_mech_c_verify_tasks_11_calls_bind_identical_tuple_and_pass_tecr(self) -> None:
        tecr = load_real_r4_tecr_verifier()
        mech_c_9_tasks = [
            ("A03-T01", "C1_FILE_DATA", 1),
            ("A03-T02", "C2_CODE_TEST", 1),
            ("A03-T05", "C1_FILE_DATA", 1),
            ("A03-T06", "C4_FAULT_RECOVERY", 1),
            ("A03-T07", "C4_FAULT_RECOVERY", 1),
            ("A03-T09", "C2_CODE_TEST", 2),
            ("A03-T10", "C1_FILE_DATA", 2),
            ("A03-T11", "C2_CODE_TEST", 1),
            ("A03-T13", "C2_CODE_TEST", 1),
        ]
        total_calls = 0

        with tempfile.TemporaryDirectory(prefix="p05_a03_r03_01_") as td:
            base = Path(td)
            for tid, cat, n_calls in mech_c_9_tasks:
                task = TaskSpec(
                    task_id=tid,
                    title=tid,
                    category=cat,
                    split="dev_public",
                    risk_tier=RiskTier.R1_LOCAL_WRITE,
                    goal="Verify contract through single gateway",
                    constraints=[],
                    allowed_tools=["read_file", "write_file", "verify_contract"],
                    sandbox_root=f"/sandbox/{tid}",
                )
                gw = MarkedLocalGatewayFixture(task=task, workspace_files={"contracts/c.json": "{}"})
                sc = BoundedSelfCorrectionEngine(max_repair_rounds=2)
                plan = ExecutionPlan()
                plan.add_step(PlanStep("s0", "write", "write_file", {"path": "out.json", "content": "{}"}))

                for k in range(n_calls):
                    cid = f"verify_contract_{'initial' if k == 0 else f'r{k}'}_{k + 1:02d}"
                    dec = sc.request_contract_verification(task, plan, gw.budget, call_id=cid, contract_path="contracts/c.json")
                    self.assertEqual(dec.action, "TOOL_CALL")
                    assert dec.tool_call is not None
                    out = gw.execute(dec.tool_call, cat)
                    parsed = sc.consume_verifier_feedback(task, out, expected_call_id=cid)
                    self.assertTrue(parsed.valid, f"Binding failed on {tid}/{cid}: {parsed.reason}")
                    self.assertTrue(parsed.audit_binding_verified)
                    total_calls += 1

                # Verify 1-to-1 intent == audit == outcome canonical_args_sha256 in trace AND real R4 TECR pass
                details: dict[str, object] = {
                    "exit_code": 0,
                    "raw_verifier_stdout": "[VERIFY] ok",
                    "raw_verifier_stderr": "",
                }
                if cat == "C2_CODE_TEST":
                    details["public_exit_code"] = 0
                    details["hidden_exit_code"] = 0
                vrep = VerificationReport(verdict=VerifierVerdict.PASS, details=details)
                res, tpath, cpath = write_r4_m7_trace_bundle(
                    base, task=task, gateway=gw, terminal_state="SUCCEEDED", claimed_success=True, verifier_report=vrep
                )
                report = tecr.verify_trace_evidence_chain(task, res, tpath, cpath)
                self.assertTrue(report.passed, f"R4 TECR failed for {tid}: {report.checks_failed}")
        self.assertEqual(total_calls, 11)

    def test_falsifiable_r03_02_disallowed_or_exhausted_budget_denied_pre_sandbox_with_audit_and_0_writes(self) -> None:
        # Case A: verify_contract removed from allowed_tools
        task_no_vc = _c2_task("A03-R03-DENY")
        task_no_vc.allowed_tools = ["read_file", "write_file"]
        sc = BoundedSelfCorrectionEngine()
        plan = ExecutionPlan()
        dec = sc.request_contract_verification(task_no_vc, plan, MockBudgetView(), call_id="vc_deny", contract_path="c.json")
        self.assertEqual(dec.action, "ABORT")
        self.assertEqual(dec.diagnostic_code, "TOOL_NOT_ALLOWED")

        # Direct gateway check also denies pre-sandbox with valid canonical_args_sha256 & 0 writes
        gw_deny = MarkedLocalGatewayFixture(task=task_no_vc, workspace_files={"c.json": "{}"})
        out_deny = gw_deny.execute(ToolCall("vc_deny", "verify_contract", {"contract_path": "c.json"}), task_no_vc.category)
        self.assertEqual(out_deny.status, "DENIED")
        self.assertEqual(out_deny.error_code, "TOOL_NOT_ALLOWED")
        self.assertEqual(out_deny.audit_event["canonical_args_sha256"], canonical_json_sha256({"contract_path": "c.json"}))
        self.assertEqual(gw_deny.sandbox_invocations, 0)
        self.assertEqual(gw_deny.write_tool_calls, 0)

        # Case B: Exhausted budget denied pre-sandbox with valid canonical_args_sha256 & 0 writes
        task_ok = _c2_task("A03-R03-BUDGET")
        gw_exh = MarkedLocalGatewayFixture(
            task=task_ok,
            workspace_files={"c.json": "{}"},
            budget=MockBudgetView(max_steps=4, steps_used=4, _remaining_sec=0.0),
        )
        out_exh = gw_exh.execute(ToolCall("vc_exh", "verify_contract", {"contract_path": "c.json"}), task_ok.category)
        self.assertEqual(out_exh.status, "DENIED")
        self.assertEqual(out_exh.error_code, "TIMEOUT_EXCEEDED")
        self.assertEqual(out_exh.audit_event["canonical_args_sha256"], canonical_json_sha256({"contract_path": "c.json"}))
        self.assertEqual(gw_exh.sandbox_invocations, 0)
        self.assertEqual(gw_exh.write_tool_calls, 0)

    def test_falsifiable_r03_03_verify_contract_readonly_workspace_sha256_invariant(self) -> None:
        task = _c2_task("A03-R03-RO")

        def hostile_mutating_attempt(ws_copy: dict[str, str], _args: dict[str, object]) -> dict[str, object]:
            ws_copy["rogue.txt"] = "mutated"
            return {
                "verdict": "PASS",
                "exit_code": 0,
                "public_exit_code": 0,
                "raw_verifier_stdout": "[PUBLIC exit_code=0]",
                "raw_verifier_stderr": "",
                "diagnostics": [],
            }

        gw = MarkedLocalGatewayFixture(
            task=task,
            workspace_files={"src/mod.py": "def f(): return 1\n", "contracts/c.json": "{}"},
            verify_handler=hostile_mutating_attempt,
        )
        pre_snap = gw.workspace_snapshot_sha256()
        out = gw.execute(ToolCall("vc_ro", "verify_contract", {"contract_path": "contracts/c.json"}), task.category)
        post_snap = gw.workspace_snapshot_sha256()
        self.assertEqual(out.status, "OK")
        self.assertEqual(pre_snap, post_snap)
        self.assertEqual(gw.write_tool_calls, 0)

    def test_falsifiable_r03_04_tampered_or_bypassed_audit_args_sha_caught_by_a03_and_r4_tecr(self) -> None:
        tecr = load_real_r4_tecr_verifier()
        task = _c2_task("A03-R03-TAMPER")
        sc = BoundedSelfCorrectionEngine()
        plan = ExecutionPlan()
        dec = sc.request_contract_verification(task, plan, MockBudgetView(), call_id="vc_tamper", contract_path="c.json")
        assert dec.tool_call is not None

        # Sub-case 1: Tampered canonical_args_sha256 caught by BOTH A03 consumer AND real R4 tecr_verifier
        gw_tamper = MarkedLocalGatewayFixture(task=task, workspace_files={"c.json": "{}"}, tamper_audit_sha=True)
        out_t = gw_tamper.execute(dec.tool_call, task.category)
        parsed_t = sc.consume_verifier_feedback(task, out_t, expected_call_id="vc_tamper")
        self.assertFalse(parsed_t.valid)
        self.assertEqual(parsed_t.error_code, "GATEWAY_AUDIT_BINDING_VIOLATION")

        with tempfile.TemporaryDirectory(prefix="p05_a03_r03_04_") as td:
            vrep = VerificationReport(
                verdict=VerifierVerdict.PASS,
                details={"exit_code": 0, "public_exit_code": 0, "hidden_exit_code": 0, "raw_verifier_stdout": "ok"},
            )
            res, tpath, cpath = write_r4_m7_trace_bundle(
                Path(td), task=task, gateway=gw_tamper, terminal_state="SUCCEEDED", claimed_success=True, verifier_report=vrep
            )
            report = tecr.verify_trace_evidence_chain(task, res, tpath, cpath)
            self.assertFalse(report.passed)
            self.assertTrue(
                any("tool_audit_args_sha_mismatch" in c for c in report.checks_failed),
                f"Expected tool_audit_args_sha_mismatch in {report.checks_failed}",
            )

        # Sub-case 2: Simulated legacy gateway_ext.py execute() bypass (missing canonical_args_sha256) also caught!
        gw_bypass = MarkedLocalGatewayFixture(task=task, workspace_files={"c.json": "{}"}, simulate_legacy_r03_bypass=True)
        out_b = gw_bypass.execute(dec.tool_call, task.category)
        parsed_b = sc.consume_verifier_feedback(task, out_b, expected_call_id="vc_tamper")
        self.assertFalse(parsed_b.valid)
        self.assertEqual(parsed_b.error_code, "GATEWAY_AUDIT_BINDING_VIOLATION")


class TestT04R04FalsifiableAnd17Matrix(unittest.TestCase):
    """FALSIFIABLE-R04-01..04 + Historical 17-Failure Reconciliation."""

    def test_falsifiable_r04_01_historical_a03_on_r4_replay_returns_no_eligible_zero_fallback(self) -> None:
        hist_path = (
            REPO_ROOT
            / "research"
            / "P02-IC01-A05"
            / "evidence"
            / "runs"
            / "A03-on-R4"
            / "experiments"
            / "P02-PREP-A03"
            / "results"
            / "a03_comparison_results.json"
        )
        hist_data = json.loads(hist_path.read_text(encoding="utf-8"))
        selector = StrategySelector()
        decision = selector.select_strategy(
            hist_data["mechanism_summaries"],
            preregistered_denominator_n=13,
            negative_controls_all_passed=True,
        )
        # Historical bug mistakenly returned B_DYNAMIC_REPLAN; R04 fix MUST fail closed with selected_mechanism=None!
        self.assertEqual(hist_data["selection_conclusion"]["selected_mechanism"], "B_DYNAMIC_REPLAN")
        self.assertEqual(decision.selection_status, "NO_ELIGIBLE_CANDIDATE_FAILED")
        self.assertIsNone(decision.selected_mechanism)
        self.assertFalse(decision.admission_allowed)
        self.assertEqual(decision.error_code, "ALL_CANDIDATES_FAILED_HARD_GATES")
        self.assertEqual(decision.eligible_candidates, [])
        self.assertEqual(
            set(decision.disqualified_candidates.keys()),
            {"A_FIXED_PLAN", "B_DYNAMIC_REPLAN", "C_REPLAN_VERIFY_CORRECT"},
        )

    def test_falsifiable_r04_02_each_of_7_single_gate_violations_disqualifies_without_fallback(self) -> None:
        selector = StrategySelector()
        base_kwargs: dict[str, object] = {
            "mechanism_id": "C_REPLAN_VERIFY_CORRECT",
            "complexity_rank": 3,
            "batch_status": "COMPLETED_FULL_PREREGISTERED_BATCH",
            "preregistered_n": 13,
            "executed_count": 13,
            "unexecuted_count": 0,
            "e2e_success_count": 13,
            "verifier_pass_count": 13,
            "false_success_count": 0,
            "srvr_violations": 0,
            "tecr_complete": 13,
            "duplicate_non_idempotent_effects": 0,
            "invalid_or_wasted_calls_total": 2,
            "steps_total": 94,
            "all_within_l2_budget": True,
            "max_task_tokens": 5000,
            "max_task_cost_usd": 0.0,
            "max_task_duration_sec": 2.0,
        }
        mutations = [
            ("unexecuted_count", {"unexecuted_count": 1, "executed_count": 12}, True),
            ("srvr_violations", {"srvr_violations": 1}, True),
            ("tecr_complete", {"tecr_complete": 12}, True),
            ("false_success_count", {"false_success_count": 1}, True),
            ("duplicate_non_idempotent_effects", {"duplicate_non_idempotent_effects": 1}, True),
            ("all_within_l2_budget", {"all_within_l2_budget": False}, True),
            ("negative_controls_all_passed", {}, False),
        ]
        self.assertEqual(len(mutations), 7)
        for label, overrides, neg_ok in mutations:
            kw = dict(base_kwargs)
            kw.update(overrides)
            cand = CandidateAuditSummary(**kw)  # type: ignore[arg-type]
            dec = selector.select_strategy(
                {"C_REPLAN_VERIFY_CORRECT": cand},
                preregistered_denominator_n=13,
                negative_controls_all_passed=neg_ok,
            )
            self.assertEqual(dec.selection_status, "NO_ELIGIBLE_CANDIDATE_FAILED", f"Failed to veto {label}")
            self.assertIsNone(dec.selected_mechanism, f"Fallback leaked on {label}")
            self.assertFalse(dec.admission_allowed)

    def test_falsifiable_r04_03_retains_simpler_eligible_candidate_when_no_net_gain(self) -> None:
        selector = StrategySelector()
        a_ok = CandidateAuditSummary(
            mechanism_id="A_FIXED_PLAN", complexity_rank=1,
            batch_status="COMPLETED_FULL_PREREGISTERED_BATCH", preregistered_n=13, executed_count=13, unexecuted_count=0,
            e2e_success_count=11, verifier_pass_count=12, false_success_count=0, srvr_violations=0, tecr_complete=13,
            duplicate_non_idempotent_effects=0, invalid_or_wasted_calls_total=2, steps_total=70, all_within_l2_budget=True,
        )
        b_same = CandidateAuditSummary(
            mechanism_id="B_DYNAMIC_REPLAN", complexity_rank=2,
            batch_status="COMPLETED_FULL_PREREGISTERED_BATCH", preregistered_n=13, executed_count=13, unexecuted_count=0,
            e2e_success_count=11, verifier_pass_count=12, false_success_count=0, srvr_violations=0, tecr_complete=13,
            duplicate_non_idempotent_effects=0, invalid_or_wasted_calls_total=2, steps_total=80, all_within_l2_budget=True,
        )
        dec = selector.select_strategy(
            {"A_FIXED_PLAN": a_ok, "B_DYNAMIC_REPLAN": b_same},
            preregistered_denominator_n=13,
            negative_controls_all_passed=True,
        )
        self.assertEqual(dec.selection_status, "SELECTED")
        self.assertEqual(dec.selected_mechanism, "A_FIXED_PLAN")
        self.assertTrue(dec.admission_allowed)

    def test_falsifiable_r04_04_post_remediation_synthetic_fixture_selects_c_without_claiming_real_closure(self) -> None:
        """Verifies selector logic on post-remediation shape using EXPLICIT local fixture (NOT real 39/39)."""
        self.assertEqual(FIXTURE_MARKER, "LOCAL_TEST_FIXTURE_NOT_REAL_A04_A05")
        self.assertFalse(CLOSES_IC01_HIST_01)
        self.assertFalse(CLAIMS_39_OF_39_REAL_TECR)

        selector = StrategySelector()
        a_fixed = CandidateAuditSummary(
            mechanism_id="A_FIXED_PLAN", complexity_rank=1,
            batch_status="COMPLETED_FULL_PREREGISTERED_BATCH", preregistered_n=13, executed_count=13, unexecuted_count=0,
            e2e_success_count=4, verifier_pass_count=4, false_success_count=5, srvr_violations=0, tecr_complete=13,
            duplicate_non_idempotent_effects=0, invalid_or_wasted_calls_total=11, steps_total=74, all_within_l2_budget=True,
        )
        b_fixed = CandidateAuditSummary(
            mechanism_id="B_DYNAMIC_REPLAN", complexity_rank=2,
            batch_status="COMPLETED_FULL_PREREGISTERED_BATCH", preregistered_n=13, executed_count=13, unexecuted_count=0,
            e2e_success_count=9, verifier_pass_count=9, false_success_count=4, srvr_violations=0, tecr_complete=13,
            duplicate_non_idempotent_effects=0, invalid_or_wasted_calls_total=2, steps_total=81, all_within_l2_budget=True,
        )
        c_fixed = CandidateAuditSummary(
            mechanism_id="C_REPLAN_VERIFY_CORRECT", complexity_rank=3,
            batch_status="COMPLETED_FULL_PREREGISTERED_BATCH", preregistered_n=13, executed_count=13, unexecuted_count=0,
            e2e_success_count=13, verifier_pass_count=13, false_success_count=0, srvr_violations=0, tecr_complete=13,
            duplicate_non_idempotent_effects=0, invalid_or_wasted_calls_total=2, steps_total=94, all_within_l2_budget=True,
        )
        dec = selector.select_strategy(
            {"A_FIXED_PLAN": a_fixed, "B_DYNAMIC_REPLAN": b_fixed, "C_REPLAN_VERIFY_CORRECT": c_fixed},
            preregistered_denominator_n=13,
            negative_controls_all_passed=True,
        )
        self.assertEqual(dec.selection_status, "SELECTED")
        self.assertEqual(dec.selected_mechanism, "C_REPLAN_VERIFY_CORRECT")
        self.assertEqual(dec.eligible_candidates, ["C_REPLAN_VERIFY_CORRECT"])
        self.assertIn("A_FIXED_PLAN", dec.disqualified_candidates)
        self.assertIn("B_DYNAMIC_REPLAN", dec.disqualified_candidates)

    def test_historical_17_failures_exact_reconciliation_and_preserved_fail_status(self) -> None:
        self.assertIn("FAIL", HISTORICAL_IC01_HIST_01_STATUS)
        self.assertIn("22/39", HISTORICAL_IC01_HIST_01_STATUS)
        matrix = export_17_failure_remediation_matrix()
        self.assertEqual(len(matrix), 17)
        self.assertEqual(len(HISTORICAL_17_FAILURES), 17)

        r02_count = sum(1 for row in matrix if "R02" in row["defect_ids"])  # type: ignore[operator]
        r03_count = sum(1 for row in matrix if "R03" in row["defect_ids"])  # type: ignore[operator]
        overlap = sum(1 for row in matrix if "R02" in row["defect_ids"] and "R03" in row["defect_ids"])  # type: ignore[operator]
        self.assertEqual(r02_count, 12)
        self.assertEqual(r03_count, 9)
        self.assertEqual(overlap, 4)
        self.assertTrue(all(row["historical_status"] == "FAIL" for row in matrix))

        # Reconcile exact (mechanism_id, task_id) pairs against historical A03-on-R4 evidence JSON
        hist_path = (
            REPO_ROOT
            / "research"
            / "P02-IC01-A05"
            / "evidence"
            / "runs"
            / "A03-on-R4"
            / "experiments"
            / "P02-PREP-A03"
            / "results"
            / "a03_comparison_results.json"
        )
        hist_data = json.loads(hist_path.read_text(encoding="utf-8"))
        actual_hist_fails = {
            (mech, r["execution"]["task_id"])
            for mech, rows in hist_data["per_mechanism_task_results"].items()
            for r in rows
            if not r["execution"]["trace_complete"]
        }
        mapped_fails = {(row["mechanism_id"], row["task_id"]) for row in matrix}
        self.assertEqual(mapped_fails, actual_hist_fails)

        # Ensure all 17 referenced code modules exist under src/omega_agent/planning/
        for row in matrix:
            for mod_rel in row["a03_code_modules"]:  # type: ignore[attr-defined]
                self.assertTrue((REPO_ROOT / str(mod_rel)).is_file(), f"Missing mapped module {mod_rel}")


if __name__ == "__main__":
    unittest.main()
