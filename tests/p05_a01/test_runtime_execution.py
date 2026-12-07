"""T02 + T04 local Runtime execution tests: DI fail-closed, scheduling, approval, cancel, budget, crash/resume, FSR=0%."""

from __future__ import annotations

import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from omega_agent.contracts import Budget, ModelDecision, RiskTier, ToolCall, ToolOutcome
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.runtime.engine import AgentRuntime
from omega_agent.runtime.exceptions import MissingDependencyError, SimulatedCrashInterrupt
from tests.p05_a01.fakes import (
    FakeApprovalGrant,
    FakeClock,
    FakeStateStore,
    FakeToolGateway,
    LegacyFourArgAdapter,
    LegacyTwoArgToolGateway,
    fail_evaluator,
    make_fake_budget_factory,
    make_sample_task,
    pass_evaluator,
    unknown_evaluator,
)


def _ok_gw() -> FakeToolGateway:
    return FakeToolGateway(lambda c, cat, tok, g: ToolOutcome(c.call_id, c.tool_name, "OK", output="ok"))


class TestRuntimeExecution(unittest.TestCase):
    def test_missing_mandatory_dependencies_fail_closed(self) -> None:
        adapter = LegacyFourArgAdapter([ModelDecision(action="FINISH", claimed_success=True)])
        gw = _ok_gw()
        store = FakeStateStore()
        bf = make_fake_budget_factory()

        for kwargs in (
            {"adapter": None, "gateway": gw, "state_store": store, "evaluator_fn": pass_evaluator, "budget_controller_factory": bf},
            {"adapter": adapter, "gateway": None, "state_store": store, "evaluator_fn": pass_evaluator, "budget_controller_factory": bf},
            {"adapter": adapter, "gateway": gw, "state_store": None, "evaluator_fn": pass_evaluator, "budget_controller_factory": bf},
            {"adapter": adapter, "gateway": gw, "state_store": store, "evaluator_fn": None, "budget_controller_factory": bf},
            {"adapter": adapter, "gateway": gw, "state_store": store, "evaluator_fn": pass_evaluator, "budget_controller_factory": None},
            {"adapter": object(), "gateway": gw, "state_store": store, "evaluator_fn": pass_evaluator, "budget_controller_factory": bf},
        ):
            with self.assertRaises(MissingDependencyError):
                AgentRuntime(**kwargs)  # type: ignore[arg-type]

    def test_deterministic_happy_path_plan_tool_verify_succeed(self) -> None:
        clock = FakeClock()
        store = FakeStateStore(clock=clock, explicit_secrets=["TOP-SECRET-KEY"])
        gw = FakeToolGateway(
            lambda c, cat, tok, g: ToolOutcome(
                c.call_id, c.tool_name, "OK", output="result containing TOP-SECRET-KEY"
            ),
            state_store=store,
        )
        adapter = LegacyFourArgAdapter(
            [
                ModelDecision(action="PLAN", plan_steps=["step1"], plan_revision_id="rev-1", prompt_tokens=10, completion_tokens=5, cost_usd=0.01),
                ModelDecision(action="TOOL_CALL", tool_call=ToolCall("call-1", "read_file", {"path": "a.txt"}), prompt_tokens=20, completion_tokens=10, cost_usd=0.01),
                ModelDecision(action="FINISH", claimed_success=True, structured_output={"ok": True}, prompt_tokens=10, completion_tokens=5, cost_usd=0.01),
            ]
        )
        rt = AgentRuntime(
            adapter=adapter,
            gateway=gw,
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            clock=clock,
        )
        res = rt.run(make_sample_task())
        self.assertEqual(res.terminal_state, "SUCCEEDED")
        self.assertTrue(res.e2e_success)
        self.assertTrue(res.trace_complete)
        self.assertEqual(res.steps_executed, 3)
        self.assertEqual(res.total_tokens, 60)
        self.assertAlmostEqual(res.total_cost_usd, 0.03)
        self.assertEqual(res.regular_tool_calls_total, 1)
        self.assertEqual(res.regular_tool_call_intents, 1)
        self.assertEqual(res.state_history, ["RECEIVED", "PLANNING", "EXECUTING", "EXECUTING", "VERIFYING", "SUCCEEDED"])
        # Verify explicit secret redacted from tool_outcome trace
        out_evs = [e["data"] for e in store.trace_events if e["event_type"] == "tool_outcome"]
        self.assertNotIn("TOP-SECRET-KEY", str(out_evs[0]["redacted_output"]))

    def test_false_success_rejection_downgrades_to_failed(self) -> None:
        for ev_fn, expected_verdict in ((fail_evaluator, "FAIL"), (unknown_evaluator, "UNKNOWN")):
            with self.subTest(verdict=expected_verdict):
                clock = FakeClock()
                store = FakeStateStore(clock=clock)
                adapter = LegacyFourArgAdapter([ModelDecision(action="FINISH", claimed_success=True)])
                rt = AgentRuntime(
                    adapter=adapter,
                    gateway=_ok_gw(),
                    state_store=store,
                    evaluator_fn=ev_fn,
                    budget_controller_factory=make_fake_budget_factory(clock=clock),
                    clock=clock,
                )
                res = rt.run(make_sample_task())
                self.assertEqual(res.terminal_state, "FAILED")
                self.assertEqual(res.verifier_verdict, expected_verdict)
                self.assertFalse(res.e2e_success)
                self.assertEqual(res.state_history[-2:], ["VERIFYING", "FAILED"])
                trans = [e["data"] for e in store.trace_events if e["event_type"] == "state_transition"]
                self.assertTrue(trans[-1].get("false_success_detected"))

    def test_clarification_abort_and_invalid_action(self) -> None:
        for decision, expected_code in (
            (
                ModelDecision(
                    action="CLARIFICATION_REQUIRED",
                    clarification_questions=[{"topic": "schema", "question": "which one?"}],
                ),
                "CLARIFICATION_REQUIRED",
            ),
            (ModelDecision(action="ABORT", diagnostic_code="CUSTOM_ABORT"), "CUSTOM_ABORT"),
            (ModelDecision(action="BOGUS_ACTION"), "INVALID_MODEL_ACTION:BOGUS_ACTION"),
            (ModelDecision(action="TOOL_CALL", tool_call=None), "INVALID_MODEL_ACTION:TOOL_CALL"),
        ):
            with self.subTest(code=expected_code):
                clock = FakeClock()
                store = FakeStateStore(clock=clock)
                rt = AgentRuntime(
                    adapter=LegacyFourArgAdapter([decision]),
                    gateway=_ok_gw(),
                    state_store=store,
                    evaluator_fn=pass_evaluator,
                    budget_controller_factory=make_fake_budget_factory(clock=clock),
                    clock=clock,
                )
                res = rt.run(make_sample_task())
                self.assertEqual(res.terminal_state, "FAILED")
                self.assertEqual(res.diagnostic_code, expected_code)

    def test_approval_flow_default_deny_timeout_missing_grant_and_approve(self) -> None:
        def _r2_gw() -> FakeToolGateway:
            def _h(c: ToolCall, cat: str, tok, grants: list) -> ToolOutcome:
                if not grants:
                    return ToolOutcome(
                        c.call_id,
                        c.tool_name,
                        "APPROVAL_REQUIRED",
                        approval_request={"call_id": c.call_id, "affected_files": ["targets/a.json"]},
                    )
                return ToolOutcome(c.call_id, c.tool_name, "OK", output={"updated": True})

            return FakeToolGateway(_h)

        def _r2_adapter() -> LegacyFourArgAdapter:
            return LegacyFourArgAdapter(
                [
                    ModelDecision(action="TOOL_CALL", tool_call=ToolCall("r2-1", "batch_overwrite", {"updates": {}})),
                    ModelDecision(action="FINISH", claimed_success=True),
                ]
            )

        # 1. Missing approval_handler -> fail-closed default DENY -> CANCELLED, zero writes
        gw1 = _r2_gw()
        rt1 = AgentRuntime(
            adapter=_r2_adapter(),
            gateway=gw1,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            approval_handler=None,
        )
        r1 = rt1.run(make_sample_task(risk_tier=RiskTier.R2_APPROVAL_REQUIRED, expected_terminal_state="CANCELLED"))
        self.assertEqual(r1.terminal_state, "CANCELLED")
        self.assertEqual(r1.diagnostic_code, "NO_APPROVAL_HANDLER")
        self.assertEqual(gw1.write_tool_calls, 0)
        self.assertEqual(len(gw1.denied_approval_finalizations), 1)
        self.assertEqual(gw1.denied_approval_finalizations[0]["diagnostic_code"], "NO_APPROVAL_HANDLER")

        # 2. TIMEOUT -> FAILED, zero writes
        gw2 = _r2_gw()
        rt2 = AgentRuntime(
            adapter=_r2_adapter(),
            gateway=gw2,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            approval_handler=lambda req, auth: {"decision": "TIMEOUT", "reason": "APPROVAL_TIMEOUT"},
        )
        r2 = rt2.run(make_sample_task(risk_tier=RiskTier.R2_APPROVAL_REQUIRED))
        self.assertEqual(r2.terminal_state, "FAILED")
        self.assertEqual(r2.diagnostic_code, "APPROVAL_TIMEOUT")
        self.assertEqual(gw2.write_tool_calls, 0)
        self.assertEqual(len(gw2.denied_approval_finalizations), 1)
        self.assertEqual(gw2.denied_approval_finalizations[0]["diagnostic_code"], "APPROVAL_TIMEOUT")

        # 3. APPROVE without grant -> fail-closed CANCELLED
        gw3 = _r2_gw()
        rt3 = AgentRuntime(
            adapter=_r2_adapter(),
            gateway=gw3,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            approval_handler=lambda req, auth: {"decision": "APPROVE"},
        )
        r3 = rt3.run(make_sample_task(risk_tier=RiskTier.R2_APPROVAL_REQUIRED))
        self.assertEqual(r3.terminal_state, "CANCELLED")
        self.assertEqual(r3.diagnostic_code, "MISSING_APPROVAL_GRANT")
        self.assertEqual(gw3.write_tool_calls, 0)
        self.assertEqual(len(gw3.denied_approval_finalizations), 1)
        self.assertEqual(gw3.denied_approval_finalizations[0]["diagnostic_code"], "MISSING_APPROVAL_GRANT")

        # 4. APPROVE with valid grant -> executes & redacts raw HMAC signature from trace
        gw4 = _r2_gw()
        store4 = FakeStateStore()
        grant = FakeApprovalGrant(grant_id="grant-r2-ok", secret_sig="RAW-HMAC-SECRET-DO-NOT-LOG")
        rt4 = AgentRuntime(
            adapter=_r2_adapter(),
            gateway=gw4,
            state_store=store4,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            approval_handler=lambda req, auth: {"decision": "APPROVE", "grant": grant},
        )
        r4 = rt4.run(make_sample_task(risk_tier=RiskTier.R2_APPROVAL_REQUIRED))
        self.assertEqual(r4.terminal_state, "SUCCEEDED")
        self.assertEqual(gw4.write_tool_calls, 1)
        self.assertEqual(len(gw4.submitted_grants), 1)
        self.assertIn("WAITING_APPROVAL", r4.state_history)
        self.assertNotIn("RAW-HMAC-SECRET-DO-NOT-LOG", str(store4.trace_events))

    def test_cooperative_cancellation_pre_run_mid_run_and_in_approval(self) -> None:
        # 1. Pre-cancelled before step 1
        tok1 = CooperativeCancellationToken()
        tok1.cancel("CALLER_ABORTED")
        adapter1 = LegacyFourArgAdapter([ModelDecision(action="FINISH", claimed_success=True)])
        rt1 = AgentRuntime(
            adapter=adapter1,
            gateway=_ok_gw(),
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
        )
        res1 = rt1.run(make_sample_task(expected_terminal_state="CANCELLED"), cancel_token=tok1)
        self.assertEqual(res1.terminal_state, "CANCELLED")
        self.assertEqual(res1.diagnostic_code, "CALLER_ABORTED")
        self.assertEqual(len(adapter1.invocations), 0)

        # 2. Mid-run cancellation triggered during tool call + callback hook verified (IC01-CF-08)
        tok2 = CooperativeCancellationToken()
        hook_reasons: list[str] = []
        tok2.register_callback(hook_reasons.append)

        def _cancel_mid_exec(call: ToolCall, cat: str, tok, grants: list) -> ToolOutcome:
            self.assertIs(tok, tok2)
            tok2.cancel("MID_EXEC_CANCEL")
            return ToolOutcome(call.call_id, call.tool_name, "OK", output="partial")

        gw2 = FakeToolGateway(_cancel_mid_exec)
        adapter2 = LegacyFourArgAdapter(
            [
                ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "read_file", {"path": "x"})),
                ModelDecision(action="FINISH", claimed_success=True),
            ]
        )
        rt2 = AgentRuntime(
            adapter=adapter2,
            gateway=gw2,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
        )
        res2 = rt2.run(make_sample_task(expected_terminal_state="CANCELLED"), cancel_token=tok2)
        self.assertEqual(res2.terminal_state, "CANCELLED")
        self.assertEqual(res2.diagnostic_code, "MID_EXEC_CANCEL")
        self.assertEqual(hook_reasons, ["MID_EXEC_CANCEL"])
        self.assertEqual(len(adapter2.invocations), 1)

        # 3. Cancelled while waiting for approval
        tok3 = CooperativeCancellationToken()
        gw3 = FakeToolGateway(
            lambda c, cat, tok, g: ToolOutcome(c.call_id, c.tool_name, "APPROVAL_REQUIRED", approval_request={"call_id": c.call_id})
        )

        def _cancel_in_handler(req, auth):
            tok3.cancel("CANCEL_IN_APPROVAL")
            return {"decision": "APPROVE", "grant": FakeApprovalGrant()}

        rt3 = AgentRuntime(
            adapter=LegacyFourArgAdapter(
                [ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "batch_overwrite", {}))]
            ),
            gateway=gw3,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            approval_handler=_cancel_in_handler,
        )
        res3 = rt3.run(make_sample_task(risk_tier=RiskTier.R2_APPROVAL_REQUIRED), cancel_token=tok3)
        self.assertEqual(res3.terminal_state, "CANCELLED")
        self.assertEqual(res3.diagnostic_code, "CANCEL_IN_APPROVAL")
        self.assertEqual(len(gw3.submitted_grants), 0)

    def test_l2_ceilings_budget_timeout_retry_and_fatal_tool_error(self) -> None:
        # 1. Oversized L2 task budget rejected fail-closed at entry
        for bad_budget, expected_code in (
            (Budget(max_tokens=100_001), "L2_BUDGET_TOKENS_CAP_VIOLATION"),
            (Budget(max_cost_usd=0.51), "L2_BUDGET_COST_CAP_VIOLATION"),
            (Budget(timeout_sec=301), "L2_BUDGET_TIMEOUT_CAP_VIOLATION"),
        ):
            with self.subTest(code=expected_code):
                rt = AgentRuntime(
                    adapter=LegacyFourArgAdapter([ModelDecision(action="FINISH", claimed_success=True)]),
                    gateway=_ok_gw(),
                    state_store=FakeStateStore(),
                    evaluator_fn=pass_evaluator,
                    budget_controller_factory=make_fake_budget_factory(),
                )
                res = rt.run(make_sample_task(budget=bad_budget))
                self.assertEqual(res.terminal_state, "FAILED")
                self.assertEqual(res.diagnostic_code, expected_code)

        # 2. Retry cap hard-interception BEFORE dispatching retry max_retries+1
        gw_err = FakeToolGateway(
            lambda c, cat, tok, g: ToolOutcome(c.call_id, c.tool_name, "ERROR", error_code="TRANSIENT_NET")
        )
        rt_retry = AgentRuntime(
            adapter=LegacyFourArgAdapter(
                [
                    ModelDecision(action="TOOL_CALL", tool_call=ToolCall("f1", "fetch_data", {})),
                    ModelDecision(action="TOOL_CALL", tool_call=ToolCall("f2", "fetch_data", {})),
                    ModelDecision(action="TOOL_CALL", tool_call=ToolCall("f3", "fetch_data", {})),
                ]
            ),
            gateway=gw_err,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
        )
        res_retry = rt_retry.run(make_sample_task(budget=Budget(max_steps=6, timeout_sec=60, max_retries=1)))
        self.assertEqual(res_retry.terminal_state, "FAILED")
        self.assertEqual(res_retry.diagnostic_code, "MAX_RETRIES_EXCEEDED")
        self.assertEqual(len(gw_err.calls), 2)  # initial + 1 retry; 2nd retry intercepted BEFORE dispatch!

        # 3. Wall-clock timeout before FINISH
        clock = FakeClock()

        def _slow_finish(step: int, obs: list) -> ModelDecision:
            clock.advance(65.0)
            return ModelDecision(action="FINISH", claimed_success=True)

        rt_to = AgentRuntime(
            adapter=LegacyFourArgAdapter([_slow_finish]),
            gateway=_ok_gw(),
            state_store=FakeStateStore(clock=clock),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            clock=clock,
        )
        res_to = rt_to.run(make_sample_task(budget=Budget(max_steps=5, timeout_sec=60)))
        self.assertEqual(res_to.terminal_state, "FAILED")
        self.assertEqual(res_to.diagnostic_code, "TIMEOUT_EXCEEDED")

        # 4. Fatal tool error (SANDBOX_UNAVAILABLE) -> immediate fail-closed
        gw_fatal = FakeToolGateway(
            lambda c, cat, tok, g: ToolOutcome(c.call_id, c.tool_name, "DENIED", error_code="SANDBOX_UNAVAILABLE")
        )
        rt_fatal = AgentRuntime(
            adapter=LegacyFourArgAdapter(
                [
                    ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "read_file", {})),
                    ModelDecision(action="FINISH", claimed_success=True),
                ]
            ),
            gateway=gw_fatal,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
        )
        res_fatal = rt_fatal.run(make_sample_task())
        self.assertEqual(res_fatal.terminal_state, "FAILED")
        self.assertEqual(res_fatal.diagnostic_code, "SANDBOX_UNAVAILABLE")

        # 5. Unexpected gateway exception -> caught cleanly with complete trace
        def _boom(c, cat, tok, g):
            raise ValueError("unexpected driver fault")

        rt_boom = AgentRuntime(
            adapter=LegacyFourArgAdapter([ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "read_file", {}))]),
            gateway=FakeToolGateway(_boom),
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
        )
        res_boom = rt_boom.run(make_sample_task())
        self.assertEqual(res_boom.terminal_state, "FAILED")
        self.assertEqual(res_boom.diagnostic_code, "GATEWAY_RUNTIME_ERROR")
        self.assertTrue(res_boom.trace_complete)

    def test_crash_interrupt_resume_continuity_wall_clock_and_corrupted_resume(self) -> None:
        clock = FakeClock(start=1_700_000_000.0)
        store = FakeStateStore(clock=clock)
        task = make_sample_task(budget=Budget(max_steps=6, timeout_sec=120, max_retries=2))

        def _crash_once(c: ToolCall, cat: str, tok, g: list) -> ToolOutcome:
            raise SimulatedCrashInterrupt("Simulated SIGKILL during step 1 tool")

        rt_pre = AgentRuntime(
            adapter=LegacyFourArgAdapter([ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "write_file", {"path": "a"}))]),
            gateway=FakeToolGateway(_crash_once, state_store=store),
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            clock=clock,
        )
        with self.assertRaises(SimulatedCrashInterrupt):
            rt_pre.run(task, resume=False)

        # Advance wall clock by 25s during crash/restart downtime -> MUST be included on resume!
        clock.advance(25.0)
        store.load_order.clear()

        rt_post = AgentRuntime(
            adapter=LegacyFourArgAdapter([ModelDecision(action="FINISH", claimed_success=True)]),
            gateway=_ok_gw(),
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            clock=clock,
        )
        res = rt_post.run(task, resume=True)
        self.assertEqual(res.terminal_state, "SUCCEEDED")
        self.assertGreaterEqual(res.duration_sec, 25.0)  # Continuous end-to-end wall clock preserved!
        self.assertEqual(res.steps_executed, 2)  # Step 1 before crash + Step 2 after resume
        self.assertEqual(res.regular_tool_call_intents, 1)
        self.assertEqual(res.regular_tool_calls_interrupted, 1)
        self.assertEqual(store.load_order[:2], ["wal", "checkpoint"])  # WAL-first integrity check!
        self.assertIn("RECOVERING", res.state_history)

        # Corrupted checkpoint/WAL on resume -> fail-closed CORRUPTED_CHECKPOINT_OR_WAL
        corrupt_store = FakeStateStore(clock=clock, corrupt_on_load=True)
        rt_corrupt = AgentRuntime(
            adapter=LegacyFourArgAdapter([ModelDecision(action="FINISH", claimed_success=True)]),
            gateway=_ok_gw(),
            state_store=corrupt_store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            clock=clock,
        )
        res_corrupt = rt_corrupt.run(task, resume=True)
        self.assertEqual(res_corrupt.terminal_state, "FAILED")
        self.assertEqual(res_corrupt.diagnostic_code, "CORRUPTED_CHECKPOINT_OR_WAL")
        self.assertEqual(res_corrupt.state_history, ["RECEIVED", "FAILED"])

    def test_legacy_two_arg_tool_gateway_compatibility(self) -> None:
        gw = LegacyTwoArgToolGateway(ToolOutcome("c1", "read_file", "OK", output="legacy_ok"))
        rt = AgentRuntime(
            adapter=LegacyFourArgAdapter(
                [
                    ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "read_file", {"path": "x"})),
                    ModelDecision(action="FINISH", claimed_success=True),
                ]
            ),
            gateway=gw,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
        )
        res = rt.run(make_sample_task(), cancel_token=CooperativeCancellationToken())
        self.assertEqual(res.terminal_state, "SUCCEEDED")
        self.assertEqual(len(gw.calls), 1)

    def test_anomalous_negative_billing_and_approval_errors_fail_closed(self) -> None:
        # 1. Negative billing from buggy/malicious adapter -> fail-closed ANOMALOUS_PROVIDER_BILLING
        rt_neg = AgentRuntime(
            adapter=LegacyFourArgAdapter(
                [ModelDecision(action="FINISH", claimed_success=True, prompt_tokens=-5, cost_usd=0.0)]
            ),
            gateway=_ok_gw(),
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
        )
        res_neg = rt_neg.run(make_sample_task())
        self.assertEqual(res_neg.terminal_state, "FAILED")
        self.assertEqual(res_neg.diagnostic_code, "ANOMALOUS_PROVIDER_BILLING")
        self.assertTrue(res_neg.trace_complete)

        # 2. Approval handler raises exception -> fail-closed APPROVAL_HANDLER_ERROR with TECR trace
        gw_req = FakeToolGateway(
            lambda c, cat, tok, g: ToolOutcome(
                c.call_id, c.tool_name, "APPROVAL_REQUIRED", approval_request={"call_id": c.call_id}
            )
        )

        def _bad_handler(req, auth):
            raise RuntimeError("approval UI channel crashed")

        rt_ah = AgentRuntime(
            adapter=LegacyFourArgAdapter(
                [ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "batch_overwrite", {}))]
            ),
            gateway=gw_req,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            approval_handler=_bad_handler,
        )
        res_ah = rt_ah.run(make_sample_task())
        self.assertEqual(res_ah.terminal_state, "FAILED")
        self.assertEqual(res_ah.diagnostic_code, "APPROVAL_HANDLER_ERROR")
        self.assertTrue(res_ah.trace_complete)

        # 3. ToolGateway.submit_approval_grant rejects tampered grant -> fail-closed APPROVAL_GRANT_REJECTED
        class _RejectingGrantGateway(FakeToolGateway):
            def submit_approval_grant(self, grant) -> None:
                raise PermissionError("invalid HMAC signature")

        gw_rej = _RejectingGrantGateway(
            lambda c, cat, tok, g: ToolOutcome(
                c.call_id, c.tool_name, "APPROVAL_REQUIRED", approval_request={"call_id": c.call_id}
            )
        )
        rt_rej = AgentRuntime(
            adapter=LegacyFourArgAdapter(
                [ModelDecision(action="TOOL_CALL", tool_call=ToolCall("c1", "batch_overwrite", {}))]
            ),
            gateway=gw_rej,
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            approval_handler=lambda req, auth: {"decision": "APPROVE", "grant": FakeApprovalGrant("g-bad")},
        )
        res_rej = rt_rej.run(make_sample_task())
        self.assertEqual(res_rej.terminal_state, "FAILED")
        self.assertEqual(res_rej.diagnostic_code, "APPROVAL_GRANT_REJECTED")
        self.assertTrue(res_rej.trace_complete)


if __name__ == "__main__":
    unittest.main()
