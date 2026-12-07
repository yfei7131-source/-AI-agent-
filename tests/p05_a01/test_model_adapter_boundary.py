"""T03 & CF-04 ModelAdapter boundary, legacy 4-arg compat, context_packet, byte cap & RETRIEVE_EVIDENCE tests."""

from __future__ import annotations

import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from omega_agent.contracts import Budget, ModelDecision, ToolCall, ToolOutcome
from omega_agent.runtime.engine import AgentRuntime
from omega_agent.runtime.model_adapter import (
    BlockedExternalModelAdapter,
    BlockedUpstreamOmegaAdapter,
    ModelAdapter,
)
from tests.p05_a01.fakes import (
    ContextPacketAdapter,
    FakeClock,
    FakeContextManager,
    FakeSecurityPolicy,
    FakeStateStore,
    FakeToolGateway,
    LegacyFourArgAdapter,
    make_fake_budget_factory,
    make_sample_task,
    pass_evaluator,
)


def _ok_gateway() -> FakeToolGateway:
    return FakeToolGateway(lambda c, cat, tok, grants: ToolOutcome(c.call_id, c.tool_name, "OK", output="ok"))


class _BrokenClaimingContextAdapter(ModelAdapter):
    """Negative fixture: declares supports_context_packet=True without accepting context_packet."""

    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    model_id = "broken-claiming-adapter"
    supports_context_packet = True

    def decide(self, task, observations, step_index, budget_controller=None) -> ModelDecision:
        return ModelDecision(action="FINISH", claimed_success=True, model_id=self.model_id)


class TestModelAdapterBoundary(unittest.TestCase):
    def test_legacy_four_arg_adapter_runs_unchanged_even_when_context_manager_attached(self) -> None:
        clock = FakeClock()
        store = FakeStateStore(clock=clock)
        cm = FakeContextManager()
        adapter = LegacyFourArgAdapter(
            [
                ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("c1", "read_file", {"path": "a.txt"}),
                    model_id="legacy-4arg-test-adapter",
                ),
                ModelDecision(action="FINISH", claimed_success=True, model_id="legacy-4arg-test-adapter"),
            ]
        )
        rt = AgentRuntime(
            adapter=adapter,
            gateway=_ok_gateway(),
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            context_manager=cm,
            security_policy=FakeSecurityPolicy(allow=True),
            clock=clock,
        )
        res = rt.run(make_sample_task())
        self.assertEqual(res.terminal_state, "SUCCEEDED")
        self.assertEqual(len(cm.build_calls), 0)
        dec_events = [e["data"] for e in store.trace_events if e["event_type"] == "model_decision"]
        self.assertTrue(all(ev["dispatch_mode"] == "LEGACY_4_ARG_OBSERVATIONS" for ev in dec_events))
        self.assertTrue(all(ev["effective_hard_cap_bytes"] == 32_000 for ev in dec_events))

    def test_opt_in_adapter_falls_back_to_legacy_4_arg_when_context_manager_is_none(self) -> None:
        clock = FakeClock()
        store = FakeStateStore(clock=clock)
        adapter = ContextPacketAdapter([ModelDecision(action="FINISH", claimed_success=True)])
        rt = AgentRuntime(
            adapter=adapter,
            gateway=_ok_gateway(),
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            context_manager=None,
            clock=clock,
        )
        res = rt.run(make_sample_task())
        self.assertEqual(res.terminal_state, "SUCCEEDED")
        self.assertFalse(adapter.invocations[0]["has_context_packet"])

    def test_opt_in_adapter_receives_context_packet_and_enforces_effective_hard_cap_bytes(self) -> None:
        for budget_cap, expected_effective in [(32_000, 32_000), (24_000, 24_000), (64_000, 32_768)]:
            with self.subTest(budget_cap=budget_cap):
                clock = FakeClock()
                store = FakeStateStore(clock=clock)
                cm = FakeContextManager()
                adapter = ContextPacketAdapter([ModelDecision(action="FINISH", claimed_success=True)])
                rt = AgentRuntime(
                    adapter=adapter,
                    gateway=_ok_gateway(),
                    state_store=store,
                    evaluator_fn=pass_evaluator,
                    budget_controller_factory=make_fake_budget_factory(
                        clock=clock, max_input_bytes=budget_cap
                    ),
                    context_manager=cm,
                    clock=clock,
                )
                res = rt.run(make_sample_task())
                self.assertEqual(res.terminal_state, "SUCCEEDED")
                self.assertTrue(adapter.invocations[0]["has_context_packet"])
                self.assertEqual(cm.build_calls[0]["hard_cap_bytes"], expected_effective)
                self.assertEqual(
                    adapter.invocations[0]["context_packet"]["hard_cap_bytes"],
                    expected_effective,
                )

    def test_oversized_context_packet_fails_closed(self) -> None:
        clock = FakeClock()
        store = FakeStateStore(clock=clock)
        cm = FakeContextManager(packet_override={"blob": "x" * 32_500})
        adapter = ContextPacketAdapter([ModelDecision(action="FINISH", claimed_success=True)])
        rt = AgentRuntime(
            adapter=adapter,
            gateway=_ok_gateway(),
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock, max_input_bytes=32_000),
            context_manager=cm,
            clock=clock,
        )
        res = rt.run(make_sample_task())
        self.assertEqual(res.terminal_state, "FAILED")
        self.assertEqual(res.diagnostic_code, "CONTEXT_PACKET_HARD_CAP_EXCEEDED")
        self.assertEqual(len(adapter.invocations), 0)

    def test_pinned_budget_overflow_fails_closed(self) -> None:
        clock = FakeClock()
        store = FakeStateStore(clock=clock)
        cm = FakeContextManager(raise_pinned_overflow=True)
        adapter = ContextPacketAdapter([ModelDecision(action="FINISH", claimed_success=True)])
        rt = AgentRuntime(
            adapter=adapter,
            gateway=_ok_gateway(),
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            context_manager=cm,
            security_policy=FakeSecurityPolicy(allow=True),
            clock=clock,
        )
        res = rt.run(make_sample_task())
        self.assertEqual(res.terminal_state, "FAILED")
        self.assertEqual(res.diagnostic_code, "PINNED_BUDGET_OVERFLOW")
        self.assertTrue(res.trace_complete)

    def test_claiming_context_packet_without_kwarg_fails_closed(self) -> None:
        clock = FakeClock()
        store = FakeStateStore(clock=clock)
        cm = FakeContextManager()
        rt = AgentRuntime(
            adapter=_BrokenClaimingContextAdapter(),
            gateway=_ok_gateway(),
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            context_manager=cm,
            clock=clock,
        )
        res = rt.run(make_sample_task())
        self.assertEqual(res.terminal_state, "FAILED")
        self.assertEqual(res.diagnostic_code, "ADAPTER_RUNTIME_ERROR")

    def test_layer2_and_p03_blocked_adapters_fail_closed_with_zero_cost(self) -> None:
        for blocked_adapter in (BlockedExternalModelAdapter(), BlockedUpstreamOmegaAdapter()):
            with self.subTest(layer=blocked_adapter.adapter_layer):
                clock = FakeClock()
                store = FakeStateStore(clock=clock)
                rt = AgentRuntime(
                    adapter=blocked_adapter,
                    gateway=_ok_gateway(),
                    state_store=store,
                    evaluator_fn=pass_evaluator,
                    budget_controller_factory=make_fake_budget_factory(clock=clock),
                    clock=clock,
                )
                res = rt.run(make_sample_task())
                self.assertEqual(res.terminal_state, "FAILED")
                self.assertEqual(res.diagnostic_code, "ADAPTER_BLOCKED")
                self.assertEqual(res.total_cost_usd, 0.0)
                self.assertEqual(res.steps_executed, 0)

    def test_retrieve_evidence_positive_same_task_r0_non_m_reg_and_step_budgeted(self) -> None:
        clock = FakeClock()
        store = FakeStateStore(clock=clock)
        src_sha = "a" * 64
        cm = FakeContextManager(
            evidence_store={
                "ev_001": {
                    "task_id": "T-A01-001",
                    "source_sha256": src_sha,
                    "excerpt_sha256": src_sha,
                    "locator": "lines:1-1",
                    "byte_count": 19,
                    "trust_level": "UNTRUSTED_TOOL_DATA",
                    "executable_as_instruction": False,
                    "lines": ["safe sanitized line"],
                }
            }
        )
        policy = FakeSecurityPolicy(allow=True)
        adapter = ContextPacketAdapter(
            [
                ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={
                        "task_id": "T-A01-001",
                        "evidence_id": "ev_001",
                        "operation": "fetch_lines",
                        "start_line": 1,
                        "end_line": 5,
                        "max_bytes": 1024,
                    },
                ),
                ModelDecision(action="FINISH", claimed_success=True),
            ]
        )
        rt = AgentRuntime(
            adapter=adapter,
            gateway=_ok_gateway(),
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            context_manager=cm,
            security_policy=policy,
            clock=clock,
        )
        res = rt.run(make_sample_task())
        self.assertEqual(res.terminal_state, "SUCCEEDED")
        self.assertEqual(res.steps_executed, 2)  # RETRIEVE_EVIDENCE consumed step budget
        self.assertEqual(res.regular_tool_calls_total, 0)  # MUST NOT inflate external M_reg!
        self.assertEqual(res.regular_tool_call_intents, 0)
        self.assertEqual(len(policy.calls), 1)
        ev_traces = [e["data"] for e in store.trace_events if e["event_type"] == "evidence_retrieval"]
        self.assertEqual(len(ev_traces), 1)
        self.assertTrue(ev_traces[0]["non_m_reg"])
        self.assertEqual(ev_traces[0]["source_sha256"], src_sha)
        self.assertEqual(ev_traces[0]["trust_level"], "UNTRUSTED_TOOL_DATA")
        self.assertFalse(ev_traces[0]["executable_as_instruction"])
        self.assertFalse(ev_traces[0]["counts_toward_m_reg"])
        self.assertFalse(ev_traces[0]["forged_external_tool_outcome"])
        self.assertTrue(ev_traces[0]["step_consumed"])

    def test_retrieve_evidence_negative_controls_all_fail_closed(self) -> None:
        cases = [
            (
                "ungated_legacy_adapter",
                LegacyFourArgAdapter(
                    [ModelDecision(action="RETRIEVE_EVIDENCE", evidence_request={"evidence_id": "ev1"})]
                ),
                FakeContextManager(),
                None,
                "INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE",
            ),
            (
                "missing_context_manager",
                ContextPacketAdapter(
                    [ModelDecision(action="RETRIEVE_EVIDENCE", evidence_request={"evidence_id": "ev1"})]
                ),
                None,
                None,
                "INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE",
            ),
            (
                "cross_task_id",
                ContextPacketAdapter(
                    [
                        ModelDecision(
                            action="RETRIEVE_EVIDENCE",
                            evidence_request={"task_id": "OTHER-TASK", "evidence_id": "ev1"},
                        )
                    ]
                ),
                FakeContextManager(),
                None,
                "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED",
            ),
            (
                "path_traversal_evidence_id",
                ContextPacketAdapter(
                    [
                        ModelDecision(
                            action="RETRIEVE_EVIDENCE",
                            evidence_request={"task_id": "T-A01-001", "evidence_id": "../secret.txt"},
                        )
                    ]
                ),
                FakeContextManager(),
                None,
                "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID",
            ),
            (
                "forbidden_mutating_op",
                ContextPacketAdapter(
                    [
                        ModelDecision(
                            action="RETRIEVE_EVIDENCE",
                            evidence_request={
                                "task_id": "T-A01-001",
                                "evidence_id": "ev1",
                                "operation": "write_file",
                            },
                        )
                    ]
                ),
                FakeContextManager(),
                None,
                "RETRIEVE_EVIDENCE_FORBIDDEN_OPERATION:write_file",
            ),
            (
                "exceeds_effective_hard_cap",
                ContextPacketAdapter(
                    [
                        ModelDecision(
                            action="RETRIEVE_EVIDENCE",
                            evidence_request={
                                "task_id": "T-A01-001",
                                "evidence_id": "ev1",
                                "operation": "fetch_lines",
                                "max_bytes": 32_001,
                            },
                        )
                    ]
                ),
                FakeContextManager(),
                None,
                "RETRIEVE_EVIDENCE_EXCEEDS_EFFECTIVE_HARD_CAP",
            ),
            (
                "security_policy_denies",
                ContextPacketAdapter(
                    [
                        ModelDecision(
                            action="RETRIEVE_EVIDENCE",
                            evidence_request={
                                "task_id": "T-A01-001",
                                "evidence_id": "ev1",
                                "operation": "fetch_lines",
                                "max_bytes": 512,
                            },
                        )
                    ]
                ),
                FakeContextManager(),
                FakeSecurityPolicy(allow=False, reason="A02_EVIDENCE_DENIED"),
                "A02_EVIDENCE_DENIED",
            ),
        ]
        for name, adapter, cm, policy, expected_code in cases:
            with self.subTest(case=name):
                clock = FakeClock()
                store = FakeStateStore(clock=clock)
                rt = AgentRuntime(
                    adapter=adapter,
                    gateway=_ok_gateway(),
                    state_store=store,
                    evaluator_fn=pass_evaluator,
                    budget_controller_factory=make_fake_budget_factory(clock=clock, max_input_bytes=32_000),
                    context_manager=cm,
                    security_policy=policy,
                    clock=clock,
                )
                res = rt.run(make_sample_task())
                self.assertEqual(res.terminal_state, "FAILED")
                self.assertEqual(res.diagnostic_code, expected_code)

    def test_retrieve_evidence_bounded_by_max_steps(self) -> None:
        clock = FakeClock()
        store = FakeStateStore(clock=clock)
        cm = FakeContextManager()
        adapter = ContextPacketAdapter(
            [
                ModelDecision(
                    action="RETRIEVE_EVIDENCE",
                    evidence_request={"task_id": "T-A01-001", "evidence_id": "ev1", "operation": "fetch_lines"},
                )
            ]
        )
        rt = AgentRuntime(
            adapter=adapter,
            gateway=_ok_gateway(),
            state_store=store,
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(clock=clock),
            context_manager=cm,
            security_policy=FakeSecurityPolicy(allow=True),
            clock=clock,
        )
        res = rt.run(make_sample_task(budget=Budget(max_steps=2, timeout_sec=60, max_tokens=100_000, max_cost_usd=0.50, max_retries=1)))
        self.assertEqual(res.terminal_state, "FAILED")
        self.assertEqual(res.diagnostic_code, "MAX_STEPS_EXCEEDED")
        self.assertEqual(res.steps_executed, 2)

    def test_retrieve_evidence_a02_policy_object_and_exception_fail_closed(self) -> None:
        # 1. A02-style PolicyDecision object return + query_json allowed R0 operation
        class _PolicyDecisionObj:
            def __init__(self, decision: str, reason_code: str) -> None:
                self.decision = decision
                self.reason_code = reason_code

        class _A02StylePolicy:
            def evaluate_retrieve_evidence_admission(
                self,
                *,
                supports_context_packet: bool,
                context_manager_attached: bool,
                request_task_id: str,
                evidence_id: str,
                requested_slice_bytes: int,
                remaining_steps: int,
            ):
                return _PolicyDecisionObj("ALLOW", "ALLOWED")

        cm = FakeContextManager()
        rt = AgentRuntime(
            adapter=ContextPacketAdapter(
                [
                    ModelDecision(
                        action="RETRIEVE_EVIDENCE",
                        evidence_request={
                            "task_id": "T-A01-001",
                            "evidence_id": "ev_0001",
                            "operation": "query_json",
                            "max_bytes": 512,
                        },
                    ),
                    ModelDecision(action="FINISH", claimed_success=True),
                ]
            ),
            gateway=_ok_gateway(),
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            context_manager=cm,
            security_policy=_A02StylePolicy(),
        )
        res = rt.run(make_sample_task())
        self.assertEqual(res.terminal_state, "SUCCEEDED")
        self.assertEqual(cm.retrieve_calls[0]["operation"], "query_json")

        # 2. ContextManager.retrieve_evidence raises error -> fail-closed FAILED with TECR trace
        class _FailingEvidenceCM(FakeContextManager):
            def retrieve_evidence(self, **kwargs):
                raise KeyError("EVIDENCE_NOT_FOUND")

        rt_err = AgentRuntime(
            adapter=ContextPacketAdapter(
                [
                    ModelDecision(
                        action="RETRIEVE_EVIDENCE",
                        evidence_request={"task_id": "T-A01-001", "evidence_id": "ev_missing", "operation": "fetch_lines"},
                    )
                ]
            ),
            gateway=_ok_gateway(),
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            context_manager=_FailingEvidenceCM(),
            security_policy=FakeSecurityPolicy(allow=True),
        )
        res_err = rt_err.run(make_sample_task())
        self.assertEqual(res_err.terminal_state, "FAILED")
        self.assertEqual(res_err.diagnostic_code, "RETRIEVE_EVIDENCE_ERROR:KeyError")
        self.assertTrue(res_err.trace_complete)

        # 3. Missing source_sha256 fails closed (NEVER substitutes slice_sha256!)
        cm_no_sha = FakeContextManager(
            evidence_store={"ev_nosha": {"task_id": "T-A01-001", "lines": ["no source hash"]}}
        )
        rt_no_sha = AgentRuntime(
            adapter=ContextPacketAdapter(
                [
                    ModelDecision(
                        action="RETRIEVE_EVIDENCE",
                        evidence_request={"task_id": "T-A01-001", "evidence_id": "ev_nosha", "operation": "fetch_lines"},
                    )
                ]
            ),
            gateway=_ok_gateway(),
            state_store=FakeStateStore(),
            evaluator_fn=pass_evaluator,
            budget_controller_factory=make_fake_budget_factory(),
            context_manager=cm_no_sha,
            security_policy=FakeSecurityPolicy(allow=True),
        )
        res_no_sha = rt_no_sha.run(make_sample_task())
        self.assertEqual(res_no_sha.terminal_state, "FAILED")
        self.assertEqual(res_no_sha.diagnostic_code, "RETRIEVE_EVIDENCE_MISSING_SOURCE_SHA256")


if __name__ == "__main__":
    unittest.main()
