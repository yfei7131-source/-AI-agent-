"""P05-IC03-MR03-A01-BOOKKEEP01 / ENV01 targeted ordinary no-tool bookkeeping tests.

Uses strictly deterministic local data, real AgentRuntime (A01), real TaskBudgetController (A02),
real StateStoreWAL, and real production A05 observer (create_production_budget_observer with sys.monitoring).
Tool execution and approval methods are deliberately unavailable in this no-tool local fixture.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

from omega_agent.contracts import (
    Budget,
    ModelDecision,
    RiskTier,
    TaskSpec,
    VerificationReport,
    VerifierVerdict,
)
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.runtime.engine import AgentRuntime
from omega_agent.runtime.model_adapter import ModelAdapter
from omega_agent.security.budget import BudgetLifecycleState, TaskBudgetController
from omega_agent.storage.state_store import StateStoreWAL
from omega_agent.verification.budget_observer import create_production_budget_observer
from tests.p05_a01.fakes import FakeBudgetController, FakeClock


class _DeliberatelyUnavailableToolGateway:
    """Explicit local no-tool fixture: tool and approval paths are deliberately unavailable."""

    def execute(self, *args, **kwargs):
        raise RuntimeError("TOOL_EXECUTION_DELIBERATELY_UNAVAILABLE_IN_NO_TOOL_FIXTURE")

    def submit_approval_grant(self, *args, **kwargs):
        raise RuntimeError("APPROVAL_DELIBERATELY_UNAVAILABLE_IN_NO_TOOL_FIXTURE")


class _DeterministicNoToolAdapter(ModelAdapter):
    """Explicit deterministic local model adapter fixture (zero external calls)."""

    adapter_layer = "L1_LOCAL_TEST_FIXTURE"
    model_id = "deterministic-local-no-tool-fixture"

    def __init__(
        self,
        *,
        plan_steps: int = 0,
        prompt_tokens_per_step: int = 2,
        completion_tokens_per_step: int = 1,
        cost_usd_per_step: float = 0.0,
        cancel_after_step: tuple[int, CooperativeCancellationToken] | None = None,
    ) -> None:
        self._plan_steps = plan_steps
        self._prompt_tokens = prompt_tokens_per_step
        self._completion_tokens = completion_tokens_per_step
        self._cost_usd = cost_usd_per_step
        self._cancel_after_step = cancel_after_step
        self._calls = 0

    def decide(self, task, observations, step_index, budget_controller):
        self._calls += 1
        if self._cancel_after_step is not None and self._calls == self._cancel_after_step[0]:
            self._cancel_after_step[1].cancel("LOCAL_TEST_CANCEL_BEFORE_STEP_METERING")
        if self._calls <= self._plan_steps:
            return ModelDecision(
                action="PLAN",
                rationale=f"deterministic local plan step {self._calls}",
                plan_steps=[f"local_plan_step_{self._calls}"],
                plan_revision_id=f"rev_{self._calls}",
                prompt_tokens=self._prompt_tokens,
                completion_tokens=self._completion_tokens,
                cost_usd=self._cost_usd,
            )
        return ModelDecision(
            action="FINISH",
            rationale="deterministic local final answer",
            structured_output={"answer": "OK", "fixture": "mr03_normal_bookkeeping"},
            claimed_success=True,
            prompt_tokens=self._prompt_tokens,
            completion_tokens=self._completion_tokens,
            cost_usd=self._cost_usd,
        )


def _deterministic_pass_evaluator(task: TaskSpec, ctx: dict) -> VerificationReport:
    return VerificationReport(
        verdict=VerifierVerdict.PASS,
        checks_passed=["deterministic_local_no_tool_pass"],
        checks_failed=[],
        details={"fixture": "mr03_normal_bookkeeping"},
    )


def _make_no_tool_task(root: pathlib.Path, task_id: str, *, budget: Budget | None = None) -> TaskSpec:
    return TaskSpec(
        task_id=task_id,
        title="MR03 ordinary no-tool local bookkeeping task",
        category="C1_FILE_DATA",
        split="dev_public",
        risk_tier=RiskTier.R0_READONLY,
        goal="Verify ordinary no-tool resource bookkeeping consistency",
        constraints=["no-network", "no-tools"],
        allowed_tools=[],
        sandbox_root=str(root),
        budget=budget or Budget(max_steps=5, timeout_sec=60, max_tokens=10_000, max_cost_usd=0.25, max_retries=2),
        expected_terminal_state="SUCCEEDED",
        requires_tool_calls=False,
    )


class TestMR03NormalBookkeeping(unittest.TestCase):
    """Scoped ordinary no-tool bookkeeping consistency & compatibility tests (DEC-182/183/186)."""

    def test_01_single_step_and_multi_step_ordinary_bookkeeping_with_real_observer(self) -> None:
        self.assertTrue(hasattr(sys, "monitoring"), "ENV01 requires Python >= 3.12 sys.monitoring")
        for plan_steps, expected_steps in ((0, 1), (2, 3)):
            with self.subTest(plan_steps=plan_steps):
                with tempfile.TemporaryDirectory(prefix="mr03_bk_steps_") as td:
                    root = pathlib.Path(td)
                    task = _make_no_tool_task(root, f"MR03-BK-STEPS-{plan_steps}")
                    ctrl_holder: list[TaskBudgetController] = []

                    def _factory(t: TaskSpec, state: dict) -> TaskBudgetController:
                        c = TaskBudgetController.from_budget(t.budget)
                        ctrl_holder.append(c)
                        return c

                    store = StateStoreWAL(artifact_dir=root / "state", task_id=task.task_id)
                    with create_production_budget_observer(cancel_token=None) as obs:
                        rt = AgentRuntime(
                            adapter=_DeterministicNoToolAdapter(
                                plan_steps=plan_steps,
                                prompt_tokens_per_step=4,
                                completion_tokens_per_step=2,
                                cost_usd_per_step=0.001,
                            ),
                            gateway=_DeliberatelyUnavailableToolGateway(),
                            state_store=store,
                            evaluator_fn=_deterministic_pass_evaluator,
                            budget_controller_factory=_factory,
                            budget_observer=obs,
                        )
                        res = rt.run(task)

                    ctrl = ctrl_holder[0]
                    env = rt.last_independent_budget_envelope or {}
                    self.assertEqual(res.terminal_state, "SUCCEEDED")
                    self.assertEqual(res.steps_executed, expected_steps)
                    self.assertEqual(ctrl.steps_used, expected_steps)
                    self.assertEqual(ctrl.ordinary_steps_used, expected_steps)
                    self.assertEqual(ctrl.retrieve_evidence_steps_used, 0)
                    self.assertEqual(ctrl.metering_summary()["ordinary_steps_used"], expected_steps)

                    expected_tokens = expected_steps * 6
                    expected_cost = round(expected_steps * 0.001, 6)
                    self.assertEqual(res.total_tokens, expected_tokens)
                    self.assertEqual(ctrl.tokens_used, expected_tokens)
                    self.assertAlmostEqual(res.total_cost_usd, expected_cost, places=6)
                    self.assertAlmostEqual(ctrl.cost_usd_used, expected_cost, places=6)

                    # Persisted checkpoint matches authoritative controller state
                    ckpt = store.load_checkpoint()
                    self.assertIsNotNone(ckpt)
                    self.assertEqual(ckpt["budget"]["steps_used"], expected_steps)
                    self.assertEqual(ckpt["budget"]["tokens_used"], expected_tokens)

                    # Real A05 production observer compatibility
                    self.assertTrue(env.get("channel_trusted"))
                    self.assertEqual(env.get("integrity_violations"), [])

                    # Production termination semantics intentionally untouched in this scoped task
                    self.assertIs(ctrl.lifecycle_state, BudgetLifecycleState.ACTIVE)

    def test_02_legacy_fake_controller_without_consume_ordinary_step_preserved(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mr03_bk_legacy_") as td:
            root = pathlib.Path(td)
            task = _make_no_tool_task(root, "MR03-BK-LEGACY-01")
            clock = FakeClock()
            ctrl_holder: list[FakeBudgetController] = []

            def _legacy_factory(t: TaskSpec, state: dict) -> FakeBudgetController:
                c = FakeBudgetController(task=t, state=state, clock=clock)
                ctrl_holder.append(c)
                return c

            store = StateStoreWAL(artifact_dir=root / "state", task_id=task.task_id)
            rt = AgentRuntime(
                adapter=_DeterministicNoToolAdapter(plan_steps=1),
                gateway=_DeliberatelyUnavailableToolGateway(),
                state_store=store,
                evaluator_fn=_deterministic_pass_evaluator,
                budget_controller_factory=_legacy_factory,
                budget_observer=None,
                clock=clock,
            )
            res = rt.run(task)
            self.assertEqual(res.terminal_state, "SUCCEEDED")
            self.assertEqual(res.steps_executed, 2)
            self.assertEqual(ctrl_holder[0].steps_used, 2)

    def test_03_existing_resource_limits_and_cancellation_fail_closed_unchanged(self) -> None:
        # (a) max_steps cap unchanged
        with tempfile.TemporaryDirectory(prefix="mr03_bk_cap_") as td:
            root = pathlib.Path(td)
            task = _make_no_tool_task(
                root,
                "MR03-BK-MAXSTEPS-01",
                budget=Budget(max_steps=2, timeout_sec=60, max_tokens=10_000, max_cost_usd=0.25, max_retries=1),
            )
            ctrl_holder: list[TaskBudgetController] = []

            def _factory(t: TaskSpec, state: dict) -> TaskBudgetController:
                c = TaskBudgetController.from_budget(t.budget)
                ctrl_holder.append(c)
                return c

            store = StateStoreWAL(artifact_dir=root / "state", task_id=task.task_id)
            with create_production_budget_observer(cancel_token=None) as obs:
                rt = AgentRuntime(
                    adapter=_DeterministicNoToolAdapter(plan_steps=3),
                    gateway=_DeliberatelyUnavailableToolGateway(),
                    state_store=store,
                    evaluator_fn=_deterministic_pass_evaluator,
                    budget_controller_factory=_factory,
                    budget_observer=obs,
                )
                res = rt.run(task)

            self.assertEqual(res.terminal_state, "FAILED")
            self.assertEqual(res.diagnostic_code, "MAX_STEPS_EXCEEDED")
            self.assertEqual(ctrl_holder[0].steps_used, 2)
            self.assertEqual(ctrl_holder[0].ordinary_steps_used, 2)

        # (b) L2 max_tokens cap unchanged (fail-closed without extra ordinary step increment)
        with tempfile.TemporaryDirectory(prefix="mr03_bk_tok_") as td:
            root = pathlib.Path(td)
            task = _make_no_tool_task(
                root,
                "MR03-BK-MAXTOK-01",
                budget=Budget(max_steps=5, timeout_sec=60, max_tokens=10, max_cost_usd=0.25, max_retries=1),
            )
            ctrl_holder2: list[TaskBudgetController] = []

            def _factory2(t: TaskSpec, state: dict) -> TaskBudgetController:
                c = TaskBudgetController.from_budget(t.budget)
                ctrl_holder2.append(c)
                return c

            store = StateStoreWAL(artifact_dir=root / "state", task_id=task.task_id)
            with create_production_budget_observer(cancel_token=None) as obs:
                rt = AgentRuntime(
                    adapter=_DeterministicNoToolAdapter(
                        plan_steps=0,
                        prompt_tokens_per_step=12,
                        completion_tokens_per_step=3,
                    ),
                    gateway=_DeliberatelyUnavailableToolGateway(),
                    state_store=store,
                    evaluator_fn=_deterministic_pass_evaluator,
                    budget_controller_factory=_factory2,
                    budget_observer=obs,
                )
                res = rt.run(task)

            self.assertEqual(res.terminal_state, "FAILED")
            self.assertEqual(res.diagnostic_code, "MAX_TOKENS_EXCEEDED")
            self.assertEqual(ctrl_holder2[0].steps_used, 0)
            self.assertEqual(ctrl_holder2[0].ordinary_steps_used, 0)

        # (c) Cooperative cancellation during ordinary step metering transitions to CANCELLED without increment
        with tempfile.TemporaryDirectory(prefix="mr03_bk_cancel_") as td:
            root = pathlib.Path(td)
            task = _make_no_tool_task(root, "MR03-BK-CANCEL-01")
            cancel_tok = CooperativeCancellationToken()
            ctrl_holder3: list[TaskBudgetController] = []

            def _factory3(t: TaskSpec, state: dict) -> TaskBudgetController:
                c = TaskBudgetController.from_budget(t.budget)
                ctrl_holder3.append(c)
                return c

            store = StateStoreWAL(artifact_dir=root / "state", task_id=task.task_id)
            with create_production_budget_observer(cancel_token=cancel_tok) as obs:
                rt = AgentRuntime(
                    adapter=_DeterministicNoToolAdapter(
                        plan_steps=0,
                        cancel_after_step=(1, cancel_tok),
                    ),
                    gateway=_DeliberatelyUnavailableToolGateway(),
                    state_store=store,
                    evaluator_fn=_deterministic_pass_evaluator,
                    budget_controller_factory=_factory3,
                    budget_observer=obs,
                )
                res = rt.run(task, cancel_token=cancel_tok)

            self.assertEqual(res.terminal_state, "CANCELLED")
            self.assertEqual(ctrl_holder3[0].steps_used, 0)
            self.assertEqual(ctrl_holder3[0].ordinary_steps_used, 0)


if __name__ == "__main__":
    unittest.main()
