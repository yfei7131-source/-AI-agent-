"""P05-IC03-MR04-A03: Isolated read-only monetary interface compatibility tests for ResourceGuard.

Scope (DEC-166 / DEC-167):
- Verifies ResourceGuard consumes authoritative A02 TaskBudgetController.remaining_usd()
  with accurate USD units and L2 ceiling clamping (USD 0.50).
- Preserves backward compatibility with legacy remaining_cost_usd() views and minimal
  BudgetControllerView objects without any monetary method.
- Strictly preserves existing zero-cost task semantics (min_cost_margin_usd=0.0 with
  remaining_usd()==0.0 remains feasible).
- Confirms read-only checks never mutate TaskBudgetController accounting records.
- Preserves existing step, wall-clock time, token, and input-byte limits.

Synthetic local data only; zero external models, tools, credentials, or network calls.
"""

from __future__ import annotations

import inspect
import unittest
from dataclasses import dataclass
from typing import Any

try:
    from ._fixtures import MockBudgetView
except ImportError:
    from _fixtures import MockBudgetView

from omega_agent.contracts import (
    Budget,
    L2_HARD_MAX_COST_USD,
    R4_DEFAULT_MAX_INPUT_BYTES,
    RiskTier,
    TaskSpec,
)
from omega_agent.planning.models import BudgetControllerView, ExecutionPlan, PlanStep
from omega_agent.planning.planner import PlanningEngine
from omega_agent.planning.resource_guard import ResourceGuard
from omega_agent.runtime.model_adapter import ModelAdapter
from omega_agent.security.budget import TaskBudgetController


@dataclass
class _MinimalLegacyView:
    """Minimal read-only view implementing only planning/models.py BudgetControllerView."""

    max_steps: int = 10
    steps_used: int = 1
    max_retries: int = 3
    _remaining_sec: float = 120.0
    _remaining_tokens: int = 50_000

    def remaining_sec(self) -> float:
        return self._remaining_sec

    def remaining_tokens(self) -> int:
        return self._remaining_tokens


@dataclass
class _DualMethodView(_MinimalLegacyView):
    """Synthetic view exposing both authoritative remaining_usd() and legacy remaining_cost_usd()."""

    _remaining_usd: float = 0.01
    _remaining_cost_usd: float = 0.45

    def remaining_usd(self) -> float:
        return self._remaining_usd

    def remaining_cost_usd(self) -> float:
        return self._remaining_cost_usd


@dataclass
class _OversizedUsdView(_MinimalLegacyView):
    """Synthetic view returning a cost above L2 ceiling to verify clamping to USD 0.50."""

    _remaining_usd: float = 10.0

    def remaining_usd(self) -> float:
        return self._remaining_usd


def _synthetic_task() -> TaskSpec:
    return TaskSpec(
        task_id="P05-IC03-MR04-A03-SYNTH-01",
        title="Synthetic MR04 Read-Only Cost Compatibility Check",
        category="C1_FILE_DATA",
        split="dev_public",
        risk_tier=RiskTier.R0_READONLY,
        goal="Read-only synthetic cost compatibility check",
        constraints=[],
        allowed_tools=["list_files", "read_file"],
        sandbox_root="/sandbox/synthetic",
        budget=Budget(
            max_steps=10,
            timeout_sec=120.0,
            max_tokens=50_000,
            max_cost_usd=0.50,
            max_retries=3,
        ),
    )


def _snapshot_controller_records(ctrl: TaskBudgetController) -> dict[str, Any]:
    return {
        "max_steps": ctrl.max_steps,
        "steps_used": ctrl.steps_used,
        "ordinary_steps_used": ctrl.ordinary_steps_used,
        "retrieve_evidence_steps_used": ctrl.retrieve_evidence_steps_used,
        "max_tokens": ctrl.max_tokens,
        "tokens_used": ctrl.tokens_used,
        "reserved_tokens": ctrl.reserved_tokens,
        "actual_settled_tokens": ctrl.actual_settled_tokens,
        "anomalous_fallback_tokens": ctrl.anomalous_fallback_tokens,
        "max_cost_usd": ctrl.max_cost_usd,
        "cost_usd_used": ctrl.cost_usd_used,
        "reserved_usd": ctrl.reserved_usd,
        "actual_settled_usd": ctrl.actual_settled_usd,
        "anomalous_fallback_usd": ctrl.anomalous_fallback_usd,
        "max_retries": ctrl.max_retries,
        "retries_used": ctrl.retries_used,
        "failed_attempts_used": ctrl.failed_attempts_used,
        "pending_error_retry": ctrl.pending_error_retry,
        "max_input_bytes": ctrl.max_input_bytes,
        "lifecycle_state": ctrl.lifecycle_state.value,
        "is_active": ctrl.is_active,
        "has_outstanding_reservations": ctrl.has_outstanding_reservations,
        "remaining_steps": ctrl.remaining_steps(),
        "remaining_tokens": ctrl.remaining_tokens(),
        "remaining_usd": ctrl.remaining_usd(),
        "remaining_retries": ctrl.remaining_retries(),
        "metering_summary": ctrl.metering_summary(),
    }


class TestMR04ReadOnlyCostCompatibility(unittest.TestCase):
    def test_real_a02_remaining_usd_enforces_positive_cost_margin(self) -> None:
        ctrl_low = TaskBudgetController(
            max_steps=10,
            timeout_sec=120.0,
            max_tokens=50_000,
            max_cost_usd=0.50,
            cost_usd_used=0.49,
        )
        self.assertAlmostEqual(ctrl_low.remaining_usd(), 0.01, places=6)

        rg = ResourceGuard(enabled=True, min_cost_margin_usd=0.05)
        dec_low = rg.check_critical_path(ctrl_low, min_steps_needed=2, phase="PREFLIGHT")
        self.assertFalse(dec_low.feasible)
        self.assertEqual(dec_low.diagnostic_code, "RESOURCE_BUDGET_INSUFFICIENT_COST")
        self.assertIn("0.010000", dec_low.reason)

        ctrl_ok = TaskBudgetController(
            max_steps=10,
            timeout_sec=120.0,
            max_tokens=50_000,
            max_cost_usd=0.50,
            cost_usd_used=0.40,
        )
        self.assertAlmostEqual(ctrl_ok.remaining_usd(), 0.10, places=6)
        dec_ok = rg.check_critical_path(ctrl_ok, min_steps_needed=2, phase="PREFLIGHT")
        self.assertTrue(dec_ok.feasible)
        self.assertIsNone(dec_ok.diagnostic_code)

    def test_real_a02_remaining_usd_reflects_reserved_usd_and_units(self) -> None:
        ctrl = TaskBudgetController(
            max_steps=10,
            timeout_sec=120.0,
            max_tokens=50_000,
            max_cost_usd=0.50,
            cost_usd_used=0.20,
        )
        ctrl.reserved_usd = 0.28
        self.assertIs(type(ctrl.remaining_usd()), float)
        self.assertAlmostEqual(ctrl.remaining_usd(), 0.02, places=6)

        dec_block = ResourceGuard(enabled=True, min_cost_margin_usd=0.05).check_critical_path(
            ctrl, min_steps_needed=2, phase="EXECUTION"
        )
        self.assertFalse(dec_block.feasible)
        self.assertEqual(dec_block.diagnostic_code, "RESOURCE_BUDGET_INSUFFICIENT_COST")

        dec_exact = ResourceGuard(enabled=True, min_cost_margin_usd=0.02).check_critical_path(
            ctrl, min_steps_needed=2, phase="EXECUTION"
        )
        self.assertTrue(dec_exact.feasible)
        self.assertIsNone(dec_exact.diagnostic_code)

    def test_authoritative_remaining_usd_takes_precedence_over_legacy_remaining_cost_usd(self) -> None:
        view = _DualMethodView(_remaining_usd=0.01, _remaining_cost_usd=0.45)
        dec = ResourceGuard(enabled=True, min_cost_margin_usd=0.05).check_critical_path(
            view, min_steps_needed=2, phase="PREFLIGHT"
        )
        self.assertFalse(dec.feasible)
        self.assertEqual(dec.diagnostic_code, "RESOURCE_BUDGET_INSUFFICIENT_COST")
        self.assertIn("0.010000", dec.reason)

    def test_legacy_remaining_cost_usd_view_remains_compatible(self) -> None:
        rg = ResourceGuard(enabled=True, min_cost_margin_usd=0.05)

        legacy_low = MockBudgetView(_remaining_cost_usd=0.01)
        dec_low = rg.check_critical_path(legacy_low, min_steps_needed=2, phase="PREFLIGHT")
        self.assertFalse(dec_low.feasible)
        self.assertEqual(dec_low.diagnostic_code, "RESOURCE_BUDGET_INSUFFICIENT_COST")

        legacy_ok = MockBudgetView(_remaining_cost_usd=0.10)
        dec_ok = rg.check_critical_path(legacy_ok, min_steps_needed=2, phase="PREFLIGHT")
        self.assertTrue(dec_ok.feasible)
        self.assertIsNone(dec_ok.diagnostic_code)

    def test_minimal_legacy_view_without_cost_method_remains_compatible(self) -> None:
        minimal = _MinimalLegacyView()
        self.assertIsInstance(minimal, BudgetControllerView)
        dec = ResourceGuard(enabled=True, min_cost_margin_usd=0.05).check_critical_path(
            minimal, min_steps_needed=2, phase="PREFLIGHT"
        )
        self.assertTrue(dec.feasible)
        self.assertEqual(dec.effective_hard_cap_bytes, R4_DEFAULT_MAX_INPUT_BYTES)

    def test_zero_cost_task_semantics_strictly_preserved(self) -> None:
        rg_default = ResourceGuard(enabled=True)  # min_cost_margin_usd=0.0

        ctrl_zero = TaskBudgetController(
            max_steps=10,
            timeout_sec=120.0,
            max_tokens=50_000,
            max_cost_usd=0.50,
            cost_usd_used=0.50,
        )
        self.assertEqual(ctrl_zero.remaining_usd(), 0.0)
        dec_ctrl = rg_default.check_critical_path(ctrl_zero, min_steps_needed=2, phase="PREFLIGHT")
        self.assertTrue(dec_ctrl.feasible)
        self.assertIsNone(dec_ctrl.diagnostic_code)

        legacy_zero = MockBudgetView(_remaining_cost_usd=0.0)
        dec_legacy = rg_default.check_critical_path(legacy_zero, min_steps_needed=2, phase="PREFLIGHT")
        self.assertTrue(dec_legacy.feasible)
        self.assertIsNone(dec_legacy.diagnostic_code)

        legacy_neg = MockBudgetView(_remaining_cost_usd=-0.001)
        dec_neg = rg_default.check_critical_path(legacy_neg, min_steps_needed=2, phase="PREFLIGHT")
        self.assertFalse(dec_neg.feasible)
        self.assertEqual(dec_neg.diagnostic_code, "RESOURCE_BUDGET_INSUFFICIENT_COST")

    def test_l2_cost_ceiling_clamping_preserved(self) -> None:
        view = _OversizedUsdView(_remaining_usd=10.0)
        self.assertEqual(L2_HARD_MAX_COST_USD, 0.50)
        dec = ResourceGuard(enabled=True, min_cost_margin_usd=0.60).check_critical_path(
            view, min_steps_needed=2, phase="PREFLIGHT"
        )
        self.assertFalse(dec.feasible)
        self.assertEqual(dec.diagnostic_code, "RESOURCE_BUDGET_INSUFFICIENT_COST")
        self.assertIn("0.500000", dec.reason)

    def test_readonly_checks_do_not_mutate_a02_controller_records(self) -> None:
        ctrl = TaskBudgetController(
            max_steps=10,
            timeout_sec=120.0,
            max_tokens=50_000,
            max_cost_usd=0.50,
            steps_used=2,
            tokens_used=1_000,
            cost_usd_used=0.05,
            max_input_bytes=32_000,
        )
        before = _snapshot_controller_records(ctrl)

        rg = ResourceGuard(enabled=True, min_time_margin_sec=1.5, est_tokens_per_step=250, min_cost_margin_usd=0.01)
        dec1 = rg.check_critical_path(ctrl, min_steps_needed=2, phase="PREFLIGHT")
        dec2 = rg.check_critical_path(ctrl, min_steps_needed=2, phase="EXECUTION")
        cap = rg.resolve_effective_hard_cap_bytes(ctrl)

        engine = PlanningEngine(supports_context_packet=False)
        plan = ExecutionPlan()
        plan.add_step(PlanStep("s1", "read", "read_file"))
        dec3 = engine.check_preflight_feasibility(plan, ctrl)
        dec4 = engine.decide(_synthetic_task(), [], 0, ctrl)

        after = _snapshot_controller_records(ctrl)
        self.assertTrue(dec1.feasible)
        self.assertTrue(dec2.feasible)
        self.assertTrue(dec3.feasible)
        self.assertEqual(cap, 32_000)
        self.assertEqual(dec4.action, "TOOL_CALL")
        self.assertEqual(before, after)

    def test_existing_steps_time_tokens_input_bytes_and_decide_signature_unchanged(self) -> None:
        rg = ResourceGuard(enabled=True, min_time_margin_sec=1.5, est_tokens_per_step=250)

        ctrl_steps = TaskBudgetController(max_steps=4, steps_used=2, timeout_sec=120.0)
        self.assertEqual(
            rg.check_critical_path(ctrl_steps, min_steps_needed=3, phase="PREFLIGHT").diagnostic_code,
            "RESOURCE_BUDGET_INSUFFICIENT_STEPS",
        )
        self.assertEqual(
            rg.check_critical_path(ctrl_steps, min_steps_needed=3, phase="REPAIR").diagnostic_code,
            "INSUFFICIENT_BUDGET_FOR_REPAIR",
        )

        ctrl_time = TaskBudgetController(max_steps=10, timeout_sec=10.0, prior_elapsed_sec=9.0)
        self.assertEqual(
            rg.check_critical_path(ctrl_time, min_steps_needed=1, phase="PREFLIGHT").diagnostic_code,
            "RESOURCE_TIMEOUT_IMMINENT",
        )

        ctrl_tok = TaskBudgetController(max_steps=10, timeout_sec=120.0, max_tokens=1_000, tokens_used=600)
        self.assertEqual(
            rg.check_critical_path(ctrl_tok, min_steps_needed=2, phase="PREFLIGHT").diagnostic_code,
            "RESOURCE_BUDGET_INSUFFICIENT_TOKENS",
        )

        self.assertEqual(
            rg.resolve_effective_hard_cap_bytes(TaskBudgetController(max_steps=5, timeout_sec=60.0, max_input_bytes=65_536)),
            32_768,
        )
        self.assertEqual(
            rg.resolve_effective_hard_cap_bytes(TaskBudgetController(max_steps=5, timeout_sec=60.0, max_input_bytes=24_000)),
            24_000,
        )

        # Public signature preserved
        base_pos = [
            p.name
            for p in inspect.signature(ModelAdapter.decide).parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        plan_pos = [
            p.name
            for p in inspect.signature(PlanningEngine.decide).parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        self.assertEqual(plan_pos, base_pos)


if __name__ == "__main__":
    unittest.main()
