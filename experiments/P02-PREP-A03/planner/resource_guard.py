"""Focus #6: Lookahead resource feasibility guard integrating P02-01 TaskBudgetController."""

from __future__ import annotations

import pathlib
import sys
from dataclasses import dataclass

_P02_01_DIR = pathlib.Path(__file__).resolve().parents[2] / "P02-01"
if str(_P02_01_DIR) not in sys.path:
    sys.path.insert(0, str(_P02_01_DIR))

from runner.budget import (  # noqa: E402, F401
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    TaskBudgetController,
)


@dataclass(frozen=True)
class FeasibilityDecision:
    feasible: bool
    diagnostic_code: str | None = None
    reason: str = ""
    remaining_steps: int = 0
    required_steps: int = 0


class ResourceGuard:
    """Checks pre-flight, pre-replan, and pre-repair feasibility against L2 and task budgets."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        min_time_margin_sec: float = 1.5,
        est_tokens_per_step: int = 250,
    ) -> None:
        self.enabled = enabled
        self.min_time_margin_sec = min_time_margin_sec
        self.est_tokens_per_step = est_tokens_per_step

    def check_critical_path(
        self,
        budget: TaskBudgetController | None,
        *,
        min_steps_needed: int,
        phase: str = "EXECUTION",
    ) -> FeasibilityDecision:
        if not self.enabled or budget is None:
            return FeasibilityDecision(feasible=True, required_steps=min_steps_needed)

        remaining_steps = max(0, budget.max_steps - budget.steps_used)
        if remaining_steps < min_steps_needed:
            code = (
                "INSUFFICIENT_BUDGET_FOR_REPAIR"
                if phase == "REPAIR"
                else "RESOURCE_BUDGET_INSUFFICIENT_STEPS"
            )
            return FeasibilityDecision(
                feasible=False,
                diagnostic_code=code,
                reason=(
                    f"{phase}: need >= {min_steps_needed} step(s) for critical path, "
                    f"but only {remaining_steps} step(s) remain (max_steps={budget.max_steps})"
                ),
                remaining_steps=remaining_steps,
                required_steps=min_steps_needed,
            )

        remaining_sec = budget.remaining_sec()
        if remaining_sec <= self.min_time_margin_sec:
            return FeasibilityDecision(
                feasible=False,
                diagnostic_code="RESOURCE_TIMEOUT_IMMINENT",
                reason=f"{phase}: remaining wall-clock {remaining_sec:.3f}s <= safety margin {self.min_time_margin_sec}s",
                remaining_steps=remaining_steps,
                required_steps=min_steps_needed,
            )

        min_tokens_needed = min_steps_needed * self.est_tokens_per_step
        remaining_tokens = budget.remaining_tokens()
        if remaining_tokens < min_tokens_needed:
            return FeasibilityDecision(
                feasible=False,
                diagnostic_code="RESOURCE_BUDGET_INSUFFICIENT_TOKENS",
                reason=(
                    f"{phase}: need >= {min_tokens_needed} tokens for {min_steps_needed} step(s), "
                    f"but only {remaining_tokens} tokens remain"
                ),
                remaining_steps=remaining_steps,
                required_steps=min_steps_needed,
            )

        return FeasibilityDecision(
            feasible=True,
            remaining_steps=remaining_steps,
            required_steps=min_steps_needed,
        )
