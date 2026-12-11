"""Lookahead resource feasibility guard strictly tightening A02.BudgetControllerContract.

Never relaxes L2 hard caps (100k Tokens / USD 0.50 / 300s) or effective_hard_cap_bytes
= min(32768, budget.max_input_bytes) (32,000 bytes default under R4).
"""

from __future__ import annotations

from typing import Any

from .models import (
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    R4_DEFAULT_MAX_INPUT_BYTES,
    BudgetControllerView,
    FeasibilityDecision,
    compute_effective_hard_cap_bytes,
)


class ResourceGuard:
    """Checks pre-flight, mid-run, and pre-repair critical-path feasibility."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        min_time_margin_sec: float = 1.5,
        est_tokens_per_step: int = 250,
        min_cost_margin_usd: float = 0.0,
    ) -> None:
        if min_time_margin_sec < 0.0:
            raise ValueError("min_time_margin_sec must be non-negative")
        if est_tokens_per_step < 0:
            raise ValueError("est_tokens_per_step must be non-negative")
        if min_cost_margin_usd < 0.0:
            raise ValueError("min_cost_margin_usd must be non-negative")
        self.enabled = enabled
        self.min_time_margin_sec = min_time_margin_sec
        self.est_tokens_per_step = est_tokens_per_step
        self.min_cost_margin_usd = min_cost_margin_usd

    @staticmethod
    def resolve_effective_hard_cap_bytes(budget: Any | None) -> int:
        """Compute min(32768, budget.max_input_bytes), defaulting strictly to 32,000 bytes."""
        max_input_bytes: int | None = None
        if budget is not None:
            candidate = getattr(budget, "max_input_bytes", None)
            if candidate is None:
                pricing = getattr(budget, "pricing", None)
                candidate = getattr(pricing, "max_input_bytes", None)
            if isinstance(candidate, int) and not isinstance(candidate, bool) and candidate > 0:
                max_input_bytes = candidate
        return compute_effective_hard_cap_bytes(max_input_bytes)

    def check_critical_path(
        self,
        budget: BudgetControllerView | Any | None,
        *,
        min_steps_needed: int,
        phase: str = "EXECUTION",
    ) -> FeasibilityDecision:
        eff_cap = self.resolve_effective_hard_cap_bytes(budget)
        if not self.enabled or budget is None:
            return FeasibilityDecision(
                feasible=True,
                required_steps=min_steps_needed,
                effective_hard_cap_bytes=eff_cap,
            )

        max_steps = int(getattr(budget, "max_steps", 0))
        steps_used = int(getattr(budget, "steps_used", 0))
        remaining_steps = max(0, max_steps - steps_used)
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
                    f"but only {remaining_steps} step(s) remain (max_steps={max_steps})"
                ),
                remaining_steps=remaining_steps,
                required_steps=min_steps_needed,
                effective_hard_cap_bytes=eff_cap,
            )

        # Clamp remaining wall-clock to L2 hard ceiling so planner can never relax 300s cap
        raw_remaining_sec = float(budget.remaining_sec())
        remaining_sec = min(raw_remaining_sec, float(L2_HARD_MAX_TIMEOUT_SEC))
        if remaining_sec <= self.min_time_margin_sec:
            return FeasibilityDecision(
                feasible=False,
                diagnostic_code="RESOURCE_TIMEOUT_IMMINENT",
                reason=(
                    f"{phase}: remaining wall-clock {remaining_sec:.3f}s <= "
                    f"safety margin {self.min_time_margin_sec}s"
                ),
                remaining_steps=remaining_steps,
                required_steps=min_steps_needed,
                effective_hard_cap_bytes=eff_cap,
            )

        # Clamp remaining tokens to L2 100k hard ceiling
        raw_remaining_tokens = int(budget.remaining_tokens())
        remaining_tokens = min(raw_remaining_tokens, L2_HARD_MAX_TOKENS)
        min_tokens_needed = min_steps_needed * self.est_tokens_per_step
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
                effective_hard_cap_bytes=eff_cap,
            )

        # Check remaining USD cost if exposed on budget view (clamped to L2 USD 0.50 cap).
        # Prefer authoritative A02 TaskBudgetController.remaining_usd(); fall back to
        # legacy remaining_cost_usd() for backward compatibility with existing read-only views.
        remaining_cost_fn = getattr(budget, "remaining_usd", None)
        if not callable(remaining_cost_fn):
            remaining_cost_fn = getattr(budget, "remaining_cost_usd", None)
        if callable(remaining_cost_fn):
            remaining_cost = min(float(remaining_cost_fn()), float(L2_HARD_MAX_COST_USD))
            if remaining_cost < self.min_cost_margin_usd or remaining_cost < 0.0:
                return FeasibilityDecision(
                    feasible=False,
                    diagnostic_code="RESOURCE_BUDGET_INSUFFICIENT_COST",
                    reason=f"{phase}: remaining cost USD {remaining_cost:.6f} below required margin",
                    remaining_steps=remaining_steps,
                    required_steps=min_steps_needed,
                    effective_hard_cap_bytes=eff_cap,
                )

        return FeasibilityDecision(
            feasible=True,
            remaining_steps=remaining_steps,
            required_steps=min_steps_needed,
            effective_hard_cap_bytes=eff_cap,
        )


__all__ = ["ResourceGuard", "R4_DEFAULT_MAX_INPUT_BYTES"]
