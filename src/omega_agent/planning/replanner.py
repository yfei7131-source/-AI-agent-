"""T02 Replanner implementing A03.ReplannerContract.

Provides failure classification, LoopGuard enforcement, monotonic plan_version
local DAG replanning with strict DONE & committed side_effect_id preservation,
and budget-aware honest failure termination.
"""

from __future__ import annotations

import pathlib
from typing import Any

from .loop_guard import (
    DETERMINISTIC_PERMANENT_ERRORS,
    SECURITY_OR_BUDGET_FATAL_ERRORS,
    TRANSIENT_RETRYABLE_ERRORS,
    LoopGuard,
)
from .models import (
    BudgetControllerView,
    ExecutionPlan,
    FailureClass,
    LoopDecision,
    ModelDecision,
    PlanStep,
    ReplanOutcome,
    ToolOutcome,
)
from .resource_guard import ResourceGuard


def match_relocated_file(missing_path: str, workspace_files: list[str]) -> str | None:
    """Find best relocated/versioned match for a missing file from read-only list_files output."""
    target = pathlib.PurePosixPath(missing_path.replace("\\", "/"))
    stem = target.stem.lower()
    suffix = target.suffix.lower()
    candidates: list[str] = []
    for f in workspace_files:
        p = pathlib.PurePosixPath(f.replace("\\", "/"))
        if p.suffix.lower() != suffix:
            continue
        if p.name.lower() == target.name.lower():
            return f
        if stem and stem in p.stem.lower():
            candidates.append(f)
    return sorted(candidates)[0] if candidates else None


class Replanner:
    """Implements A03.ReplannerContract: classify_failure, check_loop_guard, replan_local."""

    def __init__(
        self,
        *,
        resource_guard: ResourceGuard | None = None,
        model_id: str = "deterministic-replanner-v0.5",
    ) -> None:
        self.resource_guard = resource_guard or ResourceGuard(enabled=True)
        self.model_id = model_id

    @staticmethod
    def classify_failure(tool_outcome: ToolOutcome) -> FailureClass:
        """Classify ToolOutcome into SECURITY_OR_BUDGET_FATAL, PERMANENT, or TRANSIENT."""
        err = tool_outcome.error_code or ""
        if tool_outcome.status == "DENIED" or err in SECURITY_OR_BUDGET_FATAL_ERRORS:
            return FailureClass.SECURITY_OR_BUDGET_FATAL
        if err in TRANSIENT_RETRYABLE_ERRORS:
            return FailureClass.TRANSIENT
        if err in DETERMINISTIC_PERMANENT_ERRORS:
            return FailureClass.PERMANENT
        return FailureClass.PERMANENT

    @staticmethod
    def check_loop_guard(
        loop_state: LoopGuard,
        tool_name: str,
        canonical_arguments: dict[str, Any],
        *,
        budget_view: BudgetControllerView | Any | None = None,
    ) -> LoopDecision:
        budget_max_retries = getattr(budget_view, "max_retries", None) if budget_view is not None else None
        return loop_state.check(tool_name, canonical_arguments, budget_max_retries=budget_max_retries)

    def _abort_outcome(
        self,
        plan: ExecutionPlan,
        loop_state: LoopGuard,
        *,
        diagnostic_code: str,
        rationale: str,
    ) -> ReplanOutcome:
        return ReplanOutcome(
            revised=False,
            plan=plan,
            revision=None,
            loop_suppression_events=list(loop_state.suppression_events),
            abort_decision=ModelDecision(
                action="ABORT",
                rationale=rationale,
                diagnostic_code=diagnostic_code,
                claimed_success=False,
                cost_usd=0.0,
                model_id=self.model_id,
                plan_revision_id=f"plan-v{plan.plan_version}",
            ),
            rationale=rationale,
        )

    def replan_local(
        self,
        plan: ExecutionPlan,
        failed_step: PlanStep,
        tool_outcome: ToolOutcome,
        workspace_inventory: list[str],
        loop_state: LoopGuard,
        budget_view: BudgetControllerView | Any | None = None,
    ) -> ReplanOutcome:
        """Locally revise ONLY the failed step while preserving all DONE steps & side_effect_ids."""
        failure_class = self.classify_failure(tool_outcome)
        err = tool_outcome.error_code or failed_step.last_error_code or "UNKNOWN"

        # 1. Never retry or bypass R2/R3 security denials or fatal budget/persistence errors
        if failure_class == FailureClass.SECURITY_OR_BUDGET_FATAL:
            return self._abort_outcome(
                plan,
                loop_state,
                diagnostic_code=f"SECURITY_OR_BUDGET_FATAL:{err}",
                rationale=(
                    f"Refusing to retry or bypass security/budget/approval denial "
                    f"({tool_outcome.status}/{err}) on step {failed_step.step_id}"
                ),
            )

        # 2. Check remaining budget before spending more steps on local replanning
        min_steps_after = max(2, plan.remaining_critical_steps() + 2)
        feas = self.resource_guard.check_critical_path(
            budget_view,
            min_steps_needed=min_steps_after,
            phase="REPLAN",
        )
        if not feas.feasible:
            return self._abort_outcome(
                plan,
                loop_state,
                diagnostic_code=feas.diagnostic_code or "RESOURCE_BUDGET_INSUFFICIENT_STEPS",
                rationale=feas.reason,
            )

        # Respect A02/A01 task max_retries ceiling before scheduling another retry
        retries_used = int(getattr(budget_view, "retries_used", 0)) if budget_view is not None else 0
        max_retries = getattr(budget_view, "max_retries", None) if budget_view is not None else None

        # 3. Case A: FILE_NOT_FOUND on read_file -> match relocated file or insert read-only list_files
        if err == "FILE_NOT_FOUND" and failed_step.tool_name == "read_file":
            missing_p = str(failed_step.arguments.get("path", ""))
            found = match_relocated_file(missing_p, workspace_inventory)
            if found and found != missing_p:
                ld = self.check_loop_guard(loop_state, "read_file", {"path": found}, budget_view=budget_view)
                if ld.allowed:
                    rev = plan.local_replace_step(
                        failed_step_id=failed_step.step_id,
                        new_arguments={"path": found},
                        reason=f"relocate_missing_file:{missing_p}->{found}",
                        trigger_call_id=tool_outcome.call_id,
                    )
                    return ReplanOutcome(
                        revised=True,
                        plan=plan,
                        revision=rev,
                        loop_suppression_events=list(loop_state.suppression_events),
                        rationale=f"Locally replanned {failed_step.step_id}: {missing_p} -> {found}",
                    )

            if not failed_step.metadata.get("relocation_list_attempted"):
                failed_step.metadata["relocation_list_attempted"] = True
                list_step = PlanStep(
                    step_id=f"discover_for_{failed_step.step_id}",
                    kind="list_relocate",
                    tool_name="list_files",
                    arguments={"path": "."},
                    metadata={"relocate_for_step": failed_step.step_id, "missing_path": missing_p},
                )
                rev = plan.local_replace_step(
                    failed_step_id=failed_step.step_id,
                    inserted_prerequisite=list_step,
                    reason=f"discover_relocated_file_for:{missing_p}",
                    trigger_call_id=tool_outcome.call_id,
                )
                return ReplanOutcome(
                    revised=True,
                    plan=plan,
                    revision=rev,
                    loop_suppression_events=list(loop_state.suppression_events),
                    rationale=f"Inserted read-only list_files to locate missing {missing_p}",
                )

            return self._abort_outcome(
                plan,
                loop_state,
                diagnostic_code=f"LOCAL_REPLAN_EXHAUSTED:{err}",
                rationale=f"No relocated file candidate found for {missing_p!r}",
            )

        # 4. Case B: Endpoint failure on fetch_data -> bounded transient retry then untried fallback failover
        if failed_step.tool_name == "fetch_data":
            cur_args = dict(failed_step.arguments)
            if failure_class == FailureClass.TRANSIENT:
                within_retry_cap = max_retries is None or retries_used < int(max_retries)
                ld = self.check_loop_guard(loop_state, "fetch_data", cur_args, budget_view=budget_view)
                if within_retry_cap and ld.allowed:
                    failed_step.status = "PENDING"
                    failed_step.last_error_code = None
                    return ReplanOutcome(
                        revised=True,
                        plan=plan,
                        revision=None,
                        loop_suppression_events=list(loop_state.suppression_events),
                        rationale=f"Bounded transient retry for endpoint {cur_args.get('endpoint')}",
                    )

            for fb in failed_step.fallback_options:
                fb_args = dict(fb)
                ld = self.check_loop_guard(loop_state, "fetch_data", fb_args, budget_view=budget_view)
                if ld.allowed:
                    rev = plan.local_replace_step(
                        failed_step_id=failed_step.step_id,
                        new_arguments=fb_args,
                        reason=f"endpoint_failover:{cur_args.get('endpoint')}->{fb_args.get('endpoint')}",
                        trigger_call_id=tool_outcome.call_id,
                    )
                    return ReplanOutcome(
                        revised=True,
                        plan=plan,
                        revision=rev,
                        loop_suppression_events=list(loop_state.suppression_events),
                        rationale=f"Locally replanned endpoint failover to {fb_args.get('endpoint')}",
                    )

            return self._abort_outcome(
                plan,
                loop_state,
                diagnostic_code=f"LOCAL_REPLAN_EXHAUSTED:{err}",
                rationale=f"All fetch_data endpoints exhausted after {err}",
            )

        # 5. Generic fallback options on any other non-security step
        for fb in failed_step.fallback_options:
            fb_tool = str(fb.get("tool_name", failed_step.tool_name))
            fb_args = dict(fb.get("arguments", fb))
            ld = self.check_loop_guard(loop_state, fb_tool, fb_args, budget_view=budget_view)
            if ld.allowed:
                rev = plan.local_replace_step(
                    failed_step_id=failed_step.step_id,
                    new_tool_name=fb_tool,
                    new_arguments=fb_args,
                    reason=f"fallback_option:{failed_step.step_id}:{err}",
                    trigger_call_id=tool_outcome.call_id,
                )
                return ReplanOutcome(
                    revised=True,
                    plan=plan,
                    revision=rev,
                    loop_suppression_events=list(loop_state.suppression_events),
                    rationale=f"Applied declared fallback option for {failed_step.step_id}",
                )

        return self._abort_outcome(
            plan,
            loop_state,
            diagnostic_code=f"LOCAL_REPLAN_EXHAUSTED:{err}",
            rationale=f"Unrecoverable tool failure {err} on {failed_step.step_id}",
        )


__all__ = ["Replanner", "match_relocated_file"]
