"""Focus #2 & #3: Explicit DAG planner with cycle validation and local failure replanning (A02)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .contracts import PlanRevision, PlanStep


class CyclicPlanError(ValueError):
    """Raised when a plan DAG contains a dependency cycle or unresolved dependency."""


@dataclass
class ExecutionPlan:
    """Versioned explicit DAG of executable steps with dependency closure & revision history."""

    plan_version: int = 1
    steps: dict[str, PlanStep] = field(default_factory=dict)
    step_order: list[str] = field(default_factory=list)
    revisions: list[PlanRevision] = field(default_factory=list)

    def add_step(self, step: PlanStep) -> None:
        if step.step_id in self.steps:
            raise ValueError(f"Duplicate step_id in plan: {step.step_id}")
        self.steps[step.step_id] = step
        self.step_order.append(step.step_id)

    def validate_and_toposort(self) -> list[str]:
        """Validate dependency closure and return Kahn topological order; raises CyclicPlanError on cycle."""
        for sid, step in self.steps.items():
            for dep in step.depends_on:
                if dep not in self.steps:
                    raise CyclicPlanError(f"Step {sid!r} depends on unknown step {dep!r}")

        in_degree: dict[str, int] = {sid: 0 for sid in self.step_order}
        children: dict[str, list[str]] = {sid: [] for sid in self.step_order}
        for sid in self.step_order:
            for dep in self.steps[sid].depends_on:
                children[dep].append(sid)
                in_degree[sid] += 1

        # Preserve deterministic insertion order among ready nodes
        ready = deque(sid for sid in self.step_order if in_degree[sid] == 0)
        ordered: list[str] = []
        while ready:
            cur = ready.popleft()
            ordered.append(cur)
            for nxt in children[cur]:
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    ready.append(nxt)

        if len(ordered) != len(self.steps):
            cyclic = [sid for sid, deg in in_degree.items() if deg > 0]
            raise CyclicPlanError(f"Plan DAG contains dependency cycle involving: {cyclic}")
        return ordered

    def next_ready_step(self) -> PlanStep | None:
        """Return first PENDING step in topological order whose dependencies are all DONE."""
        for sid in self.validate_and_toposort():
            step = self.steps[sid]
            if step.status != "PENDING":
                continue
            if all(self.steps[d].status == "DONE" for d in step.depends_on):
                return step
        return None

    def done_step_ids(self) -> list[str]:
        return [sid for sid in self.step_order if self.steps[sid].status == "DONE"]

    def pending_step_ids(self) -> list[str]:
        return [sid for sid in self.step_order if self.steps[sid].status == "PENDING"]

    def all_done(self) -> bool:
        return all(step.status in {"DONE", "SKIPPED"} for step in self.steps.values())

    def remaining_critical_steps(self) -> int:
        return sum(1 for step in self.steps.values() if step.status == "PENDING")

    def local_replace_step(
        self,
        *,
        failed_step_id: str,
        new_arguments: dict[str, Any] | None = None,
        new_tool_name: str | None = None,
        inserted_prerequisite: PlanStep | None = None,
        reason: str,
    ) -> PlanRevision:
        """Locally revise ONLY the failed node (plus optional prerequisite), preserving all DONE nodes."""
        if failed_step_id not in self.steps:
            raise KeyError(f"Unknown step_id for local replan: {failed_step_id}")

        preserved_done = self.done_step_ids()
        target = self.steps[failed_step_id]
        added: list[str] = []

        if inserted_prerequisite is not None:
            if inserted_prerequisite.step_id not in self.steps:
                self.steps[inserted_prerequisite.step_id] = inserted_prerequisite
                idx = self.step_order.index(failed_step_id)
                self.step_order.insert(idx, inserted_prerequisite.step_id)
                added.append(inserted_prerequisite.step_id)
            if inserted_prerequisite.step_id not in target.depends_on:
                target.depends_on.append(inserted_prerequisite.step_id)

        if new_tool_name is not None:
            target.tool_name = new_tool_name
        if new_arguments is not None:
            target.arguments = dict(new_arguments)
        target.status = "PENDING"
        target.last_error_code = None

        # Verify revised DAG remains strictly acyclic
        self.validate_and_toposort()

        old_v = self.plan_version
        self.plan_version += 1
        rev = PlanRevision(
            from_version=old_v,
            to_version=self.plan_version,
            trigger_step_id=failed_step_id,
            reason=reason,
            preserved_done_steps=preserved_done,
            replaced_steps=[failed_step_id],
            added_steps=added,
        )
        self.revisions.append(rev)
        return rev

    def append_repair_steps(
        self,
        *,
        trigger_step_id: str,
        new_steps: list[PlanStep],
        reason: str,
    ) -> PlanRevision:
        """Append bounded self-correction steps while preserving all previously completed work."""
        preserved_done = self.done_step_ids()
        added: list[str] = []
        for s in new_steps:
            self.add_step(s)
            added.append(s.step_id)
        self.validate_and_toposort()
        old_v = self.plan_version
        self.plan_version += 1
        rev = PlanRevision(
            from_version=old_v,
            to_version=self.plan_version,
            trigger_step_id=trigger_step_id,
            reason=reason,
            preserved_done_steps=preserved_done,
            replaced_steps=[],
            added_steps=added,
        )
        self.revisions.append(rev)
        return rev

    def summary_list(self) -> list[str]:
        return [
            f"{sid}:{self.steps[sid].tool_name}({','.join(self.steps[sid].depends_on) or 'root'})"
            for sid in self.validate_and_toposort()
        ]
