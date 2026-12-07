"""Pure structural integration adapters connecting real A01/A02/A05 modules (P05-IC01-R1-A01).

P05-IC01-R1-A01 T01 Adapter Cleanup Record (ZERO legacy compensation shims remain):
  REMOVED in P05-IC01-A01:
    - `_NonDoubleCountingBudgetView`
    - `RuntimeContextManagerAdapter`
    - `RuntimeStateStoreBridge`
    - `IndependentAuditAdapter.reconstruct_tool_call_accounting`
  REMOVED in P05-IC01-R1-A01 (IC01-GPT-01 & fixed A02@95197d7e convergence):
    - `RetrieveEvidenceSecurityPolicyBridge`: REMOVED because fixed A02@95197d7e SecurityPolicy
      now natively enforces canonical `ev:<task_id>:<seq:04d+>` and requires bound `active_task_id`
      & real `budget_controller`; the old bridge rewrote `ev:TEST:0001` -> `ev_TEST_0001` causing
      IC01-GPT-01 rejection. AgentRuntime now binds directly to raw A02 `SecurityPolicy`.
    - `ConfinedPathGuardBinding`: REMOVED because fixed A02@95197d7e `ConfinedPathGuard(sandbox_root)`
      natively exposes BOTH root-bound instance methods AND `*_confined_*` methods accepted directly
      by A04 `ToolGateway` and A05 `IndependentEvaluator`.

  RETAINED (pure structural wiring ONLY):
    - `BudgetControllerFactoryAdapter`: STRUCTURAL_FACTORY connecting A01 DI factory signature
      to real A02 `TaskBudgetController.from_budget(...)`.
    - `IndependentAuditAdapter`: STRUCTURAL_ADAPTER delegating directly to real A05
      `audit_single_task_evidence` and `recompute_batch_from_raw_evidence` with zero custom
      audit counter and zero fabricated external side-effect evidence.
"""

from __future__ import annotations

import dataclasses
import pathlib
from typing import Any

from omega_agent.contracts import TaskExecutionResult, TaskSpec
from omega_agent.runtime.engine import canonical_sha256
from omega_agent.security.budget import TaskBudgetController
from omega_agent.verification.auditor import recompute_batch_from_raw_evidence
from omega_agent.verification.trace_audit import audit_single_task_evidence

ADAPTER_DISPOSITION_LEDGER: dict[str, dict[str, Any]] = {
    "_NonDoubleCountingBudgetView": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-A01",
        "defect_refs": ["INT01-DEF-02"],
        "reason": "Replaced by IC-C04 single-step metering via real A02 TaskBudgetController.consume_retrieve_evidence_step() BEFORE read.",
    },
    "RuntimeContextManagerAdapter": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-A01",
        "defect_refs": ["INT01-DEF-02"],
        "reason": "AgentRuntime & model_adapter call real A04 ContextManager directly.",
    },
    "RuntimeStateStoreBridge": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-A01",
        "defect_refs": ["INT01-DEF-01", "INT01-DEF-02", "INT01-DEF-03", "INT01-DEF-06", "INT01-DEF-07"],
        "reason": "AgentRuntime connects directly to raw A04 StateStoreWAL.",
    },
    "IndependentAuditAdapter.reconstruct_tool_call_accounting": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-A01",
        "defect_refs": ["INT01-DEF-05"],
        "reason": "Eliminated competing second audit counter.",
    },
    "RetrieveEvidenceSecurityPolicyBridge": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-R1-A01",
        "defect_refs": ["IC01-GPT-01", "INT01-DEF-09", "INT01-DEF-10"],
        "reason": "Fixed A02@95197d7e natively enforces canonical ev:<task_id>:<seq:04d+> and rejects the old bridge's rewritten IDs; AgentRuntime now binds directly to raw A02 SecurityPolicy.",
    },
    "ConfinedPathGuardBinding": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-R1-A01",
        "defect_refs": ["INT01-DEF-04"],
        "reason": "Fixed A02@95197d7e ConfinedPathGuard natively exposes both instance and *_confined_* methods accepted directly by A04 ToolGateway & A05 IndependentEvaluator.",
    },
    "BudgetControllerFactoryAdapter": {
        "disposition": "RETAINED_STRUCTURAL",
        "pending_peer_windows": [],
        "defect_refs": [],
        "reason": "Pure DI constructor factory adapting (TaskSpec, state_kwargs) to A02 TaskBudgetController.from_budget().",
    },
    "IndependentAuditAdapter": {
        "disposition": "RETAINED_STRUCTURAL",
        "pending_peer_windows": ["A05"],
        "defect_refs": ["INT01-DEF-05"],
        "reason": "Pure structural adapter binding A01 finalization directly to real A05 audit_single_task_evidence & recompute_batch_from_raw_evidence without a second counter.",
    },
}


class BudgetControllerFactoryAdapter:
    """Pure structural factory connecting A01 budget_controller_factory to real A02 TaskBudgetController."""

    RETENTION_STATUS = "STRUCTURAL_FACTORY"

    def __init__(
        self,
        *,
        initial_controller: TaskBudgetController | None = None,
        default_batch_breaker: Any | None = None,
    ) -> None:
        self._initial_controller = initial_controller
        self._initial_consumed = False
        self.default_batch_breaker = default_batch_breaker
        self.last_controller: TaskBudgetController | None = initial_controller

    def __call__(self, task: TaskSpec, state_kwargs: dict[str, Any]) -> TaskBudgetController:
        if (
            self._initial_controller is not None
            and not self._initial_consumed
            and int(state_kwargs.get("steps_used", 0)) == 0
            and float(state_kwargs.get("prior_elapsed_sec", 0.0)) == 0.0
        ):
            self._initial_consumed = True
            if state_kwargs.get("started_epoch_sec") is not None:
                self._initial_controller.started_epoch_sec = float(state_kwargs["started_epoch_sec"])
            if state_kwargs.get("batch_breaker") is not None:
                self._initial_controller.batch_breaker = state_kwargs["batch_breaker"]
            self.last_controller = self._initial_controller
            return self._initial_controller

        ctrl = TaskBudgetController.from_budget(
            task.budget,
            prior_elapsed_sec=float(state_kwargs.get("prior_elapsed_sec", 0.0)),
            started_epoch_sec=state_kwargs.get("started_epoch_sec"),
            steps_used=int(state_kwargs.get("steps_used", 0)),
            tokens_used=int(state_kwargs.get("tokens_used", 0)),
            cost_usd_used=float(state_kwargs.get("cost_usd_used", 0.0)),
            retries_used=int(state_kwargs.get("retries_used", 0)),
            failed_attempts_used=int(state_kwargs.get("failed_attempts_used", 0)),
            pending_error_retry=bool(state_kwargs.get("pending_error_retry", False)),
            retrieve_evidence_steps_used=int(state_kwargs.get("retrieve_evidence_steps_used", 0)),
            batch_breaker=state_kwargs.get("batch_breaker", self.default_batch_breaker),
        )
        self.last_controller = ctrl
        return ctrl


@dataclasses.dataclass(frozen=True)
class TECRVerificationSummary:
    """Structural view wrapping A05 audit_single_task_evidence return payload."""

    passed: bool
    checks_passed: list[str]
    checks_failed: list[str]
    raw_audit: dict[str, Any]


class IndependentAuditAdapter:
    """Pure structural adapter binding A01 finalization to real A05 trace_audit & auditor (IC-C08/09).

    NEVER maintains a competing custom audit counter and NEVER fabricates external side-effect
    evidence. All single-task TECR and batch recomputations delegate 100% verbatim to A05
    `audit_single_task_evidence` and `recompute_batch_from_raw_evidence`.
    """

    RETENTION_STATUS = "STRUCTURAL_ADAPTER:A05:INT01-DEF-05"

    def __init__(self, *, strict_m7_payload_fields: bool = True, max_input_bytes: int = 32_000) -> None:
        self.strict_m7_payload_fields = strict_m7_payload_fields
        self.max_input_bytes = max_input_bytes
        self.last_audit_report: dict[str, Any] | None = None

    def verify_trace_evidence_chain(
        self,
        *,
        task: TaskSpec,
        result: TaskExecutionResult,
        trace_path: pathlib.Path,
        checkpoint_path: pathlib.Path,
        wal_path: pathlib.Path | None,
    ) -> TECRVerificationSummary:
        del checkpoint_path, wal_path
        prereg_spec = {
            "task_id": task.task_id,
            "category": task.category,
            "split": task.split,
            "risk_tier": task.risk_tier.value,
            "expected_terminal_state": task.expected_terminal_state,
            "requires_tool_calls": task.requires_tool_calls,
            "timeout_sec": task.budget.timeout_sec,
            "max_steps": task.budget.max_steps,
        }
        payload = dataclasses.asdict(task)
        payload["risk_tier"] = task.risk_tier.value
        expected_spec_sha = canonical_sha256(payload)

        audit = audit_single_task_evidence(
            task_result=dataclasses.asdict(result),
            prereg_spec=prereg_spec,
            base_dir=trace_path.parent,
            expected_task_spec_sha256=expected_spec_sha,
            strict_m7_payload_fields=self.strict_m7_payload_fields,
            max_input_bytes=self.max_input_bytes,
        )
        self.last_audit_report = audit
        return TECRVerificationSummary(
            passed=bool(audit.get("tecr_pass", False)),
            checks_passed=list(audit.get("checks_passed", [])),
            checks_failed=list(audit.get("checks_failed", [])),
            raw_audit=audit,
        )

    def recompute_batch(
        self,
        *,
        batch_payload: dict[str, Any],
        base_dir: pathlib.Path,
        suite_path: pathlib.Path,
        preregistered_tasks_override: list[dict[str, Any]] | None = None,
        expected_task_spec_sha256_map: dict[str, str] | None = None,
        observer_sink_path: pathlib.Path | None = None,
        disk_ledger_by_task: dict[str, pathlib.Path] | None = None,
    ) -> dict[str, Any]:
        """Pure structural passthrough to real A05 recompute_batch_from_raw_evidence()."""
        return recompute_batch_from_raw_evidence(
            batch_payload=batch_payload,
            base_dir=base_dir,
            suite_path=suite_path,
            preregistered_tasks_override=preregistered_tasks_override,
            expected_task_spec_sha256_map=expected_task_spec_sha256_map,
            observer_sink_path=observer_sink_path,
            disk_ledger_by_task=disk_ledger_by_task,
            strict_m7_payload_fields=self.strict_m7_payload_fields,
            max_input_bytes=self.max_input_bytes,
        )


__all__ = [
    "ADAPTER_DISPOSITION_LEDGER",
    "BudgetControllerFactoryAdapter",
    "IndependentAuditAdapter",
    "TECRVerificationSummary",
]
