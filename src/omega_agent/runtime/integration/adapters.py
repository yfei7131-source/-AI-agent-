"""Thin structural & PENDING_PEER binding adapters connecting real A01/A02/A04/A05 modules (P05-IC01-A01).

P05-IC01-A01 T06 Adapter Cleanup Record:
  REMOVED (eliminated at A01 source; zero compensation shims remain for A01 defects):
    - `_NonDoubleCountingBudgetView`: eliminated via IC-C04 single-step metering in
      `AgentRuntime` / `model_adapter.py` using real A02 `consume_retrieve_evidence_step()`.
    - `RuntimeContextManagerAdapter`: eliminated; `AgentRuntime` & `model_adapter.py` now
      invoke real A04 `ContextManager.build_context_packet`, `ingest_tool_outcome`, and
      `retrieve_evidence` directly (INT01-DEF-02).
    - `RuntimeStateStoreBridge`: eliminated; `AgentRuntime` now binds directly to RAW A04
      `StateStoreWAL` without duplicate tool event deferral (INT01-DEF-01), without
      `cancellation_requested` folding (INT01-DEF-03), without post-hoc hash rewriting
      (INT01-DEF-06), without CF-07 fallback patching (INT01-DEF-02), and without
      `OrderedRecoveryResult` dict conversion (INT01-DEF-07).
    - `IndependentAuditAdapter.reconstruct_tool_call_accounting`: removed duplicate second
      audit counter (INT01-DEF-05 / IC-C08/09).

  RETAINED (pure structural wiring or verified PENDING_PEER waiting on frozen A02/A04/A05):
    - `ConfinedPathGuardBinding`: PENDING_PEER (A02/A04, INT01-DEF-04). Zero-bypass dual-surface
      binding exposing both module-level `*_confined_*` and instance methods delegating verbatim
      to A02 POSIX primitives (`dir_fd`, `O_NOFOLLOW`, `O_NONBLOCK`, `fstat`).
    - `RetrieveEvidenceSecurityPolicyBridge`: PENDING_PEER (A02/A04, INT01-DEF-09 & INT01-DEF-10).
      Maps ONLY exact same-task `^ev:<active_task_id>:[0-9]{4}$` for pinned A02@8b5849ca regex
      and supplies bound `active_task_id`; forwards all cross-task/malformed IDs unmodified.
    - `BudgetControllerFactoryAdapter`: STRUCTURAL_FACTORY connecting A01 DI factory signature
      to real A02 `TaskBudgetController.from_budget(...)`.
    - `IndependentAuditAdapter`: STRUCTURAL_ADAPTER delegating directly to real A05
      `audit_single_task_evidence` and `recompute_batch_from_raw_evidence` with zero custom
      audit counter and zero fabricated external side-effect evidence.
"""

from __future__ import annotations

import dataclasses
import pathlib
import re
from typing import Any

from omega_agent.contracts import TaskExecutionResult, TaskSpec
from omega_agent.runtime.engine import canonical_sha256
from omega_agent.security import path_guard as a02_path_guard
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.path_guard import ConfinedPathGuard
from omega_agent.verification.auditor import recompute_batch_from_raw_evidence
from omega_agent.verification.trace_audit import audit_single_task_evidence

ADAPTER_DISPOSITION_LEDGER: dict[str, dict[str, Any]] = {
    "_NonDoubleCountingBudgetView": {
        "disposition": "REMOVED",
        "defect_refs": ["INT01-DEF-02"],
        "reason": "Replaced by IC-C04 single-step metering via real A02 TaskBudgetController.consume_retrieve_evidence_step() BEFORE read.",
    },
    "RuntimeContextManagerAdapter": {
        "disposition": "REMOVED",
        "defect_refs": ["INT01-DEF-02"],
        "reason": "AgentRuntime & model_adapter now call real A04 ContextManager build_context_packet, ingest_tool_outcome, and retrieve_evidence directly.",
    },
    "RuntimeStateStoreBridge": {
        "disposition": "REMOVED",
        "defect_refs": ["INT01-DEF-01", "INT01-DEF-02", "INT01-DEF-03", "INT01-DEF-06", "INT01-DEF-07"],
        "reason": "All 5 compensation branches fixed at A01 source; AgentRuntime now connects directly to raw A04 StateStoreWAL.",
    },
    "IndependentAuditAdapter.reconstruct_tool_call_accounting": {
        "disposition": "REMOVED",
        "defect_refs": ["INT01-DEF-05"],
        "reason": "Eliminated competing second audit counter; IndependentAuditAdapter now performs pure structural delegation to A05.",
    },
    "ConfinedPathGuardBinding": {
        "disposition": "RETAINED_PENDING_PEER",
        "pending_peer_windows": ["A02", "A04"],
        "defect_refs": ["INT01-DEF-04"],
        "reason": "Pinned A02@8b5849ca ConfinedPathGuard instance vs pinned A04@27e0be10 module-level *_confined_* protocol; zero-bypass verbatim delegation.",
    },
    "RetrieveEvidenceSecurityPolicyBridge": {
        "disposition": "RETAINED_PENDING_PEER",
        "pending_peer_windows": ["A02", "A04"],
        "defect_refs": ["INT01-DEF-09", "INT01-DEF-10"],
        "reason": "Pinned A02@8b5849ca regex rejects ':' in A04 ev:<task_id>:<seq> IDs and pinned A04@27e0be10 omits active_task_id; forwards cross-task/malformed IDs unmodified.",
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


class ConfinedPathGuardBinding:
    """Dual-surface real binding for A02.ConfinedPathGuardContract (PENDING_PEER: A02/A04 INT01-DEF-04).

    Exposes BOTH:
      1. The module-level `*_confined_*` contract expected by pinned A04.ToolGatewayContract and
         A05.EvaluatorContract (delegating verbatim to `omega_agent.security.path_guard.*`).
      2. The sandbox-root-bound `ConfinedPathGuard` instance methods (`read_bytes`, `write_text`,
         `snapshot_dir_sha256`, `open_dir_fd`, `read_text`, `sha256_file`, `path_exists`).

    Never bypasses dir_fd, O_NOFOLLOW, O_NONBLOCK, O_DIRECTORY, fstat(S_ISREG), timeout_sec,
    or cooperative cancel_token checks.
    """

    INTERFACE_ID = a02_path_guard.INTERFACE_ID
    INTERFACE_VERSION = a02_path_guard.INTERFACE_VERSION
    RETENTION_STATUS = "PENDING_PEER:A02/A04:INT01-DEF-04"

    def __init__(self, sandbox_root: pathlib.Path | str) -> None:
        self.module = a02_path_guard
        self.instance = ConfinedPathGuard(sandbox_root)
        self.sandbox_root = self.instance.sandbox_root

    # --- Module-level ConfinedPathGuardContract surface (used by A04 ToolGateway & A05 Evaluator) ---

    def posix_confinement_supported(self) -> tuple[bool, str]:
        return a02_path_guard.posix_confinement_supported()

    def validate_relative_parts(self, rel_path: str) -> list[str]:
        return a02_path_guard.validate_relative_parts(rel_path)

    def open_confined_dir_fd(
        self,
        sandbox_root: pathlib.Path,
        dir_parts: list[str],
        create: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int:
        return a02_path_guard.open_confined_dir_fd(
            sandbox_root,
            dir_parts,
            create=create,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def read_confined_bytes(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        max_bytes: int = 8 * 1024 * 1024,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> bytes:
        return a02_path_guard.read_confined_bytes(
            sandbox_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def read_confined_text(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        max_bytes: int = 8 * 1024 * 1024,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str:
        return a02_path_guard.read_confined_text(
            sandbox_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def write_confined_text(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        content: str,
        append: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int:
        return a02_path_guard.write_confined_text(
            sandbox_root,
            rel_path,
            content,
            append=append,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def sha256_confined_file(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str:
        return a02_path_guard.sha256_confined_file(
            sandbox_root,
            rel_path,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def confined_path_exists(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> bool:
        return a02_path_guard.confined_path_exists(
            sandbox_root,
            rel_path,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    def snapshot_confined_dir_sha256(
        self,
        sandbox_root: pathlib.Path,
        rel_subdir: str = ".",
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> dict[str, str]:
        return a02_path_guard.snapshot_confined_dir_sha256(
            sandbox_root,
            rel_subdir=rel_subdir,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )

    # --- Root-bound ConfinedPathGuard instance surface ---

    def open_dir_fd(
        self,
        dir_parts: list[str],
        create: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int:
        return self.instance.open_dir_fd(
            dir_parts, create=create, timeout_sec=timeout_sec, cancel_token=cancel_token
        )

    def read_bytes(
        self,
        rel_path: str,
        max_bytes: int = 8 * 1024 * 1024,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> bytes:
        return self.instance.read_bytes(
            rel_path, max_bytes=max_bytes, timeout_sec=timeout_sec, cancel_token=cancel_token
        )

    def read_text(
        self,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str:
        return self.instance.read_text(
            rel_path, max_bytes=max_bytes, timeout_sec=timeout_sec, cancel_token=cancel_token
        )

    def write_text(
        self,
        rel_path: str,
        content: str,
        append: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int:
        return self.instance.write_text(
            rel_path, content, append=append, timeout_sec=timeout_sec, cancel_token=cancel_token
        )

    def sha256_file(
        self,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str:
        return self.instance.sha256_file(
            rel_path, max_bytes=max_bytes, timeout_sec=timeout_sec, cancel_token=cancel_token
        )

    def path_exists(
        self,
        rel_path: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> bool:
        return self.instance.path_exists(
            rel_path, timeout_sec=timeout_sec, cancel_token=cancel_token
        )

    def snapshot_dir_sha256(
        self,
        rel_subdir: str = ".",
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> dict[str, str]:
        return self.instance.snapshot_dir_sha256(
            rel_subdir=rel_subdir,
            max_bytes=max_bytes,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )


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


class RetrieveEvidenceSecurityPolicyBridge:
    """Zero-bypass RETRIEVE_EVIDENCE admission bridge (PENDING_PEER: A02/A04 INT01-DEF-09, INT01-DEF-10).

    Retained strictly while pinned A02@8b5849ca & A04@27e0be10 await peer convergence:
      - INT01-DEF-09 (A02): A02 SecurityPolicy._SAFE_EVIDENCE_ID_RE forbids ':' while A04
        TaskEvidenceStore issues `ev:<task_id>:<seq:04d>`. ONLY exact same-task IDs matching
        `^ev:<active_task_id>:[0-9]{4}$` are bijectively mapped to `ev_<active_task_id>_<seq>`
        for A02 regex validation; ALL cross-task, traversal, or malformed IDs are forwarded
        UNMODIFIED so A02 fails closed.
      - INT01-DEF-10 (A04): Pinned A04 ContextManager.retrieve_evidence omits `active_task_id`
        when calling A02 SecurityPolicy directly.
    """

    RETENTION_STATUS = "PENDING_PEER:A02/A04:INT01-DEF-09,INT01-DEF-10"

    def __init__(self, security_policy: Any, *, active_task_id: str) -> None:
        if security_policy is None or not callable(
            getattr(security_policy, "evaluate_retrieve_evidence_admission", None)
        ):
            raise TypeError("Expected real A02 SecurityPolicy with evaluate_retrieve_evidence_admission()")
        self.security_policy = security_policy
        self.active_task_id = active_task_id
        self._a04_exact_id_re = re.compile(rf"^ev:{re.escape(active_task_id)}:([0-9]{{4}})$")

    def evaluate_retrieve_evidence_admission(
        self,
        *,
        supports_context_packet: bool,
        context_manager_attached: bool,
        request_task_id: str,
        evidence_id: str,
        requested_slice_bytes: int,
        remaining_steps: int,
        active_task_id: str | None = None,
        effective_hard_cap_bytes: int | None = None,
        **extra_kwargs: Any,
    ) -> Any:
        eff_active_task = active_task_id if active_task_id is not None else self.active_task_id
        policy_eid = evidence_id
        if isinstance(evidence_id, str) and request_task_id == eff_active_task == self.active_task_id:
            m = self._a04_exact_id_re.fullmatch(evidence_id)
            if m is not None:
                policy_eid = f"ev_{self.active_task_id}_{m.group(1)}"
        kwargs: dict[str, Any] = {
            "supports_context_packet": supports_context_packet,
            "context_manager_attached": context_manager_attached,
            "active_task_id": eff_active_task,
            "request_task_id": request_task_id,
            "evidence_id": policy_eid,
            "requested_slice_bytes": requested_slice_bytes,
            "remaining_steps": remaining_steps,
        }
        if effective_hard_cap_bytes is not None:
            kwargs["max_input_bytes"] = effective_hard_cap_bytes
        for k in ("permission_tier", "mutates", "budget_controller", "cancel_token", "task_terminal_state"):
            if k in extra_kwargs:
                kwargs[k] = extra_kwargs[k]
        return self.security_policy.evaluate_retrieve_evidence_admission(**kwargs)

    def evaluate_tool_precheck(self, **kwargs: Any) -> Any:
        return self.security_policy.evaluate_tool_precheck(**kwargs)

    def classify_risk(self, *args: Any, **kwargs: Any) -> Any:
        return self.security_policy.classify_risk(*args, **kwargs)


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
    "ConfinedPathGuardBinding",
    "IndependentAuditAdapter",
    "RetrieveEvidenceSecurityPolicyBridge",
    "TECRVerificationSummary",
]
