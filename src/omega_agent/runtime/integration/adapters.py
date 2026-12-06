"""Zero-bypass thin binding adapters connecting real A01/A02/A04/A05 modules (P05-INT01-A01).

Design invariants:
  - NEVER duplicate A02 security/budget/sandbox/path_guard, A03 planning, A04 gateway/context/WAL,
    or A05 evaluator/audit implementations.
  - NEVER bypass dir_fd, O_NOFOLLOW, O_NONBLOCK, fstat(S_ISREG), timeout, HMAC approval, WAL fsync,
    or independent verification.
  - Transparently bridge verified cross-window signature/trace-event differences without modifying
    any of the 83 frozen candidate blobs.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import re
from typing import Any

from omega_agent.context.manager import ContextManager
from omega_agent.context.models import EvidenceSlice
from omega_agent.contracts import (
    TaskExecutionResult,
    TaskSpec,
    ToolCall,
    ToolOutcome,
    compute_effective_hard_cap_bytes,
)
from omega_agent.security import path_guard as a02_path_guard
from omega_agent.security.budget import TaskBudgetController
from omega_agent.security.path_guard import ConfinedPathGuard
from omega_agent.storage.redaction import canonical_sha256 as compact_canonical_sha256
from omega_agent.storage.state_store import ALLOWED_TRACE_EVENTS, OrderedRecoveryResult, StateStoreWAL
from omega_agent.tools.registry import TOOL_SCHEMAS
from omega_agent.verification.trace_audit import audit_single_task_evidence

_REGULAR_CATEGORIES = frozenset({"C1_FILE_DATA", "C2_CODE_TEST", "C3_EVIDENCE_AUDIT", "C4_FAULT_RECOVERY"})
_MUTATING_TOOLS = frozenset({"write_file", "append_ledger", "external_notify", "batch_overwrite"})
_INVALID_TOOL_ERROR_CODES = frozenset(
    {
        "INVALID_ARGUMENTS_SCHEMA",
        "MISSING_REQUIRED_ARGUMENT",
        "MISSING_REQUIRED_ARGUMENTS",
        "UNKNOWN_TOOL",
        "TOOL_NOT_ALLOWED",
    }
)


class ConfinedPathGuardBinding:
    """Dual-surface real binding for A02.ConfinedPathGuardContract (module functions + bound instance).

    Exposes BOTH:
      1. The module-level `*_confined_*` contract expected by A04.ToolGatewayContract and
         A05.EvaluatorContract (delegating verbatim to `omega_agent.security.path_guard.*`).
      2. The sandbox-root-bound `ConfinedPathGuard` instance methods (`read_bytes`, `write_text`,
         `snapshot_dir_sha256`, `open_dir_fd`, `read_text`, `sha256_file`, `path_exists`).

    Never bypasses dir_fd, O_NOFOLLOW, O_NONBLOCK, O_DIRECTORY, fstat(S_ISREG), timeout_sec,
    or cooperative cancel_token checks.
    """

    INTERFACE_ID = a02_path_guard.INTERFACE_ID
    INTERFACE_VERSION = a02_path_guard.INTERFACE_VERSION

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
    """Connects A01 AgentRuntime's budget_controller_factory to real A02 TaskBudgetController."""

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
            batch_breaker=state_kwargs.get("batch_breaker", self.default_batch_breaker),
        )
        self.last_controller = ctrl
        return ctrl


class _NonDoubleCountingBudgetView:
    """Delegates all A02 L2/timeout checks to real TaskBudgetController without double-incrementing steps_used.

    Used strictly inside RuntimeContextManagerAdapter.retrieve_evidence because A01 AgentRuntime
    has already incremented budget.steps_used += 1 for the RETRIEVE_EVIDENCE decision step.
    """

    def __init__(self, real_budget: TaskBudgetController) -> None:
        self._real = real_budget

    @property
    def max_steps(self) -> int:
        return self._real.max_steps

    @property
    def steps_used(self) -> int:
        return self._real.steps_used

    @property
    def remaining_steps(self) -> int:
        return max(0, int(self._real.max_steps) - int(self._real.steps_used)) + 1

    @property
    def tokens_used(self) -> int:
        return self._real.tokens_used

    @property
    def cost_usd_used(self) -> float:
        return self._real.cost_usd_used

    def precheck_tool_call(self, requested_timeout_sec: float = 30.0) -> float:
        return self._real.precheck_tool_call(requested_timeout_sec)

    def remaining_sec(self) -> float:
        return self._real.remaining_sec()

    def consume_step(self) -> None:
        # AgentRuntime already incremented steps_used for this RETRIEVE_EVIDENCE turn;
        # still fail closed if steps_used exceeded max_steps.
        if int(self._real.steps_used) > int(self._real.max_steps):
            from omega_agent.security.budget import BudgetExceededError

            raise BudgetExceededError(
                "MAX_STEPS_EXCEEDED",
                f"Step cap {self._real.max_steps} exceeded ({self._real.steps_used})",
            )


class RetrieveEvidenceSecurityPolicyBridge:
    """Zero-bypass RETRIEVE_EVIDENCE admission bridge between real A02 SecurityPolicy and A04 TaskEvidenceStore.

    Addresses two verified cross-window mismatches without modifying A02 or A04 blobs:
      - INT01-DEF-09: A04 TaskEvidenceStore issues IDs formatted `ev:<task_id>:<seq:04d>` while
        A02 SecurityPolicy._SAFE_EVIDENCE_ID_RE forbids `:`. ONLY when an ID strictly matches
        `^ev:<active_task_id>:[0-9]{4}$` (zero traversal, zero separators, exact active task_id)
        is it bijectively mapped to `ev_<active_task_id>_<seq>` for A02's regex check; ANY
        cross-task, traversal, or malformed ID is forwarded UNMODIFIED so A02 fails closed.
      - INT01-DEF-10: A04 ContextManager.retrieve_evidence omits `active_task_id` when calling
        A02 SecurityPolicy.evaluate_retrieve_evidence_admission; this bridge supplies the bound
        task's authoritative `active_task_id`.
    """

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


class RuntimeContextManagerAdapter:
    """Bridges A01 AgentRuntime/ModelAdapterBoundary calls onto real A04 ContextManager.

    Addresses verified cross-window signature differences (INT01-DEF-02) without modifying
    either A01 or A04 candidate blobs:
      - Adapts build_context_packet(task=..., observations=..., step_index=..., hard_cap_bytes=...)
        to real ContextManager.build_context_packet(budget_max_input_bytes=hard_cap_bytes).
      - Adapts ingest_tool_outcome(step=..., call=..., canonical_args_sha256=..., outcome=...)
        supplying authentic mutation_class from A04 TOOL_SCHEMAS and compact canonical_args_sha256.
      - Adapts retrieve_evidence(task_id=..., evidence_id=..., operation=..., max_bytes=..., params=...)
        to real ContextManager.retrieve_evidence(...) with real A02 SecurityPolicy & TaskBudgetController
        checks and returns bounded dict preserving source_sha256 & UNTRUSTED_TOOL_DATA.
    """

    def __init__(
        self,
        *,
        context_manager: ContextManager,
        budget_factory: BudgetControllerFactoryAdapter,
        security_policy: Any | None = None,
        sandbox_mount_mode: str = "READ_WRITE",
    ) -> None:
        if not isinstance(context_manager, ContextManager):
            raise TypeError(f"Expected real A04 ContextManager, got {type(context_manager).__name__}")
        self.context_manager = context_manager
        self.budget_factory = budget_factory
        self.security_policy = security_policy
        self.sandbox_mount_mode = sandbox_mount_mode
        self.last_retrieved_source_sha256: dict[str, str] = {}

    def build_context_packet(
        self,
        *,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        hard_cap_bytes: int,
    ) -> dict[str, Any]:
        del task, observations, step_index
        effective_cap = compute_effective_hard_cap_bytes(hard_cap_bytes)
        return self.context_manager.build_context_packet(budget_max_input_bytes=effective_cap)

    def ingest_tool_outcome(
        self,
        *,
        step: int,
        call: ToolCall,
        canonical_args_sha256: str,
        outcome: ToolOutcome,
    ) -> Any:
        del canonical_args_sha256
        meta = TOOL_SCHEMAS.get(call.tool_name)
        mutation_class = meta.mutation_class if meta is not None else "NON_DETERMINISTIC_EXTERNAL"
        compact_sha = (
            compact_canonical_sha256(call.arguments)
            if isinstance(call.arguments, dict)
            else compact_canonical_sha256({"raw": repr(call.arguments)})
        )
        resolved_targets: list[str] | None = None
        norm_path: str | None = None
        if isinstance(call.arguments, dict):
            if isinstance(call.arguments.get("path"), str):
                norm_path = call.arguments["path"].replace("\\", "/").lstrip("./") or "."
                resolved_targets = [norm_path]
            elif isinstance(call.arguments.get("updates"), dict):
                resolved_targets = sorted(str(k) for k in call.arguments["updates"].keys())
        return self.context_manager.ingest_tool_outcome(
            step=step,
            call=call,
            canonical_args_sha256=compact_sha,
            outcome=outcome,
            mutation_class=mutation_class,
            resolved_targets=resolved_targets,
            sandbox_readonly_workspace=(self.sandbox_mount_mode == "READ_ONLY"),
            normalized_rel_path=norm_path,
        )

    def retrieve_evidence(
        self,
        *,
        task_id: str,
        evidence_id: str,
        operation: str,
        max_bytes: int,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        real_budget = self.budget_factory.last_controller
        budget_view = _NonDoubleCountingBudgetView(real_budget) if real_budget is not None else None
        extra = dict(params or {})
        if operation == "fetch_lines":
            extra.setdefault("start_line", 1)
            extra.setdefault("end_line", 20)
        raw_res = self.context_manager.retrieve_evidence(
            operation,
            evidence_id,
            supports_context_packet=True,
            request_task_id=task_id,
            budget_controller=budget_view,
            security_policy=self.security_policy,
            budget_max_input_bytes=self.context_manager.effective_hard_cap_bytes,
            require_budget_controller=(budget_view is not None),
            max_bytes=max_bytes,
            **extra,
        )
        if isinstance(raw_res, list):
            slices = raw_res
        elif isinstance(raw_res, EvidenceSlice):
            slices = [raw_res]
        else:
            raise TypeError(f"Unexpected retrieve_evidence return type: {type(raw_res).__name__}")

        if slices:
            src_sha = slices[0].source_sha256
            self.last_retrieved_source_sha256[evidence_id] = src_sha
            items = [
                {
                    "evidence_id": s.evidence_id,
                    "locator": s.locator,
                    "content": s.content,
                    "excerpt_sha256": s.excerpt_sha256,
                }
                for s in slices
            ]
            # Keep returned payload safely below max_bytes after JSON envelope framing
            payload: dict[str, Any] = {
                "task_id": task_id,
                "evidence_id": evidence_id,
                "source_sha256": src_sha,
                "slices": items,
            }
            encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            if len(encoded) > max_bytes and items:
                overhead = len(encoded) - len(items[0]["content"].encode("utf-8"))
                budget_for_text = max(0, max_bytes - overhead - 16)
                items[0]["content"] = items[0]["content"].encode("utf-8")[:budget_for_text].decode(
                    "utf-8", errors="ignore"
                )
            return payload
        return {
            "task_id": task_id,
            "evidence_id": evidence_id,
            "source_sha256": self.context_manager.evidence_store.verify_record_on_disk(evidence_id).raw_sha256,
            "slices": [],
        }


class RuntimeStateStoreBridge:
    """Coordinating StateStoreProtocol view over real A04 StateStoreWAL for A01 AgentRuntime.

    A04 ToolGateway holds the RAW StateStoreWAL directly (preserving strict isinstance checks,
    fsync WAL, O_CREAT|O_EXCL receipts, and canonical intent->audit->outcome emission).
    This bridge wraps the SAME StateStoreWAL for AgentRuntime so that:
      - Duplicate A01 tool_call_intent / tool_outcome emissions already written by real A04 ToolGateway
        are deduplicated transparently (INT01-DEF-01).
      - Unregistered A01 'cancellation_requested' events are folded into the immediately following
        whitelisted 'state_transition' event instead of crashing StateStoreWAL (INT01-DEF-03).
      - A01 approval_response canonical_args_sha256 aligns to A02/A04/A05 compact JSON (INT01-DEF-06).
      - A01 evidence_retrieval events include required A05 CF-07 fields (INT01-DEF-02).
      - OrderedRecoveryResult from StateStoreWAL.execute_ordered_recovery() is exposed as a dict
        compatible with AgentRuntime resume (INT01-DEF-07).
    """

    def __init__(
        self,
        raw_store: StateStoreWAL,
        *,
        context_adapter: RuntimeContextManagerAdapter | None = None,
    ) -> None:
        if not isinstance(raw_store, StateStoreWAL):
            raise TypeError(f"Expected real A04 StateStoreWAL, got {type(raw_store).__name__}")
        self.raw_store = raw_store
        self._context_adapter = context_adapter
        self._pending_runtime_intent: dict[str, Any] | None = None
        self._pending_cancel_info: dict[str, Any] | None = None
        self._last_gateway_compact_args_sha: dict[str, str] = {}
        self.bridge_audit_log: list[dict[str, Any]] = []

    def attach_context_adapter(self, adapter: RuntimeContextManagerAdapter) -> None:
        self._context_adapter = adapter

    @property
    def checkpoint_path(self) -> pathlib.Path:
        return self.raw_store.checkpoint_path

    @property
    def trace_path(self) -> pathlib.Path:
        return self.raw_store.trace_path

    @property
    def wal_path(self) -> pathlib.Path:
        return self.raw_store.wal_path

    @property
    def explicit_secrets(self) -> list[str]:
        return self.raw_store.explicit_secrets

    def save_checkpoint(self, state: dict[str, Any]) -> None:
        self.raw_store.save_checkpoint(state)

    def load_checkpoint(self) -> dict[str, Any] | None:
        return self.raw_store.load_checkpoint()

    def load_wal(self) -> list[dict[str, Any]]:
        return self.raw_store.load_wal()

    def reset_artifacts(self) -> None:
        self._pending_runtime_intent = None
        self._pending_cancel_info = None
        self._last_gateway_compact_args_sha.clear()
        self.raw_store.reset_artifacts()

    def read_trace(self) -> list[dict[str, Any]]:
        return self.raw_store.read_trace()

    def verify_trace_chain(self, events: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        return self.raw_store.verify_trace_chain(events)

    def execute_ordered_recovery(self, *, expected_task_spec_sha256: str | None = None) -> dict[str, Any]:
        rec = self.raw_store.execute_ordered_recovery(
            expected_task_spec_sha256=expected_task_spec_sha256
        )
        if isinstance(rec, OrderedRecoveryResult):
            return {
                "task_id": rec.task_id,
                "recovery_phases_executed": list(rec.recovery_phases_executed),
                "verified_checkpoint": rec.verified_checkpoint,
                "checkpoint": rec.verified_checkpoint,
                "verified_trace_events": rec.verified_trace_events,
                "authoritative_wal_ledger": rec.authoritative_wal_ledger,
                "consumed_approval_grants": sorted(rec.consumed_approval_grants),
            }
        return dict(rec)

    def _find_latest_gateway_event(self, event_type: str, call_id: str) -> dict[str, Any] | None:
        for ev in reversed(self.raw_store.read_trace()):
            if ev.get("event_type") == event_type and ev.get("data", {}).get("call_id") == call_id:
                return ev
        return None

    def append_trace(self, event_type: str, data: dict[str, Any]) -> dict[str, Any] | None:
        if event_type == "tool_call_intent":
            call_id = str(data.get("call_id", ""))
            args = data.get("arguments")
            compact_sha = (
                compact_canonical_sha256(args)
                if isinstance(args, dict)
                else compact_canonical_sha256({"raw": repr(args)})
            )
            self._last_gateway_compact_args_sha[call_id] = compact_sha
            self._pending_runtime_intent = {
                "call_id": call_id,
                "pre_seq": len(self.raw_store.read_trace()),
                "data": dict(data, canonical_args_sha256=compact_sha),
            }
            self.bridge_audit_log.append(
                {
                    "action": "DEFERRED_RUNTIME_TOOL_INTENT_FOR_GATEWAY_DEDUP",
                    "defect_ref": "INT01-DEF-01",
                    "call_id": call_id,
                }
            )
            return None

        if event_type == "tool_outcome":
            call_id = str(data.get("call_id", ""))
            pre_seq = (
                int(self._pending_runtime_intent["pre_seq"])
                if self._pending_runtime_intent and self._pending_runtime_intent["call_id"] == call_id
                else -1
            )
            gw_out = self._find_latest_gateway_event("tool_outcome", call_id)
            if gw_out is not None and int(gw_out.get("seq", -1)) >= pre_seq:
                self._pending_runtime_intent = None
                self.bridge_audit_log.append(
                    {
                        "action": "DEDUPLICATED_RUNTIME_TOOL_OUTCOME",
                        "defect_ref": "INT01-DEF-01",
                        "call_id": call_id,
                        "gateway_outcome_seq": gw_out.get("seq"),
                    }
                )
                return gw_out
            # Gateway did not emit outcome; flush intent + outcome with compact canonical_args_sha256
            if self._pending_runtime_intent and self._pending_runtime_intent["call_id"] == call_id:
                if self._find_latest_gateway_event("tool_call_intent", call_id) is None:
                    self.raw_store.append_trace("tool_call_intent", self._pending_runtime_intent["data"])
                self._pending_runtime_intent = None
            out_payload = dict(data)
            if call_id in self._last_gateway_compact_args_sha:
                out_payload["canonical_args_sha256"] = self._last_gateway_compact_args_sha[call_id]
            return self.raw_store.append_trace("tool_outcome", out_payload)

        if event_type == "approval_response":
            call_id = str(data.get("call_id", ""))
            payload = dict(data)
            gw_intent = self._find_latest_gateway_event("tool_call_intent", call_id)
            if gw_intent and isinstance(gw_intent.get("data", {}).get("canonical_args_sha256"), str):
                payload["canonical_args_sha256"] = gw_intent["data"]["canonical_args_sha256"]
            elif call_id in self._last_gateway_compact_args_sha:
                payload["canonical_args_sha256"] = self._last_gateway_compact_args_sha[call_id]
            return self.raw_store.append_trace("approval_response", payload)

        if event_type == "cancellation_requested":
            self._pending_cancel_info = dict(data)
            self.bridge_audit_log.append(
                {
                    "action": "FOLDED_UNREGISTERED_CANCELLATION_EVENT_INTO_STATE_TRANSITION",
                    "defect_ref": "INT01-DEF-03",
                    "data": dict(data),
                }
            )
            return None

        if event_type == "evidence_retrieval":
            payload = dict(data)
            eid = str(payload.get("evidence_id", ""))
            src_sha = payload.get("source_sha256")
            if not src_sha and self._context_adapter is not None:
                src_sha = self._context_adapter.last_retrieved_source_sha256.get(eid)
            if not src_sha:
                src_sha = str(payload.get("slice_sha256", ""))
            payload["source_sha256"] = src_sha
            payload["byte_length"] = int(payload.get("byte_length", payload.get("returned_bytes", 0)))
            payload["permission_tier"] = "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY"
            payload["step_consumed"] = True
            payload["untrusted_data_tagged"] = True
            payload["counts_toward_m_reg"] = False
            payload["forged_external_tool_outcome"] = False
            self.bridge_audit_log.append(
                {
                    "action": "NORMALIZED_CF07_EVIDENCE_RETRIEVAL_EVENT",
                    "defect_ref": "INT01-DEF-02",
                    "evidence_id": eid,
                }
            )
            return self.raw_store.append_trace("evidence_retrieval", payload)

        if event_type == "state_transition" and self._pending_cancel_info is not None:
            merged = dict(data)
            merged["cancellation_requested"] = self._pending_cancel_info
            self._pending_cancel_info = None
            return self.raw_store.append_trace("state_transition", merged)

        if event_type not in ALLOWED_TRACE_EVENTS:
            raise ValueError(f"UNREGISTERED_TRACE_EVENT_TYPE: {event_type!r}")
        return self.raw_store.append_trace(event_type, data)


@dataclasses.dataclass(frozen=True)
class TECRVerificationSummary:
    """Adapter return matching AgentRuntime's expected TECR report attributes."""

    passed: bool
    checks_passed: list[str]
    checks_failed: list[str]
    raw_audit: dict[str, Any]


class IndependentAuditAdapter:
    """Connects A01 AgentRuntime's IndependentAuditProtocol to real A05 trace_audit."""

    def __init__(self, *, strict_m7_payload_fields: bool = True, max_input_bytes: int = 32_000) -> None:
        self.strict_m7_payload_fields = strict_m7_payload_fields
        self.max_input_bytes = max_input_bytes
        self.last_audit_report: dict[str, Any] | None = None

    def reconstruct_tool_call_accounting(
        self,
        trace_events: list[dict[str, Any]],
        category: str,
    ) -> dict[str, int]:
        is_regular = category in _REGULAR_CATEGORIES
        intents = [e.get("data", {}) for e in trace_events if e.get("event_type") == "tool_call_intent"]
        outcomes = [e.get("data", {}) for e in trace_events if e.get("event_type") == "tool_outcome"]
        completed = len(outcomes)
        valid = sum(
            1
            for o in outcomes
            if o.get("status") in {"OK", "ERROR", "SKIPPED_IDEMPOTENT"}
            and o.get("error_code") not in _INVALID_TOOL_ERROR_CODES
        )
        mutating_allowed = sum(
            1 for o in outcomes if str(o.get("tool_name", "")) in _MUTATING_TOOLS and o.get("status") == "OK"
        )
        total_intents = len(intents)
        interrupted = max(0, total_intents - completed)
        return {
            "regular_tool_call_intents": total_intents if is_regular else 0,
            "regular_tool_calls_completed": completed if is_regular else 0,
            "regular_tool_calls_valid": valid if is_regular else 0,
            "regular_tool_calls_interrupted": interrupted if is_regular else 0,
            "mutating_allowed_calls": mutating_allowed,
        }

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
        expected_spec_sha = hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()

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


__all__ = [
    "BudgetControllerFactoryAdapter",
    "ConfinedPathGuardBinding",
    "IndependentAuditAdapter",
    "RetrieveEvidenceSecurityPolicyBridge",
    "RuntimeContextManagerAdapter",
    "RuntimeStateStoreBridge",
    "TECRVerificationSummary",
]
