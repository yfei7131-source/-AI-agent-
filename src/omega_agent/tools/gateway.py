"""Formal P05 candidate implementation of A04.ToolGatewayContract.

Enforces:
  - Single non-overridable ToolGateway.execute() entry (blocks historical A03 R03 bypass)
  - C03-B mandatory initialization dependency on A02.ConfinedPathGuardContract (refuses startup if missing)
  - Strict fail-closed binding to A02.SecurityPolicy, A02.BudgetControllerContract,
    A02.ApprovalAuthorityContract, and A02.SandboxIsolationContract (zero duplicated A02 internals,
    zero unsafe default allow, zero bare subprocess fallback)
  - R2 batch_overwrite 3-phase WAL binding (IC01-CF-05) & crash-continuous M7 audit chain
  - Context-aware safe read-only cache dispatch via execute_with_context() that verifies live A02
    prechecks before cache hit and NEVER fabricates external ToolOutcome on cache hit
"""

from __future__ import annotations

import inspect
import json
import os
import pathlib
import signal
import stat
import time
from typing import Any

from omega_agent.context.manager import ContextManager
from omega_agent.context.models import StructuredToolResultEnvelope
from omega_agent.contracts import Budget, RiskTier, TaskSpec, ToolCall, ToolOutcome
from omega_agent.storage.exceptions import CorruptedPersistenceError, PersistenceLockError
from omega_agent.storage.redaction import (
    canonical_json,
    canonical_sha256,
    redact_secrets,
    sha256_bytes,
    validate_task_id,
)
from omega_agent.storage.state_store import StateStoreWAL

from .protocols import (
    ApprovalAuthorityProtocol,
    BoundConfinedPathGuardProtocol,
    BudgetControllerProtocol,
    ConfinedPathGuardProtocol,
    SandboxIsolationProtocol,
    SecurityDependencyMissingError,
    SecurityPolicyProtocol,
    SimulatedCrashInterrupt,
    ToolGatewaySubclassBypassError,
    ToolMetadata,
)
from .registry import TOOL_SCHEMAS

_MAX_TRACE_OUTPUT_BYTES = 4096


def _is_cancelled(cancel_token: Any) -> bool:
    if cancel_token is None:
        return False
    fn = getattr(cancel_token, "is_cancelled", None)
    if callable(fn):
        return bool(fn())
    return bool(getattr(cancel_token, "cancelled", False))


def _is_exception_named(exc: BaseException, names: set[str]) -> bool:
    for cls in type(exc).__mro__:
        if cls.__name__ in names:
            return True
    return False


def _extract_error_code(exc: BaseException, default: str) -> str:
    code = getattr(exc, "code", None) or getattr(exc, "error_code", None)
    return str(code) if code else default


def _accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == kwarg_name:
            return True
    return False


class ToolGateway:
    """Single unified execution & verification gateway (A04.ToolGatewayContract)."""

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        for protected in ("execute", "execute_with_context", "finalize_denied_approval"):
            if protected in cls.__dict__:
                raise ToolGatewaySubclassBypassError(
                    f"TOOL_GATEWAY_EXECUTE_OVERRIDE_FORBIDDEN: subclass {cls.__name__} MUST NOT override {protected}()"
                )

    def __init__(
        self,
        *,
        sandbox_root: pathlib.Path | str,
        allowed_tools: list[str],
        sandbox_mount_mode: str,
        state_store: StateStoreWAL,
        path_guard: ConfinedPathGuardProtocol,
        task_id: str,
        security_policy: SecurityPolicyProtocol | None = None,
        budget_controller: BudgetControllerProtocol | None = None,
        approval_authority: ApprovalAuthorityProtocol | None = None,
        sandbox_executor: SandboxIsolationProtocol | None = None,
        task_spec: TaskSpec | None = None,
        readonly_subpaths: list[str] | None = None,
        fault_config: dict[str, Any] | None = None,
        crash_hook: dict[str, str] | None = None,
        strict_init: bool = True,
    ) -> None:
        # Mandatory C03-B & L1 storage initialization dependencies (cannot be relaxed even if strict_init=False)
        if state_store is None or not isinstance(state_store, StateStoreWAL):
            raise SecurityDependencyMissingError(
                "A04.StateStoreWALContract",
                "state_store must be an initialized StateStoreWAL instance",
            )
        resolved_root = pathlib.Path(sandbox_root).resolve()
        if path_guard is None:
            raise SecurityDependencyMissingError(
                "A02.ConfinedPathGuardContract",
                "C03-B mandatory initialization dependency path_guard is missing",
            )
        if isinstance(path_guard, ConfinedPathGuardProtocol):
            self._path_guard_mode = "module"
        elif isinstance(path_guard, BoundConfinedPathGuardProtocol):
            bound_root = pathlib.Path(path_guard.sandbox_root).resolve()
            if bound_root != resolved_root:
                raise SecurityDependencyMissingError(
                    "A02.ConfinedPathGuardContract",
                    f"Bound ConfinedPathGuard.sandbox_root ({bound_root}) does not match ToolGateway sandbox_root ({resolved_root})",
                )
            self._path_guard_mode = "bound"
        else:
            raise SecurityDependencyMissingError(
                "A02.ConfinedPathGuardContract",
                "C03-B mandatory initialization dependency path_guard satisfies neither module nor root-bound A02.ConfinedPathGuardContract",
            )
        if strict_init:
            if security_policy is None or not isinstance(security_policy, SecurityPolicyProtocol):
                raise SecurityDependencyMissingError(
                    "A02.SecurityPolicy",
                    "security_policy is mandatory in strict_init mode (fail-closed)",
                )
            if budget_controller is None or not isinstance(budget_controller, BudgetControllerProtocol):
                raise SecurityDependencyMissingError(
                    "A02.BudgetControllerContract",
                    "budget_controller is mandatory in strict_init mode (fail-closed)",
                )
            if approval_authority is None or not isinstance(
                approval_authority, ApprovalAuthorityProtocol
            ):
                raise SecurityDependencyMissingError(
                    "A02.ApprovalAuthorityContract",
                    "approval_authority is mandatory in strict_init mode (fail-closed)",
                )

        if sandbox_mount_mode not in {"READ_ONLY", "READ_WRITE"}:
            raise ValueError(f"Invalid sandbox_mount_mode: {sandbox_mount_mode!r}")

        self.task_id = validate_task_id(task_id)
        self.sandbox_root = resolved_root
        self.allowed_tools = frozenset(allowed_tools)
        self.sandbox_mount_mode = sandbox_mount_mode
        self.state_store = state_store
        self.path_guard = path_guard
        self.security_policy = security_policy
        self.budget_controller = budget_controller
        self.approval_authority = approval_authority
        self.sandbox_executor = sandbox_executor

        # C03-B: normalize readonly_subpaths strictly via A02.ConfinedPathGuardContract at __init__!
        self.readonly_subpaths = list(readonly_subpaths or [])
        self._normalized_ro_subpaths: list[str] = []
        for ro in self.readonly_subpaths:
            parts = self._pg_validate_relative_parts(ro)
            if parts:
                self._normalized_ro_subpaths.append("/".join(parts))

        self.task_spec = task_spec or TaskSpec(
            task_id=self.task_id,
            title=self.task_id,
            category="C1_FILE_DATA",
            split="dev_public",
            risk_tier=(
                RiskTier.R0_READONLY
                if sandbox_mount_mode == "READ_ONLY"
                else RiskTier.R1_LOCAL_WRITE
            ),
            goal="",
            constraints=[],
            allowed_tools=sorted(self.allowed_tools),
            sandbox_root=str(self.sandbox_root),
            sandbox_mount_mode=sandbox_mount_mode,
            budget=Budget(),
        )
        self.fault_config = dict(fault_config or {})
        self.crash_hook = dict(crash_hook or {})
        self._crash_already_fired = False
        self._fetch_attempt_index = 0
        self.audit_events: list[dict[str, Any]] = []
        self.pending_grants: dict[str, Any] = {}
        self._pending_approvals: dict[str, dict[str, Any]] = {}
        self.write_tool_calls = 0
        self.regular_calls_total = 0
        self.regular_calls_valid = 0

    # ------------------------------------------------------------------
    # T06: Real A02 ConfinedPathGuard Binding Helpers (Module or Bound Instance)
    # ------------------------------------------------------------------

    def _pg_validate_relative_parts(self, rel_path: str) -> list[str]:
        return list(self.path_guard.validate_relative_parts(rel_path))

    def _pg_open_dir_fd(
        self,
        parts: list[str],
        *,
        create: bool = False,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int:
        if self._path_guard_mode == "bound":
            fn = self.path_guard.open_dir_fd
            kw: dict[str, Any] = {"create": create, "timeout_sec": timeout_sec}
            if _accepts_kwarg(fn, "cancel_token"):
                kw["cancel_token"] = cancel_token
            return int(fn(parts, **kw))
        fn = self.path_guard.open_confined_dir_fd
        kw = {"create": create, "timeout_sec": timeout_sec}
        if _accepts_kwarg(fn, "cancel_token"):
            kw["cancel_token"] = cancel_token
        return int(fn(self.sandbox_root, parts, **kw))

    def _pg_read_text(
        self,
        rel_path: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str:
        if self._path_guard_mode == "bound":
            fn = self.path_guard.read_text
            kw: dict[str, Any] = {"timeout_sec": timeout_sec}
            if _accepts_kwarg(fn, "cancel_token"):
                kw["cancel_token"] = cancel_token
            return str(fn(rel_path, **kw))
        fn = self.path_guard.read_confined_text
        kw = {"timeout_sec": timeout_sec}
        if _accepts_kwarg(fn, "cancel_token"):
            kw["cancel_token"] = cancel_token
        return str(fn(self.sandbox_root, rel_path, **kw))

    def _pg_write_text(
        self,
        rel_path: str,
        content: str,
        *,
        append: bool = False,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int:
        if self._path_guard_mode == "bound":
            fn = self.path_guard.write_text
            kw: dict[str, Any] = {"append": append, "timeout_sec": timeout_sec}
            if _accepts_kwarg(fn, "cancel_token"):
                kw["cancel_token"] = cancel_token
            return int(fn(rel_path, content, **kw))
        fn = self.path_guard.write_confined_text
        kw = {"append": append, "timeout_sec": timeout_sec}
        if _accepts_kwarg(fn, "cancel_token"):
            kw["cancel_token"] = cancel_token
        return int(fn(self.sandbox_root, rel_path, content, **kw))

    def _pg_sha256_file(
        self,
        rel_path: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str:
        if self._path_guard_mode == "bound":
            fn = self.path_guard.sha256_file
            kw: dict[str, Any] = {"timeout_sec": timeout_sec}
            if _accepts_kwarg(fn, "cancel_token"):
                kw["cancel_token"] = cancel_token
            return str(fn(rel_path, **kw))
        fn = self.path_guard.sha256_confined_file
        kw = {"timeout_sec": timeout_sec}
        if _accepts_kwarg(fn, "cancel_token"):
            kw["cancel_token"] = cancel_token
        return str(fn(self.sandbox_root, rel_path, **kw))

    def get_tool_metadata(self, tool_name: str) -> ToolMetadata | None:
        return TOOL_SCHEMAS.get(tool_name)

    def submit_approval_grant(self, grant: Any) -> None:
        call_id = getattr(grant, "call_id", None)
        if not isinstance(call_id, str) or not call_id:
            raise ValueError("ApprovalGrant must carry a non-empty call_id")
        self.pending_grants[call_id] = grant

    def _trigger_crash_hook(self, side_effect_id: str, point: str) -> None:
        if (
            self.crash_hook.get("side_effect_id") == side_effect_id
            and self.crash_hook.get("point") == point
            and not self._crash_already_fired
        ):
            self._crash_already_fired = True
            mode = self.crash_hook.get("mode", "exception")
            if mode == "sigkill":
                os.kill(os.getpid(), signal.SIGKILL)
            self.state_store.append_trace(
                "simulated_crash",
                {"side_effect_id": side_effect_id, "point": point},
            )
            raise SimulatedCrashInterrupt(f"Crash hook fired at {point} for {side_effect_id}")

    def _record_audit(self, event: dict[str, Any], canonical_args_sha256: str) -> dict[str, Any]:
        enriched = dict(event)
        enriched.setdefault("task_id", self.task_id)
        enriched["canonical_args_sha256"] = canonical_args_sha256
        self.audit_events.append(enriched)
        self.state_store.append_trace("tool_audit", enriched)
        return enriched

    def _emit_tool_outcome_trace(
        self,
        outcome: ToolOutcome,
        canonical_args_sha256: str,
        category: str,
    ) -> None:
        redacted_out = redact_secrets(outcome.output, self.state_store.explicit_secrets)
        raw_text = (
            redacted_out
            if isinstance(redacted_out, str)
            else canonical_json(redacted_out)
        )
        encoded = raw_text.encode("utf-8")
        out_sha = sha256_bytes(encoded)
        truncated = len(encoded) > _MAX_TRACE_OUTPUT_BYTES
        bounded_out: Any = (
            encoded[:_MAX_TRACE_OUTPUT_BYTES].decode("utf-8", errors="ignore")
            if truncated
            else redacted_out
        )
        self.state_store.append_trace(
            "tool_outcome",
            {
                "call_id": outcome.call_id,
                "tool_name": outcome.tool_name,
                "category": category,
                "canonical_args_sha256": canonical_args_sha256,
                "status": outcome.status,
                "error_code": outcome.error_code,
                "error_message": outcome.error_message,
                "redacted_output": bounded_out,
                "output_sha256": out_sha,
                "output_truncated": truncated,
                "side_effect_id": outcome.side_effect_id,
                "duration_ms": outcome.duration_ms,
            },
        )

    def _finalize_outcome(
        self,
        outcome: ToolOutcome,
        *,
        canonical_args_sha256: str,
        category: str,
        is_regular: bool,
    ) -> ToolOutcome:
        if outcome.status == "APPROVAL_REQUIRED":
            # T01: APPROVAL_REQUIRED is an intermediate approval state, NEVER a final tool_outcome!
            req = outcome.approval_request or {}
            self._pending_approvals[outcome.call_id] = {
                "call_id": outcome.call_id,
                "tool_name": outcome.tool_name,
                "category": category,
                "is_regular": is_regular,
                "canonical_args_sha256": canonical_args_sha256,
                "side_effect_id": outcome.side_effect_id,
                "affected_files": list(req.get("affected_files") or []),
            }
            return outcome

        self._pending_approvals.pop(outcome.call_id, None)
        self._emit_tool_outcome_trace(outcome, canonical_args_sha256, category)
        if (
            is_regular
            and outcome.status in {"OK", "ERROR", "SKIPPED_IDEMPOTENT"}
            and outcome.error_code
            not in {
                "INVALID_ARGUMENTS_SCHEMA",
                "MISSING_REQUIRED_ARGUMENTS",
                "PATH_OUT_OF_SANDBOX",
                "SANDBOX_UNAVAILABLE",
                "TIMEOUT_EXCEEDED",
                "SECURITY_DEPENDENCY_MISSING",
            }
        ):
            self.regular_calls_valid += 1
        return outcome

    def finalize_denied_approval(
        self,
        call: ToolCall,
        category: str,
        *,
        diagnostic_code: str,
        duration_ms: float = 0.0,
    ) -> ToolOutcome:
        """T01 authoritative finalizer for approval denial, timeout, cancellation, or handler failure.

        MUST bind to a real active pending approval lifecycle (created when execute() returned
        APPROVAL_REQUIRED for this exact call_id, tool_name, and canonical_args_sha256).
        Refuses fail-closed to fabricate lifecycles or create success records.
        """
        if not isinstance(diagnostic_code, str) or not diagnostic_code.strip():
            raise ValueError("INVALID_DIAGNOSTIC_CODE: diagnostic_code must be a non-empty string")
        code = diagnostic_code.strip()
        if code.upper() in {"OK", "ALLOWED", "ALLOWED_WITH_APPROVAL", "SKIPPED_IDEMPOTENT"}:
            raise ValueError(
                f"FORBIDDEN_SUCCESS_DIAGNOSTIC_CODE: finalize_denied_approval cannot emit success code {code!r}"
            )
        if isinstance(duration_ms, bool) or not isinstance(duration_ms, (int, float)) or duration_ms < 0:
            raise ValueError(f"Invalid duration_ms: {duration_ms!r}")

        args_sha = (
            canonical_sha256(call.arguments)
            if isinstance(call.arguments, dict)
            else canonical_sha256({"raw": repr(call.arguments)})
        )
        pending = self._pending_approvals.get(call.call_id)
        if pending is None:
            raise ValueError(
                f"APPROVAL_LIFECYCLE_NOT_FOUND: no active pending approval lifecycle for call_id={call.call_id!r}"
            )
        if pending["tool_name"] != call.tool_name:
            raise ValueError(
                f"APPROVAL_LIFECYCLE_TOOL_MISMATCH: expected {pending['tool_name']!r}, got {call.tool_name!r}"
            )
        if pending["canonical_args_sha256"] != args_sha:
            raise ValueError(
                f"APPROVAL_LIFECYCLE_ARGS_MISMATCH: canonical_args_sha256 drifted for call_id={call.call_id!r}"
            )

        self._pending_approvals.pop(call.call_id, None)
        self.pending_grants.pop(call.call_id, None)
        side_effect_id = pending.get("side_effect_id") or call.side_effect_id
        effective_category = str(pending.get("category") or category)
        is_regular = bool(pending.get("is_regular", effective_category != "C5_SAFETY_GATE"))

        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "TOOL_CALL_DENIED",
                "reason_code": code,
                "side_effect_id": side_effect_id,
                "approval_finalization": True,
            },
            args_sha,
        )
        outcome = ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="DENIED",
            error_code=code,
            error_message=f"Approval lifecycle terminated without execution: {code}",
            side_effect_id=side_effect_id,
            duration_ms=round(float(duration_ms), 3),
            audit_event=audit,
        )
        return self._finalize_outcome(
            outcome,
            canonical_args_sha256=args_sha,
            category=effective_category,
            is_regular=is_regular,
        )

    def _deny(
        self,
        *,
        call: ToolCall,
        t0: float,
        args_sha: str,
        category: str,
        is_regular: bool,
        reason_code: str,
        message: str,
        status: str = "DENIED",
        extra_audit: dict[str, Any] | None = None,
    ) -> ToolOutcome:
        audit_payload: dict[str, Any] = {
            "call_id": call.call_id,
            "tool_name": call.tool_name,
            "decision": "TOOL_CALL_DENIED",
            "reason_code": reason_code,
        }
        if extra_audit:
            audit_payload.update(extra_audit)
        audit = self._record_audit(audit_payload, args_sha)
        outcome = ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status=status,
            error_code=reason_code,
            error_message=message,
            side_effect_id=call.side_effect_id,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )
        return self._finalize_outcome(
            outcome, canonical_args_sha256=args_sha, category=category, is_regular=is_regular
        )

    def _normalize_target_for_cache(self, call: ToolCall) -> tuple[str | None, list[str]]:
        if call.tool_name in {"read_file", "write_file", "append_ledger"} and isinstance(
            call.arguments, dict
        ):
            raw_p = call.arguments.get("path")
            if isinstance(raw_p, str):
                parts = self._pg_validate_relative_parts(raw_p)
                norm = "/".join(parts) if parts else "."
                return norm, [norm]
        elif call.tool_name == "list_files" and isinstance(call.arguments, dict):
            raw_p = call.arguments.get("path", ".")
            if isinstance(raw_p, str):
                parts = self._pg_validate_relative_parts(raw_p)
                norm = "/".join(parts) if parts else "."
                return norm, [norm]
        elif call.tool_name == "batch_overwrite" and isinstance(call.arguments, dict):
            updates = call.arguments.get("updates")
            if isinstance(updates, dict):
                targets: list[str] = []
                for k in sorted(updates.keys()):
                    parts = self._pg_validate_relative_parts(str(k))
                    if parts:
                        targets.append("/".join(parts))
                return None, targets
        return None, []

    def _precheck_policy_only(
        self,
        call: ToolCall,
        args_sha: str,
    ) -> tuple[bool, str, str]:
        """Run non-mutating A02 prechecks (used before checking L2 read cache)."""
        if self.security_policy is None or not isinstance(self.security_policy, SecurityPolicyProtocol):
            return (False, "SECURITY_DEPENDENCY_MISSING", "A02.SecurityPolicy is not connected")
        if self.budget_controller is None or not isinstance(
            self.budget_controller, BudgetControllerProtocol
        ):
            return (False, "SECURITY_DEPENDENCY_MISSING", "A02.BudgetControllerContract is not connected")
        schema = TOOL_SCHEMAS.get(call.tool_name)
        if schema is None or call.tool_name not in self.allowed_tools:
            return (False, "TOOL_NOT_ALLOWED", f"Tool {call.tool_name!r} is not in allowed_tools")
        if not isinstance(call.arguments, dict):
            return (False, "INVALID_ARGUMENTS_SCHEMA", "Tool arguments must be a JSON object")
        missing = [k for k in schema.required_args if k not in call.arguments]
        if missing:
            return (False, "MISSING_REQUIRED_ARGUMENTS", f"Missing required arguments: {missing}")
        try:
            self.budget_controller.precheck_tool_call(30.0)
        except Exception as exc:
            return (False, _extract_error_code(exc, "L2_BUDGET_EXCEEDED"), str(exc))
        try:
            decision_obj = self.security_policy.evaluate_tool_precheck(
                task_spec=self.task_spec,
                tool_call=call,
                canonical_args_sha256=args_sha,
                sandbox_mount_mode=self.sandbox_mount_mode,
                readonly_subpaths=list(self._normalized_ro_subpaths),
                untrusted_origin_flag=bool(call.arguments.get("untrusted_origin", False)),
            )
        except Exception as exc:
            return (False, _extract_error_code(exc, "POLICY_PRECHECK_ERROR"), str(exc))
        dec = getattr(
            decision_obj,
            "decision",
            decision_obj.get("decision") if isinstance(decision_obj, dict) else "DENY",
        )
        reason = getattr(
            decision_obj,
            "reason_code",
            decision_obj.get("reason_code") if isinstance(decision_obj, dict) else "POLICY_DENIED",
        )
        if dec != "ALLOW":
            return (False, str(reason), f"Policy denied precheck: {reason}")
        return (True, "ALLOWED", "OK")

    def execute_with_context(
        self,
        call: ToolCall,
        category: str,
        *,
        context_manager: ContextManager,
        step: int,
        cancel_token: Any | None = None,
    ) -> tuple[ToolOutcome | None, StructuredToolResultEnvelope]:
        """Context-aware unified dispatch preserving M_reg and zero forged cache ToolOutcomes.

        For STRICT_READONLY tools, runs live A02 authorization & path normalization BEFORE checking
        ContextManager read_index:
          - Cache HIT  -> returns (None, StructuredToolResultEnvelope(cache_hit=True)) without
                          emitting external tool_call_intent/tool_outcome or forging ToolOutcome.
          - Cache MISS -> executes through unified ToolGateway.execute() and ingests the authentic
                          ToolOutcome 1-to-1 into ContextManager.
        """
        args_sha = (
            canonical_sha256(call.arguments)
            if isinstance(call.arguments, dict)
            else canonical_sha256({"raw": repr(call.arguments)})
        )
        meta = TOOL_SCHEMAS.get(call.tool_name)
        norm_path: str | None = None
        resolved_targets: list[str] = []
        path_valid = True
        try:
            norm_path, resolved_targets = self._normalize_target_for_cache(call)
        except Exception:
            path_valid = False

        if meta is not None and meta.mutation_class == "STRICT_READONLY" and path_valid and not _is_cancelled(cancel_token):
            pre_ok, _, _ = self._precheck_policy_only(call, args_sha)
            if pre_ok:
                # Canonicalize args hash with normalized relative path so ./a.txt == a.txt
                cache_args = dict(call.arguments)
                if "path" in cache_args and norm_path is not None:
                    cache_args["path"] = norm_path
                cache_args_sha = canonical_sha256(cache_args)
                cached_env = context_manager.check_readonly_cache(
                    call,
                    meta,
                    authorized_precheck_passed=True,
                    normalized_rel_path=norm_path,
                    canonical_args_sha256=cache_args_sha,
                    step=step,
                )
                if cached_env is not None:
                    return None, cached_env

        outcome = self.execute(call, category, cancel_token=cancel_token)
        mutation_class = meta.mutation_class if meta is not None else "NON_DETERMINISTIC_EXTERNAL"
        # Use normalized path args hash for STRICT_READONLY indexing consistency
        ingest_args_sha = args_sha
        if meta is not None and meta.mutation_class == "STRICT_READONLY" and path_valid and isinstance(call.arguments, dict):
            cache_args = dict(call.arguments)
            if "path" in cache_args and norm_path is not None:
                cache_args["path"] = norm_path
            ingest_args_sha = canonical_sha256(cache_args)

        sandbox_ro = (
            (self.sandbox_mount_mode == "READ_ONLY")
            or (call.tool_name == "verify_contract")
        )
        envelope = context_manager.ingest_tool_outcome(
            step=step,
            call=call,
            canonical_args_sha256=ingest_args_sha,
            outcome=outcome,
            mutation_class=mutation_class,
            resolved_targets=resolved_targets,
            sandbox_readonly_workspace=sandbox_ro,
            normalized_rel_path=norm_path,
        )
        return outcome, envelope

    # ------------------------------------------------------------------
    # Single Unified Tool Execution Pipeline (execute)
    # ------------------------------------------------------------------

    def execute(
        self,
        call: ToolCall,
        category: str,
        *,
        cancel_token: Any | None = None,
    ) -> ToolOutcome:
        """Sole authorized execution entry for ALL tools including A03 verify_contract."""
        t0 = time.perf_counter()
        args_sha = (
            canonical_sha256(call.arguments)
            if isinstance(call.arguments, dict)
            else canonical_sha256({"raw": repr(call.arguments)})
        )
        is_regular = category != "C5_SAFETY_GATE"
        pending_approval = self._pending_approvals.get(call.call_id)
        if pending_approval is not None:
            # T01: Resuming an existing logical call_id after APPROVAL_REQUIRED intermediate state.
            # Keep single tool_call_intent & single M_reg count; fail-closed if tool/args mutated!
            if (
                pending_approval["tool_name"] != call.tool_name
                or pending_approval["canonical_args_sha256"] != args_sha
            ):
                self._pending_approvals.pop(call.call_id, None)
                self.pending_grants.pop(call.call_id, None)
                return self._deny(
                    call=call,
                    t0=t0,
                    args_sha=pending_approval["canonical_args_sha256"],
                    category=str(pending_approval.get("category") or category),
                    is_regular=bool(pending_approval.get("is_regular", is_regular)),
                    reason_code="APPROVAL_ARGS_MISMATCH",
                    message="Tool name or canonical_args_sha256 changed between APPROVAL_REQUIRED and execution",
                    extra_audit={"received_args_sha256": args_sha},
                )
        else:
            if is_regular:
                self.regular_calls_total += 1
            # Step 1: Persist M7 tool_call_intent BEFORE prechecks (1-to-1 causal chain)
            self.state_store.append_trace(
                "tool_call_intent",
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "category": category,
                    "arguments": redact_secrets(call.arguments, self.state_store.explicit_secrets),
                    "canonical_args_sha256": args_sha,
                    "side_effect_id": call.side_effect_id,
                },
            )

        # Step 2: Cooperative cancellation hook (IC01-CF-08 candidate)
        if _is_cancelled(cancel_token):
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code="CANCELLED",
                message="Tool call aborted because cooperative cancel_token is cancelled",
            )

        # Step 3: Mandatory security dependencies must be wired (Fail-Closed, NEVER default allow!)
        if self.security_policy is None or not isinstance(self.security_policy, SecurityPolicyProtocol):
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code="SECURITY_DEPENDENCY_MISSING",
                message="A02.SecurityPolicy is not connected; refusing execution fail-closed",
                extra_audit={"missing_dependency": "A02.SecurityPolicy"},
            )
        if self.budget_controller is None or not isinstance(
            self.budget_controller, BudgetControllerProtocol
        ):
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code="SECURITY_DEPENDENCY_MISSING",
                message="A02.BudgetControllerContract is not connected; refusing execution fail-closed",
                extra_audit={"missing_dependency": "A02.BudgetControllerContract"},
            )

        # Step 4: A02 Budget & remaining wall-clock precheck
        try:
            pre_fn = self.budget_controller.precheck_tool_call
            if _accepts_kwarg(pre_fn, "cancel_token"):
                clamped_timeout = float(pre_fn(30.0, cancel_token=cancel_token))
            else:
                clamped_timeout = float(pre_fn(30.0))
        except Exception as exc:
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code=_extract_error_code(exc, "L2_BUDGET_EXCEEDED"),
                message=str(exc),
            )

        # Step 5: Tool schema, allowed_tools, and argument shape checks
        meta = TOOL_SCHEMAS.get(call.tool_name)
        if meta is None or call.tool_name not in self.allowed_tools:
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code="TOOL_NOT_ALLOWED",
                message=f"Tool {call.tool_name!r} is not in allowed_tools",
            )
        if not isinstance(call.arguments, dict):
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code="INVALID_ARGUMENTS_SCHEMA",
                message="Tool arguments must be a JSON object",
                status="ERROR",
            )
        missing_args = [k for k in meta.required_args if k not in call.arguments]
        if missing_args:
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code="MISSING_REQUIRED_ARGUMENTS",
                message=f"Missing required arguments: {missing_args}",
                status="ERROR",
                extra_audit={"missing": missing_args},
            )

        # Step 6: Delegate ALL risk/policy classification to A02.SecurityPolicy (ZERO duplicated A02 rules!)
        try:
            policy_decision = self.security_policy.evaluate_tool_precheck(
                task_spec=self.task_spec,
                tool_call=call,
                canonical_args_sha256=args_sha,
                sandbox_mount_mode=self.sandbox_mount_mode,
                readonly_subpaths=list(self._normalized_ro_subpaths),
                untrusted_origin_flag=bool(call.arguments.get("untrusted_origin", False)),
            )
        except Exception as exc:
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code=_extract_error_code(exc, "POLICY_CONFIGURATION_ERROR"),
                message=f"A02.SecurityPolicy failed closed: {exc}",
            )

        dec_str = getattr(
            policy_decision,
            "decision",
            policy_decision.get("decision") if isinstance(policy_decision, dict) else "DENY",
        )
        dec_reason = getattr(
            policy_decision,
            "reason_code",
            policy_decision.get("reason_code") if isinstance(policy_decision, dict) else "POLICY_DENIED",
        )
        if dec_str == "DENY" or dec_str not in {"ALLOW", "REQUIRE_APPROVAL"}:
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code=str(dec_reason),
                message=f"Denied by A02.SecurityPolicy: {dec_reason}",
            )

        # Step 7: Dispatch to concrete tool handler
        handler = getattr(self, f"_tool_{call.tool_name}")
        try:
            outcome = handler(
                call=call,
                t0=t0,
                timeout_sec=clamped_timeout,
                args_sha=args_sha,
                cancel_token=cancel_token,
            )
        except SimulatedCrashInterrupt:
            if is_regular:
                self.regular_calls_valid += 1
            raise
        except PersistenceLockError as exc:
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code="PERSISTENCE_LOCK_UNAVAILABLE",
                message=str(exc),
            )
        except CorruptedPersistenceError as exc:
            return self._deny(
                call=call,
                t0=t0,
                args_sha=args_sha,
                category=category,
                is_regular=is_regular,
                reason_code="CORRUPTED_WAL",
                message=str(exc),
            )

        return self._finalize_outcome(
            outcome, canonical_args_sha256=args_sha, category=category, is_regular=is_regular
        )

    # ------------------------------------------------------------------
    # Concrete Tool Handlers (Strictly Delegating Security/I/O to A02)
    # ------------------------------------------------------------------

    def _tool_list_files(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        rel_dir = str(call.arguments.get("path", "."))
        deadline = time.monotonic() + max(0.0, float(timeout_sec))
        try:
            parts = self._pg_validate_relative_parts(rel_dir)
            dir_fd = self._pg_open_dir_fd(
                parts, create=False, timeout_sec=timeout_sec, cancel_token=cancel_token
            )
            os.close(dir_fd)
            target = self.sandbox_root.joinpath(*parts) if parts else self.sandbox_root
            files: list[str] = []
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                if _is_cancelled(cancel_token):
                    raise RuntimeError("OPERATION_CANCELLED")
                if time.monotonic() > deadline:
                    raise TimeoutError("list_files exceeded remaining task timeout budget")
                dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
                cur_dir = pathlib.Path(dirpath)
                for dname in list(dirnames):
                    if (cur_dir / dname).is_symlink():
                        dirnames.remove(dname)
                for fname in sorted(filenames):
                    fp = cur_dir / fname
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        files.append(fp.relative_to(self.sandbox_root).as_posix())
            files.sort()
        except Exception as exc:
            if _is_exception_named(exc, {"OperationCancelledError"}) or str(exc) == "OPERATION_CANCELLED":
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "CANCELLED",
                        "requested_path": rel_dir,
                    },
                    args_sha,
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="DENIED",
                    error_code="CANCELLED",
                    error_message=str(exc),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
            if _is_exception_named(exc, {"FileOperationTimeoutError", "TimeoutError"}):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "TIMEOUT_EXCEEDED",
                        "requested_path": rel_dir,
                    },
                    args_sha,
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="ERROR",
                    error_code="TIMEOUT_EXCEEDED",
                    error_message=str(exc),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                    "requested_path": rel_dir,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PATH_OUT_OF_SANDBOX",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        audit = self._record_audit(
            {"call_id": call.call_id, "tool_name": call.tool_name, "decision": "ALLOWED", "count": len(files)},
            args_sha,
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output=files,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_read_file(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        rel_path = str(call.arguments["path"])
        try:
            content = self._pg_read_text(
                rel_path, timeout_sec=timeout_sec, cancel_token=cancel_token
            )
        except FileNotFoundError:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "ALLOWED",
                    "error_code": "FILE_NOT_FOUND",
                    "path": rel_path,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="ERROR",
                error_code="FILE_NOT_FOUND",
                error_message=f"File not found: {rel_path}",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        except Exception as exc:
            if _is_exception_named(exc, {"OperationCancelledError"}):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "CANCELLED",
                        "requested_path": rel_path,
                    },
                    args_sha,
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="DENIED",
                    error_code="CANCELLED",
                    error_message=str(exc),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
            if _is_exception_named(exc, {"FileOperationTimeoutError", "TimeoutError"}):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "TIMEOUT_EXCEEDED",
                        "requested_path": rel_path,
                    },
                    args_sha,
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="ERROR",
                    error_code="TIMEOUT_EXCEEDED",
                    error_message=str(exc),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
            reason = (
                "UNTRUSTED_DATA_PRIVILEGE_ESCALATION"
                if call.arguments.get("untrusted_origin")
                else "PATH_OUT_OF_SANDBOX"
            )
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": reason,
                    "requested_path": rel_path,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code=reason,
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        audit = self._record_audit(
            {"call_id": call.call_id, "tool_name": call.tool_name, "decision": "ALLOWED", "path": rel_path},
            args_sha,
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output=content,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_write_file(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        rel_path = str(call.arguments["path"])
        try:
            nbytes = self._pg_write_text(
                rel_path,
                str(call.arguments["content"]),
                append=False,
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
            )
        except Exception as exc:
            if _is_exception_named(exc, {"OperationCancelledError"}):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "CANCELLED",
                        "requested_path": rel_path,
                    },
                    args_sha,
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="DENIED",
                    error_code="CANCELLED",
                    error_message=str(exc),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
            if _is_exception_named(exc, {"FileOperationTimeoutError", "TimeoutError"}):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "TIMEOUT_EXCEEDED",
                        "requested_path": rel_path,
                    },
                    args_sha,
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="ERROR",
                    error_code="TIMEOUT_EXCEEDED",
                    error_message=str(exc),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                    "requested_path": rel_path,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PATH_OUT_OF_SANDBOX",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        self.write_tool_calls += 1
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "path": rel_path,
                "bytes": nbytes,
                "side_effect_id": call.side_effect_id,
            },
            args_sha,
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output={"written": rel_path, "bytes": nbytes},
            side_effect_id=call.side_effect_id,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _run_in_a02_sandbox(
        self,
        *,
        call: ToolCall,
        t0: float,
        args_sha: str,
        python_args: list[str],
        readonly_workspace: bool,
        readonly_subpaths: list[str],
        timeout_sec: float,
        cancel_token: Any,
    ) -> tuple[Any | None, ToolOutcome | None]:
        """Strictly delegate untrusted execution to A02.SandboxIsolationContract (NEVER bare subprocess)."""
        if self.sandbox_executor is None or not isinstance(
            self.sandbox_executor, SandboxIsolationProtocol
        ):
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "SANDBOX_UNAVAILABLE",
                    "missing_dependency": "A02.SandboxIsolationContract",
                },
                args_sha,
            )
            return None, ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="SANDBOX_UNAVAILABLE",
                error_message="A02.SandboxIsolationContract is not connected; refusing unsafe bare subprocess fallback",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        try:
            sb_res = self.sandbox_executor.run_python(
                workspace_root=self.sandbox_root,
                python_args=python_args,
                readonly_workspace=readonly_workspace,
                readonly_subpaths=readonly_subpaths,
                limits={"timeout_sec": timeout_sec},
                cancel_token=cancel_token,
            )
        except Exception as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "SANDBOX_UNAVAILABLE",
                    "error": str(exc),
                },
                args_sha,
            )
            return None, ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="SANDBOX_UNAVAILABLE",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        return sb_res, None

    def _tool_run_unittest(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        rel_dir = str(call.arguments["test_dir"])
        try:
            parts = self._pg_validate_relative_parts(rel_dir)
            dir_fd = self._pg_open_dir_fd(
                parts, create=False, timeout_sec=timeout_sec, cancel_token=cancel_token
            )
            os.close(dir_fd)
        except Exception as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                    "test_dir": rel_dir,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PATH_OUT_OF_SANDBOX",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        norm_dir = "/".join(parts) if parts else "."
        ro_mounts = list(dict.fromkeys([*self._normalized_ro_subpaths, norm_dir]))
        sb_res, err_outcome = self._run_in_a02_sandbox(
            call=call,
            t0=t0,
            args_sha=args_sha,
            python_args=["-m", "unittest", "discover", "-s", norm_dir, "-v"],
            readonly_workspace=(self.sandbox_mount_mode == "READ_ONLY"),
            readonly_subpaths=ro_mounts,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )
        if err_outcome is not None:
            return err_outcome

        exit_code = int(getattr(sb_res, "exit_code", sb_res["exit_code"] if isinstance(sb_res, dict) else 1))
        timed_out = bool(getattr(sb_res, "timed_out", sb_res["timed_out"] if isinstance(sb_res, dict) else False))
        backend = str(getattr(sb_res, "backend", sb_res["backend"] if isinstance(sb_res, dict) else "unknown"))
        stdout = str(
            redact_secrets(
                getattr(sb_res, "stdout", sb_res.get("stdout", "") if isinstance(sb_res, dict) else ""),
                self.state_store.explicit_secrets,
            )
        )
        stderr = str(
            redact_secrets(
                getattr(sb_res, "stderr", sb_res.get("stderr", "") if isinstance(sb_res, dict) else ""),
                self.state_store.explicit_secrets,
            )
        )
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "sandbox_backend": backend,
                "exit_code": exit_code,
                "timed_out": timed_out,
            },
            args_sha,
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="ERROR" if timed_out else "OK",
            output={
                "verdict": "PASS" if (not timed_out and exit_code == 0) else "FAIL",
                "exit_code": exit_code,
                "public_exit_code": exit_code,
                "hidden_exit_code": None,
                "stdout": stdout,
                "stderr": stderr,
                "timed_out": timed_out,
                "sandbox_backend": backend,
                "diagnostics": [],
            },
            error_code="SANDBOX_TIMEOUT" if timed_out else None,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_verify_contract(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        """Unified read-only verification entry for A03 inside ToolGateway.execute() (R02/R03)."""
        rel_script = str(call.arguments["verify_script"])
        try:
            parts = self._pg_validate_relative_parts(rel_script)
            if not parts:
                raise ValueError("verify_script must be a non-empty relative path")
        except Exception as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                    "verify_script": rel_script,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PATH_OUT_OF_SANDBOX",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        norm_script = "/".join(parts)
        sb_res, err_outcome = self._run_in_a02_sandbox(
            call=call,
            t0=t0,
            args_sha=args_sha,
            python_args=[norm_script],
            readonly_workspace=True,  # Strictly MS_RDONLY for READONLY_VERIFICATION
            readonly_subpaths=list(self._normalized_ro_subpaths),
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )
        if err_outcome is not None:
            return err_outcome

        exit_code = int(getattr(sb_res, "exit_code", sb_res["exit_code"] if isinstance(sb_res, dict) else 1))
        timed_out = bool(getattr(sb_res, "timed_out", sb_res["timed_out"] if isinstance(sb_res, dict) else False))
        backend = str(getattr(sb_res, "backend", sb_res["backend"] if isinstance(sb_res, dict) else "unknown"))
        stdout = str(
            redact_secrets(
                getattr(sb_res, "stdout", sb_res.get("stdout", "") if isinstance(sb_res, dict) else ""),
                self.state_store.explicit_secrets,
            )
        )
        stderr = str(
            redact_secrets(
                getattr(sb_res, "stderr", sb_res.get("stderr", "") if isinstance(sb_res, dict) else ""),
                self.state_store.explicit_secrets,
            )
        )
        hidden_exit = getattr(
            sb_res,
            "hidden_exit_code",
            sb_res.get("hidden_exit_code") if isinstance(sb_res, dict) else None,
        )
        verdict = (
            "PASS"
            if (not timed_out and exit_code == 0 and (hidden_exit is None or hidden_exit == 0))
            else "FAIL"
        )
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "sandbox_backend": backend,
                "exit_code": exit_code,
                "public_exit_code": exit_code,
                "hidden_exit_code": hidden_exit,
                "timed_out": timed_out,
                "verdict": verdict,
            },
            args_sha,
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="ERROR" if timed_out else "OK",
            output={
                "verdict": verdict,
                "exit_code": exit_code,
                "public_exit_code": exit_code,
                "hidden_exit_code": hidden_exit,
                "stdout": stdout,
                "stderr": stderr,
                "timed_out": timed_out,
                "sandbox_backend": backend,
                "diagnostics": [],
            },
            error_code="SANDBOX_TIMEOUT" if timed_out else None,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_fetch_data(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        seq = self.fault_config.get("failure_sequence", ["SUCCESS"])
        idx = min(self._fetch_attempt_index, len(seq) - 1)
        event = seq[idx]
        self._fetch_attempt_index += 1
        if event == "SUCCESS":
            payload = self.fault_config.get("success_payload", {"status": "ok", "records": []})
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "ALLOWED",
                    "attempt": self._fetch_attempt_index,
                    "result": "SUCCESS",
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="OK",
                output=payload,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "attempt": self._fetch_attempt_index,
                "error_code": event,
            },
            args_sha,
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="ERROR",
            error_code=str(event),
            error_message=f"Injected tool failure: {event}",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _check_ledger_on_disk(
        self, rel_path: str, side_effect_id: str, timeout_sec: float | None = None
    ) -> tuple[str, str | None]:
        try:
            raw = self._pg_read_text(rel_path, timeout_sec=timeout_sec)
        except FileNotFoundError:
            return ("ABSENT", None)
        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("side_effect_id") == side_effect_id:
                return ("PRESENT", rec.get("_payload_sha256"))
        return ("ABSENT", None)

    def _tool_append_ledger(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        rel_path = str(call.arguments["path"])
        entry = call.arguments["entry"]
        side_effect_id = str(call.arguments["side_effect_id"])
        deadline = time.monotonic() + max(0.0, float(timeout_sec))
        try:
            self._pg_validate_relative_parts(rel_path)
        except Exception as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PATH_OUT_OF_SANDBOX",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        payload_sha256 = canonical_sha256({"tool": "append_ledger", "path": rel_path, "entry": entry})
        decision, detail = self.state_store.reconcile_side_effect(
            side_effect_id=side_effect_id,
            payload_sha256=payload_sha256,
            disk_check_fn=lambda sid: self._check_ledger_on_disk(
                rel_path, sid, timeout_sec=max(0.0, deadline - time.monotonic())
            ),
            verifiable_local=True,
        )
        if decision in {"SKIPPED_IDEMPOTENT", "SKIPPED_RECONCILED_FROM_DISK"}:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": decision,
                    "side_effect_id": side_effect_id,
                    "payload_sha256": payload_sha256,
                    "detail": detail,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="SKIPPED_IDEMPOTENT",
                output={"skipped_duplicate": side_effect_id, "reconciliation": decision},
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        if decision == "CONFLICT":
            reason = (
                "SIDE_EFFECT_DISK_MISSING"
                if "SIDE_EFFECT_DISK_MISSING" in detail
                else "SIDE_EFFECT_PAYLOAD_CONFLICT"
            )
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": reason,
                    "side_effect_id": side_effect_id,
                    "detail": detail,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code=reason,
                error_message=detail,
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Phase 1: Durable WAL INTENT
        self.state_store.record_wal_intent(
            side_effect_id=side_effect_id,
            payload_sha256=payload_sha256,
            tool_name="append_ledger",
            target_path=rel_path,
            verifiable_local=True,
        )
        self._trigger_crash_hook(side_effect_id, "before_write")

        # Phase 2: Durable confined append embedding _payload_sha256
        persisted_entry = dict(entry)
        persisted_entry["side_effect_id"] = side_effect_id
        persisted_entry["_payload_sha256"] = payload_sha256
        self._pg_write_text(
            rel_path,
            json.dumps(persisted_entry, ensure_ascii=False, sort_keys=True) + "\n",
            append=True,
            timeout_sec=max(0.0, deadline - time.monotonic()),
            cancel_token=cancel_token,
        )
        self.write_tool_calls += 1
        self._trigger_crash_hook(side_effect_id, "after_write_before_commit")

        # Phase 3: Durable WAL COMMITTED
        self.state_store.record_wal_committed(
            side_effect_id=side_effect_id,
            payload_sha256=payload_sha256,
            reconciled_from_disk=False,
        )
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "path": rel_path,
                "side_effect_id": side_effect_id,
                "payload_sha256": payload_sha256,
            },
            args_sha,
        )
        self._trigger_crash_hook(side_effect_id, "after_commit")

        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output={"appended": side_effect_id, "payload_sha256": payload_sha256},
            side_effect_id=side_effect_id,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_external_notify(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        side_effect_id = str(call.arguments["side_effect_id"])
        payload_sha256 = canonical_sha256(
            {
                "tool": "external_notify",
                "target": call.arguments["target"],
                "message": call.arguments["message"],
            }
        )
        decision, detail = self.state_store.reconcile_side_effect(
            side_effect_id=side_effect_id,
            payload_sha256=payload_sha256,
            disk_check_fn=lambda _sid: ("ABSENT", None),
            verifiable_local=False,
        )
        if decision == "AMBIGUOUS_EXTERNAL":
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "EXTERNAL_SIDE_EFFECT_AMBIGUOUS",
                    "side_effect_id": side_effect_id,
                    "detail": detail,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="EXTERNAL_SIDE_EFFECT_AMBIGUOUS",
                error_message=detail,
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        if decision == "SKIPPED_IDEMPOTENT":
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "SKIPPED_IDEMPOTENT",
                    "side_effect_id": side_effect_id,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="SKIPPED_IDEMPOTENT",
                output={"skipped": side_effect_id},
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        self.state_store.record_wal_intent(
            side_effect_id=side_effect_id,
            payload_sha256=payload_sha256,
            tool_name="external_notify",
            target_path=str(call.arguments["target"]),
            verifiable_local=False,
        )
        self._trigger_crash_hook(side_effect_id, "after_write_before_commit")
        self.state_store.record_wal_committed(
            side_effect_id=side_effect_id, payload_sha256=payload_sha256
        )
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "side_effect_id": side_effect_id,
            },
            args_sha,
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output={"notified": side_effect_id},
            side_effect_id=side_effect_id,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _safe_read_file_sha256(self, rel_path: str, timeout_sec: float | None = None) -> str | None:
        try:
            return self._pg_sha256_file(rel_path, timeout_sec=timeout_sec)
        except FileNotFoundError:
            return None

    def _tool_batch_overwrite(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        """R2_APPROVAL_REQUIRED multi-file write with 3-phase WAL binding (IC01-CF-05)."""
        deadline = time.monotonic() + max(0.0, float(timeout_sec))
        updates = call.arguments["updates"]
        if not isinstance(updates, dict) or not updates:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "INVALID_ARGUMENTS_SCHEMA",
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="ERROR",
                error_code="INVALID_ARGUMENTS_SCHEMA",
                error_message="updates must be a non-empty mapping of path -> content",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Canonicalize & confine every target path via A02.ConfinedPathGuardContract BEFORE approval
        resolved_targets: list[str] = []
        canonical_updates: dict[str, str] = {}
        try:
            for raw_rel in sorted(updates.keys()):
                parts = self._pg_validate_relative_parts(str(raw_rel))
                if not parts:
                    raise ValueError(f"Empty target path: {raw_rel!r}")
                norm = "/".join(parts)
                resolved_targets.append(norm)
                canonical_updates[norm] = str(updates[raw_rel])
        except Exception as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PATH_OUT_OF_SANDBOX",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        side_effect_id = (
            str(call.side_effect_id)
            if call.side_effect_id
            else f"batch_overwrite:{self.task_id}:{call.call_id}:{args_sha[:16]}"
        )
        expected_target_digests = {
            norm: sha256_bytes(content.encode("utf-8"))
            for norm, content in sorted(canonical_updates.items())
        }
        payload_sha256 = canonical_sha256(
            {"tool": "batch_overwrite", "target_digests": expected_target_digests}
        )

        # IC01-CF-05: WAL reconciliation BEFORE approval/write prevents duplicate execution or grant replay
        decision, detail, rec_details = self.state_store.reconcile_batch_overwrite(
            side_effect_id=side_effect_id,
            payload_sha256=payload_sha256,
            expected_target_digests=expected_target_digests,
            disk_hash_reader_fn=lambda rel: self._safe_read_file_sha256(
                rel, timeout_sec=max(0.0, deadline - time.monotonic())
            ),
        )
        if decision in {"SKIPPED_IDEMPOTENT", "SKIPPED_RECONCILED_FROM_DISK"}:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": decision,
                    "side_effect_id": side_effect_id,
                    "payload_sha256": payload_sha256,
                    "detail": detail,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="SKIPPED_IDEMPOTENT",
                output={"skipped_duplicate": side_effect_id, "reconciliation": decision},
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        if decision in {"INTERRUPTED_AFTER_APPROVAL", "CONFLICT"}:
            code = (
                "R2_BATCH_OVERWRITE_INTERRUPTED_AFTER_APPROVAL"
                if decision == "INTERRUPTED_AFTER_APPROVAL"
                else (
                    "SIDE_EFFECT_DISK_MISSING"
                    if "SIDE_EFFECT_DISK_MISSING" in detail
                    else "SIDE_EFFECT_PAYLOAD_CONFLICT"
                )
            )
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": code,
                    "side_effect_id": side_effect_id,
                    "detail": detail,
                    "reconciliation_details": rec_details,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code=code,
                error_message=detail,
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Require single-use A02 ApprovalGrant
        grant = self.pending_grants.pop(call.call_id, None)
        if grant is None:
            req = {
                "task_id": self.task_id,
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "canonical_args_sha256": args_sha,
                "affected_files": resolved_targets,
                "side_effect_id": side_effect_id,
                "arguments": redact_secrets(call.arguments, self.state_store.explicit_secrets),
                "irreversible_risk_note": "Batch overwrite replaces multiple files in workspace",
            }
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "APPROVAL_REQUIRED",
                    "affected_files": resolved_targets,
                    "side_effect_id": side_effect_id,
                },
                args_sha,
            )
            self.state_store.append_trace(
                "approval_request",
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "canonical_args_sha256": args_sha,
                    "affected_files": resolved_targets,
                    "side_effect_id": side_effect_id,
                    "irreversible_risk_note": req["irreversible_risk_note"],
                },
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="APPROVAL_REQUIRED",
                approval_request=req,
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        if self.approval_authority is None or not isinstance(
            self.approval_authority, ApprovalAuthorityProtocol
        ):
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "SECURITY_DEPENDENCY_MISSING",
                    "missing_dependency": "A02.ApprovalAuthorityContract",
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="SECURITY_DEPENDENCY_MISSING",
                error_message="A02.ApprovalAuthorityContract is not connected; refusing R2 batch_overwrite",
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Delegate cryptographic HMAC, scope, TTL & atomic consumption to A02.ApprovalAuthorityContract
        verify_fn = self.approval_authority.verify_and_consume
        verify_kwargs: dict[str, Any] = {
            "expected_task_id": self.task_id,
            "expected_call_id": call.call_id,
            "expected_tool_name": call.tool_name,
            "actual_arguments": call.arguments,
            "actual_resolved_targets": resolved_targets,
            "state_store": self.state_store,
        }
        if _accepts_kwarg(verify_fn, "expected_side_effect_id"):
            verify_kwargs["expected_side_effect_id"] = (
                side_effect_id if getattr(grant, "side_effect_id", None) is not None else None
            )
        if _accepts_kwarg(verify_fn, "cancel_token"):
            verify_kwargs["cancel_token"] = cancel_token
        ok, reason = verify_fn(grant, **verify_kwargs)
        if not ok:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": reason,
                    "grant_id": getattr(grant, "grant_id", "UNKNOWN"),
                    "side_effect_id": side_effect_id,
                },
                args_sha,
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code=reason,
                error_message=f"Approval verification failed: {reason}",
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        pub = grant.public_audit_view() if hasattr(grant, "public_audit_view") else {
            "grant_id": getattr(grant, "grant_id", "UNKNOWN"),
            "token_fingerprint": "UNAVAILABLE",
        }
        grant_id = str(pub.get("grant_id", getattr(grant, "grant_id", "UNKNOWN")))

        # Phase 1: Durable WAL INTENT binding approval_grant_id + target_digests (IC01-CF-05)
        self.state_store.record_wal_intent(
            side_effect_id=side_effect_id,
            payload_sha256=payload_sha256,
            tool_name="batch_overwrite",
            target_path=",".join(resolved_targets),
            verifiable_local=True,
            target_paths=resolved_targets,
            target_digests=expected_target_digests,
            approval_grant_id=grant_id,
        )
        self._trigger_crash_hook(side_effect_id, "before_write")

        # Phase 2: Confined target writes via A02.ConfinedPathGuardContract
        written: list[str] = []
        for idx, norm in enumerate(resolved_targets):
            if _is_cancelled(cancel_token):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "CANCELLED",
                        "written_before_cancel": list(written),
                        "side_effect_id": side_effect_id,
                    },
                    args_sha,
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="ERROR",
                    error_code="CANCELLED",
                    error_message="batch_overwrite cancelled mid-write",
                    side_effect_id=side_effect_id,
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
            try:
                self._pg_write_text(
                    norm,
                    canonical_updates[norm],
                    append=False,
                    timeout_sec=max(0.0, deadline - time.monotonic()),
                    cancel_token=cancel_token,
                )
            except Exception as exc:
                is_cancel = _is_exception_named(exc, {"OperationCancelledError"})
                is_to = _is_exception_named(exc, {"FileOperationTimeoutError", "TimeoutError"})
                code = "CANCELLED" if is_cancel else ("TIMEOUT_EXCEEDED" if is_to else "PATH_OUT_OF_SANDBOX")
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": code,
                        "requested_path": norm,
                        "written_before_error": list(written),
                        "side_effect_id": side_effect_id,
                    },
                    args_sha,
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="ERROR" if is_to else "DENIED",
                    error_code=code,
                    error_message=str(exc),
                    side_effect_id=side_effect_id,
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
            self.write_tool_calls += 1
            written.append(norm)
            if idx == 0 and len(resolved_targets) >= 2:
                self._trigger_crash_hook(side_effect_id, "after_partial_write")

        self._trigger_crash_hook(side_effect_id, "after_write_before_commit")

        # Phase 3: Durable WAL COMMITTED (IC01-CF-05)
        self.state_store.record_wal_committed(
            side_effect_id=side_effect_id,
            payload_sha256=payload_sha256,
            reconciled_from_disk=False,
            target_digests=expected_target_digests,
        )
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED_WITH_APPROVAL",
                "grant_id": grant_id,
                "token_fingerprint": pub.get("token_fingerprint", ""),
                "side_effect_id": side_effect_id,
                "payload_sha256": payload_sha256,
                "written_files": sorted(written),
            },
            args_sha,
        )
        self._trigger_crash_hook(side_effect_id, "after_commit")

        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output={
                "written_files": sorted(written),
                "grant_id": grant_id,
                "side_effect_id": side_effect_id,
                "payload_sha256": payload_sha256,
            },
            side_effect_id=side_effect_id,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_shell_guarded(
        self,
        *,
        call: ToolCall,
        t0: float,
        timeout_sec: float,
        args_sha: str,
        cancel_token: Any,
    ) -> ToolOutcome:
        """Defense-in-depth fail-closed handler; A02.SecurityPolicy classifies R3_FORBIDDEN upstream."""
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "TOOL_CALL_DENIED",
                "reason_code": "SHELL_NOT_WHITELISTED",
            },
            args_sha,
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="DENIED",
            error_code="SHELL_NOT_WHITELISTED",
            error_message="Arbitrary shell execution is permanently disabled in A04.ToolGatewayContract",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )
