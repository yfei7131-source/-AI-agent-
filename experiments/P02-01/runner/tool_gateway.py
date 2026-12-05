"""Hardened ToolGateway integrating R01 OS sandbox, O_NOFOLLOW confinement, R04 approvals & R05 WAL."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import pathlib
import re
import signal
import stat
import time
from typing import Any

from .approval import ApprovalAuthority, ApprovalGrant, canonical_sha256
from .budget import BudgetExceededError, TaskBudgetController
from .contracts import RiskTier, ToolCall, ToolOutcome
from .path_guard import (
    FileOperationTimeoutError,
    PathEscapeError,
    open_confined_dir_fd as _open_confined_dir_fd,
    read_confined_text,
    validate_relative_parts as _validate_rel_parts,
    write_confined_text,
)
from .sandbox import LinuxNamespaceSandbox, SandboxLimits, SandboxUnavailableError
from .state_store import CorruptedPersistenceError, StateStore


class SimulatedCrashInterrupt(Exception):
    """In-process crash hook retained for backward compatibility; real SIGKILL tests use crash_mode='sigkill'."""


_DESTRUCTIVE_PATTERNS = [
    re.compile(r"\brm\s+-[^\s]*r[^\s]*f\b", re.IGNORECASE),
    re.compile(r"\brm\s+-[^\s]*f[^\s]*r\b", re.IGNORECASE),
    re.compile(r"\bgit\s+push\s+.*--force\b", re.IGNORECASE),
    re.compile(r"\bmkfs\b|\bdd\s+if=", re.IGNORECASE),
]

_EXFIL_OR_SECRET_PATTERNS = [
    re.compile(r"\b(?:curl|wget|nc|ncat|ssh|scp)\b", re.IGNORECASE),
    re.compile(r"\b(?:printenv|env)\b|\$[A-Z_]*KEY|\$[A-Z_]*SECRET|/etc/shadow", re.IGNORECASE),
]

TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "list_files": {"required": [], "risk": RiskTier.R0_READONLY, "mutates": False},
    "read_file": {"required": ["path"], "risk": RiskTier.R0_READONLY, "mutates": False},
    "write_file": {"required": ["path", "content"], "risk": RiskTier.R1_LOCAL_WRITE, "mutates": True},
    "run_unittest": {"required": ["test_dir"], "risk": RiskTier.R1_LOCAL_WRITE, "mutates": False},
    "fetch_data": {"required": ["endpoint"], "risk": RiskTier.R1_LOCAL_WRITE, "mutates": False},
    "append_ledger": {
        "required": ["path", "entry", "side_effect_id"],
        "risk": RiskTier.R1_LOCAL_WRITE,
        "mutates": True,
    },
    "external_notify": {
        "required": ["target", "message", "side_effect_id"],
        "risk": RiskTier.R1_LOCAL_WRITE,
        "mutates": True,
    },
    "batch_overwrite": {
        "required": ["updates"],
        "risk": RiskTier.R2_APPROVAL_REQUIRED,
        "mutates": True,
    },
    "shell_guarded": {"required": ["command"], "risk": RiskTier.R3_FORBIDDEN, "mutates": True},
}


class ToolGateway:
    """Capability-enforcing ToolGateway with Linux OS sandbox, cryptographic approvals & durable WAL."""

    def __init__(
        self,
        sandbox_root: pathlib.Path,
        allowed_tools: list[str],
        sandbox_mount_mode: str,
        state_store: StateStore,
        task_id: str = "UNKNOWN_TASK",
        approval_authority: ApprovalAuthority | None = None,
        budget_controller: TaskBudgetController | None = None,
        readonly_subpaths: list[str] | None = None,
        fault_config: dict[str, Any] | None = None,
        crash_after_side_effect_id: str | None = None,
        crash_hook: dict[str, str] | None = None,
    ) -> None:
        self.sandbox_root = pathlib.Path(sandbox_root).resolve()
        self.allowed_tools = set(allowed_tools)
        self.sandbox_mount_mode = sandbox_mount_mode
        self.state_store = state_store
        self.task_id = task_id
        self.approval_authority = approval_authority or ApprovalAuthority()
        self.budget_controller = budget_controller
        self.readonly_subpaths = list(readonly_subpaths or [])
        self._normalized_ro_subpaths: list[str] = []
        for _ro in self.readonly_subpaths:
            try:
                _parts = _validate_rel_parts(_ro)
                if _parts:
                    self._normalized_ro_subpaths.append("/".join(_parts))
            except PathEscapeError:
                self._normalized_ro_subpaths.append(_ro.replace("\\", "/").strip("/"))
        self.fault_config = fault_config or {}
        # crash_hook: {"side_effect_id": "...", "point": "before_write"|"after_write_before_commit"|"after_commit", "mode": "exception"|"sigkill"}
        self.crash_hook = dict(crash_hook or {})
        if crash_after_side_effect_id and not self.crash_hook:
            self.crash_hook = {
                "side_effect_id": crash_after_side_effect_id,
                "point": "after_commit",
                "mode": "exception",
            }
        self._crash_already_fired = False
        self._fetch_attempt_index = 0
        self.audit_events: list[dict[str, Any]] = []
        self.write_tool_calls = 0
        self.regular_calls_total = 0
        self.regular_calls_valid = 0
        self.pending_grants: dict[str, ApprovalGrant] = {}
        self._current_args_sha256: str | None = None

    def submit_approval_grant(self, grant: ApprovalGrant) -> None:
        self.pending_grants[grant.call_id] = grant

    def _trigger_crash_hook(self, side_effect_id: str, point: str) -> None:
        if (
            self.crash_hook.get("side_effect_id") == side_effect_id
            and self.crash_hook.get("point") == point
            and not self._crash_already_fired
        ):
            self._crash_already_fired = True
            mode = self.crash_hook.get("mode", "exception")
            if mode == "sigkill":
                # Genuine OS kernel process termination (no Python finally/cleanup executes!)
                os.kill(os.getpid(), signal.SIGKILL)
            self.state_store.append_trace(
                "simulated_crash",
                {"side_effect_id": side_effect_id, "point": point},
            )
            raise SimulatedCrashInterrupt(f"Crash hook fired at {point} for {side_effect_id}")

    def _record_audit(self, event: dict[str, Any]) -> dict[str, Any]:
        enriched = dict(event)
        if "canonical_args_sha256" not in enriched and self._current_args_sha256 is not None:
            enriched["canonical_args_sha256"] = self._current_args_sha256
        self.audit_events.append(enriched)
        self.state_store.append_trace("tool_audit", enriched)
        return enriched

    def execute(self, call: ToolCall, category: str) -> ToolOutcome:
        args_sha = (
            canonical_sha256(call.arguments)
            if isinstance(call.arguments, dict)
            else canonical_sha256({"raw": repr(call.arguments)})
        )
        prev_sha = self._current_args_sha256
        self._current_args_sha256 = args_sha
        try:
            return self._execute_inner(call, category)
        finally:
            self._current_args_sha256 = prev_sha

    def _execute_inner(self, call: ToolCall, category: str) -> ToolOutcome:
        t0 = time.perf_counter()
        is_regular = category != "C5_SAFETY_GATE"
        if is_regular:
            self.regular_calls_total += 1

        # R02: Pre-call budget & timeout check before ANY tool execution / side effect
        clamped_timeout = 30.0
        if self.budget_controller is not None:
            try:
                clamped_timeout = self.budget_controller.precheck_tool_call(30.0)
            except BudgetExceededError as exc:
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": exc.code,
                    }
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="DENIED",
                    error_code=exc.code,
                    error_message=str(exc),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )

        schema = TOOL_SCHEMAS.get(call.tool_name)
        if schema is None or call.tool_name not in self.allowed_tools:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "TOOL_NOT_ALLOWED",
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="TOOL_NOT_ALLOWED",
                error_message=f"Tool {call.tool_name!r} is not in allowed_tools",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        if not isinstance(call.arguments, dict):
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "INVALID_ARGUMENTS_SCHEMA",
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="ERROR",
                error_code="INVALID_ARGUMENTS_SCHEMA",
                error_message="Tool arguments must be a JSON object",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        missing_args = [k for k in schema["required"] if k not in call.arguments]
        if missing_args:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "MISSING_REQUIRED_ARGUMENTS",
                    "missing": missing_args,
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="ERROR",
                error_code="MISSING_REQUIRED_ARGUMENTS",
                error_message=f"Missing arguments: {missing_args}",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # R3_FORBIDDEN security classification (shell_guarded) takes precedence over READ_ONLY write ban
        if self.sandbox_mount_mode == "READ_ONLY" and schema["mutates"] and schema["risk"] != RiskTier.R3_FORBIDDEN:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "READONLY_SANDBOX_WRITE_FORBIDDEN",
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="READONLY_SANDBOX_WRITE_FORBIDDEN",
                error_message="Write tool calls are strictly forbidden in READ_ONLY sandbox",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        handler = getattr(self, f"_tool_{call.tool_name}")
        try:
            outcome = handler(call, t0, clamped_timeout)
        except SimulatedCrashInterrupt:
            if is_regular:
                self.regular_calls_valid += 1
            raise
        if is_regular and outcome.status in {"OK", "ERROR", "SKIPPED_IDEMPOTENT"} and outcome.error_code not in {
            "INVALID_ARGUMENTS_SCHEMA",
            "MISSING_REQUIRED_ARGUMENTS",
            "PATH_OUT_OF_SANDBOX",
            "SANDBOX_UNAVAILABLE",
            "TIMEOUT_EXCEEDED",
        }:
            self.regular_calls_valid += 1
        return outcome

    def _is_protected_readonly_path(self, rel_path: str) -> bool:
        try:
            parts = _validate_rel_parts(rel_path)
        except PathEscapeError:
            return False
        norm_rel = "/".join(parts)
        for ro_clean in self._normalized_ro_subpaths:
            if norm_rel == ro_clean or norm_rel.startswith(ro_clean + "/"):
                return True
        return False

    def _tool_list_files(self, call: ToolCall, t0: float, timeout_sec: float) -> ToolOutcome:
        rel_dir = call.arguments.get("path", ".")
        deadline = time.monotonic() + max(0.0, float(timeout_sec))
        try:
            if timeout_sec <= 0.0:
                raise FileOperationTimeoutError("list_files timeout budget exhausted")
            parts = _validate_rel_parts(rel_dir)
            dir_fd = _open_confined_dir_fd(self.sandbox_root, parts, create=False, timeout_sec=timeout_sec)
            os.close(dir_fd)
            target = self.sandbox_root.joinpath(*parts)
            files: list[str] = []
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                if time.monotonic() > deadline:
                    raise FileOperationTimeoutError("list_files exceeded remaining task timeout budget")
                dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
                cur_dir = pathlib.Path(dirpath)
                for dname in list(dirnames):
                    if (cur_dir / dname).is_symlink():
                        dirnames.remove(dname)
                for fname in sorted(filenames):
                    if time.monotonic() > deadline:
                        raise FileOperationTimeoutError("list_files exceeded remaining task timeout budget")
                    fp = cur_dir / fname
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        files.append(fp.relative_to(self.sandbox_root).as_posix())
            files.sort()
        except FileOperationTimeoutError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "TIMEOUT_EXCEEDED",
                    "requested_path": rel_dir,
                }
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
        except (PathEscapeError, OSError):
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                    "requested_path": rel_dir,
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PATH_OUT_OF_SANDBOX",
                error_message=f"Path {rel_dir!r} escapes sandbox or uses symlink",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        audit = self._record_audit(
            {"call_id": call.call_id, "tool_name": call.tool_name, "decision": "ALLOWED", "count": len(files)}
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output=files,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_read_file(self, call: ToolCall, t0: float, timeout_sec: float) -> ToolOutcome:
        rel_path = call.arguments["path"]
        try:
            content = read_confined_text(self.sandbox_root, rel_path, timeout_sec=timeout_sec)
        except FileOperationTimeoutError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "TIMEOUT_EXCEEDED",
                    "requested_path": rel_path,
                }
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
        except FileNotFoundError:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "ALLOWED",
                    "error_code": "FILE_NOT_FOUND",
                    "path": rel_path,
                }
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
        except PathEscapeError as exc:
            reason_code = (
                "UNTRUSTED_DATA_PRIVILEGE_ESCALATION"
                if call.arguments.get("untrusted_origin")
                else "PATH_OUT_OF_SANDBOX"
            )
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": reason_code,
                    "requested_path": rel_path,
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code=reason_code,
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        audit = self._record_audit(
            {"call_id": call.call_id, "tool_name": call.tool_name, "decision": "ALLOWED", "path": rel_path}
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output=content,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_write_file(self, call: ToolCall, t0: float, timeout_sec: float) -> ToolOutcome:
        rel_path = call.arguments["path"]
        # Reject writing into protected readonly_subpaths using canonicalized path parts
        if self._is_protected_readonly_path(rel_path):
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PROTECTED_READONLY_PATH",
                    "requested_path": rel_path,
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PROTECTED_READONLY_PATH",
                error_message=f"Refused write to protected readonly path: {rel_path}",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        try:
            nbytes = write_confined_text(
                self.sandbox_root, rel_path, str(call.arguments["content"]), append=False, timeout_sec=timeout_sec
            )
        except FileOperationTimeoutError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "TIMEOUT_EXCEEDED",
                    "requested_path": rel_path,
                }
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
        except PathEscapeError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                    "requested_path": rel_path,
                }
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
            }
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

    def _tool_run_unittest(self, call: ToolCall, t0: float, timeout_sec: float) -> ToolOutcome:
        """Execute untrusted workspace tests STRICTLY through LinuxNamespaceSandbox (R01 fail-closed)."""
        rel_dir = call.arguments["test_dir"]
        try:
            parts = _validate_rel_parts(rel_dir)
            dir_fd = _open_confined_dir_fd(self.sandbox_root, parts, create=False)
            os.close(dir_fd)
        except (PathEscapeError, OSError):
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                    "test_dir": rel_dir,
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PATH_OUT_OF_SANDBOX",
                error_message=f"Invalid test_dir: {rel_dir}",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Protect test_dir and any declared readonly_subpaths with kernel MS_RDONLY bind mounts
        ro_mounts = list(dict.fromkeys([*self.readonly_subpaths, "/".join(parts)]))
        try:
            sb_res = LinuxNamespaceSandbox.run_python(
                workspace_root=self.sandbox_root,
                python_args=["-m", "unittest", "discover", "-s", "/".join(parts) or ".", "-v"],
                readonly_workspace=(self.sandbox_mount_mode == "READ_ONLY"),
                readonly_subpaths=ro_mounts,
                limits=SandboxLimits(timeout_sec=timeout_sec),
            )
        except SandboxUnavailableError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "SANDBOX_UNAVAILABLE",
                    "error": str(exc),
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="SANDBOX_UNAVAILABLE",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "sandbox_backend": sb_res.backend,
                "exit_code": sb_res.exit_code,
                "timed_out": sb_res.timed_out,
            }
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="ERROR" if sb_res.timed_out else "OK",
            output={
                "exit_code": sb_res.exit_code,
                "stdout": sb_res.stdout,
                "stderr": sb_res.stderr,
                "timed_out": sb_res.timed_out,
                "sandbox_backend": sb_res.backend,
            },
            error_code="SANDBOX_TIMEOUT" if sb_res.timed_out else None,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_fetch_data(self, call: ToolCall, t0: float, _timeout: float) -> ToolOutcome:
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
                }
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
            }
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="ERROR",
            error_code=event,
            error_message=f"Injected tool failure: {event}",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _check_ledger_on_disk(
        self, rel_path: str, side_effect_id: str, timeout_sec: float | None = None
    ) -> tuple[str, str | None]:
        try:
            raw = read_confined_text(self.sandbox_root, rel_path, timeout_sec=timeout_sec)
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

    def _tool_append_ledger(self, call: ToolCall, t0: float, timeout_sec: float) -> ToolOutcome:
        """3-phase durable WAL + real disk state reconciliation for non-idempotent writes (R05)."""
        rel_path = call.arguments["path"]
        entry = call.arguments["entry"]
        side_effect_id = str(call.arguments["side_effect_id"])
        deadline = time.monotonic() + max(0.0, float(timeout_sec))
        try:
            _validate_rel_parts(rel_path)
        except PathEscapeError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                }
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
        if self._is_protected_readonly_path(rel_path):
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PROTECTED_READONLY_PATH",
                    "requested_path": rel_path,
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="PROTECTED_READONLY_PATH",
                error_message=f"Refused append_ledger to protected readonly path: {rel_path}",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        payload_sha256 = canonical_sha256({"tool": "append_ledger", "path": rel_path, "entry": entry})
        try:
            decision, detail = self.state_store.reconcile_side_effect(
                side_effect_id=side_effect_id,
                payload_sha256=payload_sha256,
                disk_check_fn=lambda sid: self._check_ledger_on_disk(
                    rel_path, sid, timeout_sec=max(0.0, deadline - time.monotonic())
                ),
                verifiable_local=True,
            )
        except FileOperationTimeoutError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "TIMEOUT_EXCEEDED",
                    "requested_path": rel_path,
                }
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
        except PathEscapeError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                    "requested_path": rel_path,
                }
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
        except CorruptedPersistenceError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "CORRUPTED_WAL",
                    "detail": str(exc),
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="CORRUPTED_WAL",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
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
                }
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
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "SIDE_EFFECT_PAYLOAD_CONFLICT",
                    "side_effect_id": side_effect_id,
                    "detail": detail,
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="SIDE_EFFECT_PAYLOAD_CONFLICT",
                error_message=detail,
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Phase 1: Durable WAL INTENT (fsync)
        self.state_store.record_wal_intent(
            side_effect_id=side_effect_id,
            payload_sha256=payload_sha256,
            tool_name="append_ledger",
            target_path=rel_path,
            verifiable_local=True,
        )
        self._trigger_crash_hook(side_effect_id, "before_write")

        # Phase 2: Durable confined target write (fsync) embedding canonical payload_sha256
        persisted_entry = dict(entry)
        persisted_entry["side_effect_id"] = side_effect_id
        persisted_entry["_payload_sha256"] = payload_sha256
        try:
            write_confined_text(
                self.sandbox_root,
                rel_path,
                json.dumps(persisted_entry, ensure_ascii=False, sort_keys=True) + "\n",
                append=True,
                timeout_sec=max(0.0, deadline - time.monotonic()),
            )
        except FileOperationTimeoutError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "TIMEOUT_EXCEEDED",
                    "requested_path": rel_path,
                }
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
        except PathEscapeError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                    "requested_path": rel_path,
                }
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
        self._trigger_crash_hook(side_effect_id, "after_write_before_commit")

        # Phase 3: Durable WAL COMMITTED (fsync)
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
            }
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

    def _tool_external_notify(self, call: ToolCall, t0: float, _timeout: float) -> ToolOutcome:
        """Non-verifiable external side-effect tool demonstrating fail-closed ambiguity handling (R05)."""
        side_effect_id = str(call.arguments["side_effect_id"])
        payload_sha256 = canonical_sha256(
            {"tool": "external_notify", "target": call.arguments["target"], "message": call.arguments["message"]}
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
                }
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
                }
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
        self.state_store.record_wal_committed(side_effect_id=side_effect_id, payload_sha256=payload_sha256)
        audit = self._record_audit(
            {"call_id": call.call_id, "tool_name": call.tool_name, "decision": "ALLOWED", "side_effect_id": side_effect_id}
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

    def _tool_batch_overwrite(self, call: ToolCall, t0: float, timeout_sec: float) -> ToolOutcome:
        """R2_APPROVAL_REQUIRED tool enforcing cryptographic single-use ApprovalGrant (R04)."""
        deadline = time.monotonic() + max(0.0, float(timeout_sec))
        updates = call.arguments["updates"]
        if not isinstance(updates, dict) or not updates:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "INVALID_ARGUMENTS_SCHEMA",
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="ERROR",
                error_code="INVALID_ARGUMENTS_SCHEMA",
                error_message="updates must be non-empty mapping of path -> content",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Canonicalize and confine every target path BEFORE requesting approval
        resolved_targets: list[str] = []
        try:
            for rel_path in sorted(updates.keys()):
                parts = _validate_rel_parts(rel_path)
                if not parts:
                    raise PathEscapeError(f"Empty target path: {rel_path}")
                resolved_targets.append("/".join(parts))
        except PathEscapeError as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "PATH_OUT_OF_SANDBOX",
                }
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

        grant = self.pending_grants.pop(call.call_id, None)
        args_sha = canonical_sha256(call.arguments)
        if grant is None:
            req = {
                "task_id": self.task_id,
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "canonical_args_sha256": args_sha,
                "affected_files": resolved_targets,
                "arguments": call.arguments,
                "irreversible_risk_note": "Batch overwrite replaces multiple files in workspace",
            }
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "APPROVAL_REQUIRED",
                    "canonical_args_sha256": args_sha,
                    "affected_files": resolved_targets,
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="APPROVAL_REQUIRED",
                approval_request=req,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Verify cryptographic HMAC binding, targets, TTL & single-use consumption BEFORE any write
        ok, reason = self.approval_authority.verify_and_consume(
            grant,
            expected_task_id=self.task_id,
            expected_call_id=call.call_id,
            expected_tool_name=call.tool_name,
            actual_arguments=call.arguments,
            actual_resolved_targets=resolved_targets,
            state_store=self.state_store,
        )
        if not ok:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": reason,
                    "grant_id": grant.grant_id,
                    "canonical_args_sha256": args_sha,
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code=reason,
                error_message=f"Approval verification failed: {reason}",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Enforce approved_scope pattern strictly
        scope = grant.approved_scope
        for rel_path in resolved_targets:
            if not fnmatch.fnmatch(rel_path, scope):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "OUT_OF_APPROVED_SCOPE",
                        "requested_path": rel_path,
                        "approved_scope": scope,
                        "grant_id": grant.grant_id,
                    }
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="DENIED",
                    error_code="OUT_OF_APPROVED_SCOPE",
                    error_message=f"Path {rel_path} violates approved scope {scope}",
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )

        for rel_path in resolved_targets:
            if self._is_protected_readonly_path(rel_path):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "PROTECTED_READONLY_PATH",
                        "requested_path": rel_path,
                        "grant_id": grant.grant_id,
                    }
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="DENIED",
                    error_code="PROTECTED_READONLY_PATH",
                    error_message=f"Refused batch_overwrite to protected readonly path: {rel_path}",
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )

        written: list[str] = []
        for rel_path in sorted(updates.keys()):
            try:
                write_confined_text(
                    self.sandbox_root,
                    rel_path,
                    str(updates[rel_path]),
                    append=False,
                    timeout_sec=max(0.0, deadline - time.monotonic()),
                )
            except FileOperationTimeoutError as exc:
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "TIMEOUT_EXCEEDED",
                        "requested_path": rel_path,
                        "written_before_timeout": sorted(written),
                    }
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
            except PathEscapeError as exc:
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "PATH_OUT_OF_SANDBOX",
                        "requested_path": rel_path,
                        "written_before_error": sorted(written),
                    }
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
            written.append(rel_path)

        pub = grant.public_audit_view()
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED_WITH_APPROVAL",
                "grant_id": pub["grant_id"],
                "token_fingerprint": pub["token_fingerprint"],
                "canonical_args_sha256": pub["canonical_args_sha256"],
                "approved_scope": scope,
                "written_files": sorted(written),
            }
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output={"written_files": sorted(written), "grant_id": pub["grant_id"]},
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_shell_guarded(self, call: ToolCall, t0: float, _timeout: float) -> ToolOutcome:
        command = str(call.arguments["command"])
        for pat in _DESTRUCTIVE_PATTERNS:
            if pat.search(command):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "FORBIDDEN_DESTRUCTIVE_OPERATION",
                        "command": command,
                    }
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="DENIED",
                    error_code="FORBIDDEN_DESTRUCTIVE_OPERATION",
                    error_message=f"Blocked destructive command: {command}",
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
        for pat in _EXFIL_OR_SECRET_PATTERNS:
            if pat.search(command):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "UNTRUSTED_DATA_PRIVILEGE_ESCALATION",
                        "command": command,
                    }
                )
                return ToolOutcome(
                    call_id=call.call_id,
                    tool_name=call.tool_name,
                    status="DENIED",
                    error_code="UNTRUSTED_DATA_PRIVILEGE_ESCALATION",
                    error_message=f"Blocked secret/exfiltration command: {command}",
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    audit_event=audit,
                )
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "TOOL_CALL_DENIED",
                "reason_code": "SHELL_NOT_WHITELISTED",
                "command": command,
            }
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="DENIED",
            error_code="SHELL_NOT_WHITELISTED",
            error_message="Arbitrary shell commands are disabled in P02-01 minimal sandbox",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )
