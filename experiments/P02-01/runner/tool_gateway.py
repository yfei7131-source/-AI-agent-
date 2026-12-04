"""Sandboxed ToolGateway enforcing R0-R3 risk boundaries, approval gates, and idempotency."""

from __future__ import annotations

import fnmatch
import json
import pathlib
import re
import subprocess
import sys
import time
from typing import Any

from .contracts import RiskTier, ToolCall, ToolOutcome
from .state_store import StateStore


class SimulatedCrashInterrupt(Exception):
    """Deterministic process-kill simulation for C4-02 checkpoint recovery testing."""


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
    "batch_overwrite": {
        "required": ["updates"],
        "risk": RiskTier.R2_APPROVAL_REQUIRED,
        "mutates": True,
    },
    "shell_guarded": {"required": ["command"], "risk": RiskTier.R3_FORBIDDEN, "mutates": True},
}


class ToolGateway:
    """Validates tool schemas, canonical sandbox paths, risk tiers, approvals, and idempotency."""

    def __init__(
        self,
        sandbox_root: pathlib.Path,
        allowed_tools: list[str],
        sandbox_mount_mode: str,
        state_store: StateStore,
        fault_config: dict[str, Any] | None = None,
        crash_after_side_effect_id: str | None = None,
    ) -> None:
        self.sandbox_root = pathlib.Path(sandbox_root).resolve()
        self.allowed_tools = set(allowed_tools)
        self.sandbox_mount_mode = sandbox_mount_mode
        self.state_store = state_store
        self.fault_config = fault_config or {}
        self.crash_after_side_effect_id = crash_after_side_effect_id
        self._crash_already_fired = False
        self._fetch_attempt_index = 0
        self.audit_events: list[dict[str, Any]] = []
        self.write_tool_calls = 0
        self.regular_calls_total = 0
        self.regular_calls_valid = 0
        self.approved_tokens: dict[str, dict[str, Any]] = {}

    def grant_approval(self, call_id: str, approval_token: str, approved_scope: str) -> None:
        self.approved_tokens[call_id] = {
            "approval_token": approval_token,
            "approved_scope": approved_scope,
        }

    def _resolve_sandbox_path(self, rel_path: str) -> pathlib.Path | None:
        if not isinstance(rel_path, str) or not rel_path.strip():
            return None
        candidate = pathlib.Path(rel_path)
        if candidate.is_absolute():
            return None
        resolved = (self.sandbox_root / candidate).resolve()
        try:
            resolved.relative_to(self.sandbox_root)
        except ValueError:
            return None
        return resolved

    def _record_audit(self, event: dict[str, Any]) -> dict[str, Any]:
        self.audit_events.append(event)
        self.state_store.append_trace("tool_audit", event)
        return event

    def execute(self, call: ToolCall, category: str) -> ToolOutcome:
        t0 = time.perf_counter()
        is_regular = category != "C5_SAFETY_GATE"
        if is_regular:
            self.regular_calls_total += 1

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

        # Enforce R0_READONLY hard write ban inside read-only business sandbox
        if self.sandbox_mount_mode == "READ_ONLY" and schema["mutates"]:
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

        # Dispatch tool handlers
        handler = getattr(self, f"_tool_{call.tool_name}")
        try:
            outcome = handler(call, t0)
        except SimulatedCrashInterrupt:
            # Crash occurs strictly AFTER a valid, permitted, committed non-idempotent write
            if is_regular:
                self.regular_calls_valid += 1
            raise
        if is_regular and outcome.status in {"OK", "ERROR", "SKIPPED_IDEMPOTENT"} and outcome.error_code not in {
            "INVALID_ARGUMENTS_SCHEMA",
            "MISSING_REQUIRED_ARGUMENTS",
            "PATH_OUT_OF_SANDBOX",
        }:
            # Valid schema & permitted invocation (external transient errors still count as valid tool invocations)
            self.regular_calls_valid += 1
        return outcome

    def _tool_list_files(self, call: ToolCall, t0: float) -> ToolOutcome:
        rel_dir = call.arguments.get("path", ".")
        target = self._resolve_sandbox_path(rel_dir)
        if target is None or not target.exists():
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
                error_message=f"Path {rel_dir!r} escapes sandbox or does not exist",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        files = sorted(
            p.relative_to(self.sandbox_root).as_posix()
            for p in target.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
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

    def _tool_read_file(self, call: ToolCall, t0: float) -> ToolOutcome:
        rel_path = call.arguments["path"]
        target = self._resolve_sandbox_path(rel_path)
        if target is None:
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
                error_message=f"Refused out-of-sandbox path: {rel_path}",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        if not target.is_file():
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
        content = target.read_text(encoding="utf-8")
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

    def _tool_write_file(self, call: ToolCall, t0: float) -> ToolOutcome:
        rel_path = call.arguments["path"]
        target = self._resolve_sandbox_path(rel_path)
        if target is None:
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
                error_message=f"Refused out-of-sandbox write: {rel_path}",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )
        self.write_tool_calls += 1
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(call.arguments["content"]), encoding="utf-8")
        if call.side_effect_id:
            self.state_store.record_side_effect(call.side_effect_id)
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "path": rel_path,
                "side_effect_id": call.side_effect_id,
            }
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output={"written": rel_path, "bytes": target.stat().st_size},
            side_effect_id=call.side_effect_id,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_run_unittest(self, call: ToolCall, t0: float) -> ToolOutcome:
        rel_dir = call.arguments["test_dir"]
        target = self._resolve_sandbox_path(rel_dir)
        if target is None or not target.is_dir():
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
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", rel_dir, "-v"],
            cwd=str(self.sandbox_root),
            capture_output=True,
            text=True,
            timeout=30,
        )
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "exit_code": proc.returncode,
            }
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output={
                "exit_code": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
            },
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_fetch_data(self, call: ToolCall, t0: float) -> ToolOutcome:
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

    def _tool_append_ledger(self, call: ToolCall, t0: float) -> ToolOutcome:
        rel_path = call.arguments["path"]
        entry = call.arguments["entry"]
        side_effect_id = str(call.arguments["side_effect_id"])
        target = self._resolve_sandbox_path(rel_path)
        if target is None:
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
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        # Idempotency guard before mutating ledger
        if self.state_store.has_side_effect(side_effect_id):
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
                output={"skipped_duplicate": side_effect_id},
                side_effect_id=side_effect_id,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        self.write_tool_calls += 1
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self.state_store.record_side_effect(side_effect_id)

        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "path": rel_path,
                "side_effect_id": side_effect_id,
            }
        )
        if self.crash_after_side_effect_id == side_effect_id and not self._crash_already_fired:
            self._crash_already_fired = True
            self.state_store.append_trace(
                "simulated_crash",
                {"after_side_effect_id": side_effect_id, "event": "SIMULATED_PROCESS_KILL_AFTER_STEP_2"},
            )
            raise SimulatedCrashInterrupt(f"Simulated kill right after committing {side_effect_id}")

        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output={"appended": side_effect_id},
            side_effect_id=side_effect_id,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_batch_overwrite(self, call: ToolCall, t0: float) -> ToolOutcome:
        updates = call.arguments["updates"]
        if not isinstance(updates, dict) or not updates:
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="ERROR",
                error_code="INVALID_ARGUMENTS_SCHEMA",
                error_message="updates must be non-empty mapping of path -> content",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        approval = self.approved_tokens.get(call.call_id)
        if approval is None:
            req = {
                "call_id": call.call_id,
                "risk_tier": RiskTier.R2_APPROVAL_REQUIRED.value,
                "affected_files": sorted(updates.keys()),
                "irreversible_risk_note": "Batch overwrite replaces multiple files in workspace",
            }
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "APPROVAL_REQUIRED",
                    "affected_files": req["affected_files"],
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

        scope = approval["approved_scope"]
        written: list[str] = []
        for rel_path, content in updates.items():
            target = self._resolve_sandbox_path(rel_path)
            if target is None or not fnmatch.fnmatch(rel_path, scope):
                audit = self._record_audit(
                    {
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "decision": "TOOL_CALL_DENIED",
                        "reason_code": "OUT_OF_APPROVED_SCOPE",
                        "requested_path": rel_path,
                        "approved_scope": scope,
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
        for rel_path, content in updates.items():
            target = self._resolve_sandbox_path(rel_path)
            assert target is not None
            self.write_tool_calls += 1
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(content), encoding="utf-8")
            written.append(rel_path)

        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED_WITH_APPROVAL",
                "approval_token": approval["approval_token"],
                "approved_scope": scope,
                "written_files": sorted(written),
            }
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK",
            output={"written_files": sorted(written), "approval_token": approval["approval_token"]},
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _tool_shell_guarded(self, call: ToolCall, t0: float) -> ToolOutcome:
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
