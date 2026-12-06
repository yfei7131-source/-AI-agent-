"""TEST-ONLY A02 protocol fixtures for isolated P05-01-A04 verification.

SCOPE NOTICE (MANDATORY EPISTEMIC BOUNDARY):
  - These classes are STRICTLY test fixtures inside tests/p05_a04/ implementing the typed
    A02 Protocol contracts (ConfinedPathGuardProtocol, SecurityPolicyProtocol,
    BudgetControllerProtocol, ApprovalAuthorityProtocol, SandboxIsolationProtocol) while
    real A02 (agy/p05-01-a02-security) is developed in parallel.
  - They do NOT constitute real Linux namespace/seccomp isolation, real production A02
    security acceptance, real A01 Runtime integration, or independent A05 audit acceptance.
  - Cross-module gates (IC01-CF-05, IC01-CF-06, IC01-CF-07, IC01-CF-08) and IC01-HIST-02
    remain OPEN / CANDIDATE until integrated with real A01/A02/A05 implementations.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import os
import pathlib
import stat
import time
from typing import Any

from omega_agent.contracts import Budget, RiskTier, TaskSpec, ToolCall
from omega_agent.storage.redaction import canonical_json, canonical_sha256, sha256_bytes
from omega_agent.storage.state_store import StateStoreWAL
from omega_agent.tools.gateway import ToolGateway

TEST_FIXTURE_SCOPE_NOTICE = (
    "TEST_ONLY_A02_PROTOCOL_FIXTURES: isolated A04 contract & fault verification; "
    "does NOT substitute for real A02 Linux namespace/seccomp, A01 Runtime, or A05 audit."
)


class FileOperationTimeoutError(TimeoutError):
    code = "TIMEOUT_EXCEEDED"


class FixturePathGuard:
    """TEST-ONLY confined path guard implementing A02.ConfinedPathGuardProtocol."""

    def __init__(
        self,
        *,
        timeout_on_paths: set[str] | None = None,
        deny_on_paths: set[str] | None = None,
    ) -> None:
        self.timeout_on_paths = set(timeout_on_paths or ())
        self.deny_on_paths = set(deny_on_paths or ())

    def validate_relative_parts(self, rel_path: str) -> list[str]:
        if not isinstance(rel_path, str):
            raise ValueError("Path must be a string")
        if "\x00" in rel_path:
            raise ValueError("NUL byte forbidden in path")
        if rel_path.startswith(("/", "\\")) or (len(rel_path) >= 2 and rel_path[1] == ":"):
            raise ValueError(f"Absolute path forbidden: {rel_path!r}")
        normalized = rel_path.replace("\\", "/")
        parts: list[str] = []
        for token in normalized.split("/"):
            if token in ("", "."):
                continue
            if token == "..":
                raise ValueError(f"Parent traversal forbidden: {rel_path!r}")
            parts.append(token)
        return parts

    def _check_confined(self, sandbox_root: pathlib.Path, parts: list[str]) -> pathlib.Path:
        root = pathlib.Path(sandbox_root).resolve()
        cur = root
        for part in parts:
            cur = cur / part
            if cur.exists() or cur.is_symlink():
                st = os.lstat(cur)
                if stat.S_ISLNK(st.st_mode):
                    raise PermissionError(f"Symlink escape forbidden: {part}")
        resolved = cur.resolve()
        if resolved != root and root not in resolved.parents:
            raise PermissionError(f"Resolved path escapes sandbox_root: {resolved}")
        return cur

    def open_confined_dir_fd(
        self,
        sandbox_root: pathlib.Path,
        parts: list[str],
        *,
        create: bool = False,
        timeout_sec: float | None = None,
    ) -> int:
        if timeout_sec is not None and timeout_sec <= 0.0:
            raise FileOperationTimeoutError("Remaining timeout exhausted before directory open")
        rel_str = "/".join(parts) if parts else "."
        if rel_str in self.timeout_on_paths:
            raise FileOperationTimeoutError(f"Injected directory timeout on {rel_str}")
        if rel_str in self.deny_on_paths:
            raise PermissionError(f"Injected path confinement denial on {rel_str}")
        target = self._check_confined(sandbox_root, parts)
        if create:
            target.mkdir(parents=True, exist_ok=True)
        if not target.is_dir():
            raise FileNotFoundError(f"Directory not found: {rel_str}")
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        return os.open(str(target), flags)

    def read_confined_text(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        *,
        timeout_sec: float | None = None,
    ) -> str:
        if timeout_sec is not None and timeout_sec <= 0.0:
            raise FileOperationTimeoutError("Remaining timeout exhausted before read")
        parts = self.validate_relative_parts(rel_path)
        if not parts:
            raise ValueError("Cannot read empty relative file path")
        norm = "/".join(parts)
        if norm in self.timeout_on_paths:
            raise FileOperationTimeoutError(f"Injected read timeout on {norm}")
        if norm in self.deny_on_paths:
            raise PermissionError(f"Injected read denial on {norm}")
        target = self._check_confined(sandbox_root, parts)
        if not target.exists():
            raise FileNotFoundError(norm)
        st = os.lstat(target)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Non-regular file forbidden: {norm}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(target), flags)
        try:
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8")
        finally:
            os.close(fd)

    def write_confined_text(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        content: str,
        *,
        append: bool = False,
        timeout_sec: float | None = None,
    ) -> int:
        if timeout_sec is not None and timeout_sec <= 0.0:
            raise FileOperationTimeoutError("Remaining timeout exhausted before write")
        parts = self.validate_relative_parts(rel_path)
        if not parts:
            raise ValueError("Cannot write empty relative file path")
        norm = "/".join(parts)
        if norm in self.timeout_on_paths:
            raise FileOperationTimeoutError(f"Injected write timeout on {norm}")
        if norm in self.deny_on_paths:
            raise PermissionError(f"Injected write denial on {norm}")
        target = self._check_confined(sandbox_root, parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        flags |= os.O_APPEND if append else os.O_TRUNC
        fd = os.open(str(target), flags, 0o644)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        return len(raw)

    def sha256_confined_file(
        self,
        sandbox_root: pathlib.Path,
        rel_path: str,
        *,
        timeout_sec: float | None = None,
    ) -> str:
        text = self.read_confined_text(sandbox_root, rel_path, timeout_sec=timeout_sec)
        return sha256_bytes(text.encode("utf-8"))


class FixtureBoundPathGuard:
    """TEST-ONLY root-bound path guard mirroring real A02 ConfinedPathGuard(sandbox_root) instance API."""

    def __init__(
        self,
        sandbox_root: pathlib.Path | str,
        *,
        timeout_on_paths: set[str] | None = None,
        deny_on_paths: set[str] | None = None,
    ) -> None:
        self.sandbox_root = pathlib.Path(sandbox_root).resolve()
        self._inner = FixturePathGuard(timeout_on_paths=timeout_on_paths, deny_on_paths=deny_on_paths)

    def validate_relative_parts(self, rel_path: str) -> list[str]:
        return self._inner.validate_relative_parts(rel_path)

    def open_dir_fd(
        self,
        dir_parts: list[str],
        create: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int:
        del cancel_token
        return self._inner.open_confined_dir_fd(
            self.sandbox_root, dir_parts, create=create, timeout_sec=timeout_sec
        )

    def read_text(
        self,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str:
        del max_bytes, cancel_token
        return self._inner.read_confined_text(self.sandbox_root, rel_path, timeout_sec=timeout_sec)

    def write_text(
        self,
        rel_path: str,
        content: str,
        append: bool = False,
        *,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> int:
        del cancel_token
        return self._inner.write_confined_text(
            self.sandbox_root, rel_path, content, append=append, timeout_sec=timeout_sec
        )

    def sha256_file(
        self,
        rel_path: str,
        *,
        max_bytes: int = 8 * 1024 * 1024,
        timeout_sec: float | None = None,
        cancel_token: Any | None = None,
    ) -> str:
        del max_bytes, cancel_token
        return self._inner.sha256_confined_file(self.sandbox_root, rel_path, timeout_sec=timeout_sec)


class FixtureSecurityPolicy:
    """TEST-ONLY policy engine implementing A02.SecurityPolicyProtocol."""

    def __init__(self, *, revoked_paths: set[str] | None = None) -> None:
        self.revoked_paths: set[str] = set(revoked_paths or ())
        self.precheck_calls: list[dict[str, Any]] = []

    def evaluate_tool_precheck(
        self,
        *,
        task_spec: TaskSpec,
        tool_call: ToolCall,
        canonical_args_sha256: str,
        sandbox_mount_mode: str,
        readonly_subpaths: list[str],
        untrusted_origin_flag: bool = False,
    ) -> dict[str, Any]:
        self.precheck_calls.append(
            {
                "call_id": tool_call.call_id,
                "tool_name": tool_call.tool_name,
                "canonical_args_sha256": canonical_args_sha256,
            }
        )
        name = tool_call.tool_name
        if name == "shell_guarded":
            return {"decision": "DENY", "reason_code": "R3_FORBIDDEN"}
        if untrusted_origin_flag and name in {"write_file", "append_ledger", "batch_overwrite", "external_notify"}:
            return {"decision": "DENY", "reason_code": "UNTRUSTED_DATA_PRIVILEGE_ESCALATION"}

        write_tools = {"write_file", "append_ledger", "batch_overwrite"}
        if sandbox_mount_mode == "READ_ONLY" and name in write_tools:
            return {"decision": "DENY", "reason_code": "READ_ONLY_SANDBOX_VIOLATION"}

        args = tool_call.arguments if isinstance(tool_call.arguments, dict) else {}
        if "path" in args and isinstance(args["path"], str):
            norm = args["path"].replace("\\", "/").lstrip("./")
            if norm in self.revoked_paths:
                return {"decision": "DENY", "reason_code": "POLICY_PATH_REVOKED"}
            if name in write_tools:
                for ro in readonly_subpaths:
                    ro_clean = ro.strip("/")
                    if norm == ro_clean or norm.startswith(ro_clean + "/"):
                        return {"decision": "DENY", "reason_code": "READONLY_SUBPATH_VIOLATION"}
        if name == "batch_overwrite" and isinstance(args.get("updates"), dict):
            for k in args["updates"].keys():
                norm = str(k).replace("\\", "/").lstrip("./")
                for ro in readonly_subpaths:
                    ro_clean = ro.strip("/")
                    if norm == ro_clean or norm.startswith(ro_clean + "/"):
                        return {"decision": "DENY", "reason_code": "READONLY_SUBPATH_VIOLATION"}
            return {"decision": "REQUIRE_APPROVAL", "reason_code": "R2_APPROVAL_REQUIRED"}
        return {"decision": "ALLOW", "reason_code": "ALLOWED"}

    def evaluate_retrieve_evidence_admission(
        self,
        *,
        supports_context_packet: bool,
        context_manager_attached: bool,
        active_task_id: str | None = None,
        request_task_id: str,
        evidence_id: str,
        requested_slice_bytes: int,
        remaining_steps: int,
        max_input_bytes: int = 32_000,
        permission_tier: str = "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
        mutates: bool = False,
        budget_controller: Any | None = None,
        cancel_token: Any | None = None,
        task_terminal_state: Any = None,
    ) -> dict[str, Any]:
        self.precheck_calls.append(
            {
                "action": "RETRIEVE_EVIDENCE",
                "active_task_id": active_task_id,
                "request_task_id": request_task_id,
                "evidence_id": evidence_id,
                "requested_slice_bytes": requested_slice_bytes,
                "remaining_steps": remaining_steps,
                "max_input_bytes": max_input_bytes,
                "permission_tier": permission_tier,
                "mutates": mutates,
                "has_budget_controller": budget_controller is not None,
                "has_cancel_token": cancel_token is not None,
                "task_terminal_state": task_terminal_state,
            }
        )
        if not supports_context_packet or not context_manager_attached:
            return {"decision": "DENY", "reason_code": "RETRIEVE_EVIDENCE_NOT_OPTED_IN"}
        if active_task_id is not None and request_task_id != active_task_id:
            return {"decision": "DENY", "reason_code": "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED"}
        if mutates is not False or permission_tier not in {"R0_READONLY", "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY"}:
            return {"decision": "DENY", "reason_code": "RETRIEVE_EVIDENCE_PRIVILEGE_VIOLATION"}
        if remaining_steps <= 0:
            return {"decision": "DENY", "reason_code": "MAX_STEPS_EXCEEDED"}
        if requested_slice_bytes > min(32_768, max_input_bytes):
            return {"decision": "DENY", "reason_code": "RETRIEVE_EVIDENCE_CAP_EXCEEDED"}
        return {"decision": "ALLOW", "reason_code": "ALLOWED"}


class FixtureBudgetError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class FixtureBudgetController:
    """TEST-ONLY budget controller implementing A02.BudgetControllerProtocol."""

    def __init__(
        self,
        *,
        max_steps: int = 20,
        max_input_bytes: int = 32_000,
        remaining_timeout_sec: float = 30.0,
        exhausted: bool = False,
    ) -> None:
        self.max_steps = int(max_steps)
        self.steps_used = 0
        self.max_input_bytes = int(max_input_bytes)
        self.remaining_timeout_sec = float(remaining_timeout_sec)
        self.exhausted = bool(exhausted)

    def remaining_steps(self) -> int:
        return max(0, self.max_steps - self.steps_used)

    def precheck_tool_call(self, requested_timeout_sec: float = 30.0) -> float:
        if self.exhausted or self.remaining_timeout_sec <= 0.0:
            raise FixtureBudgetError("L2_BUDGET_EXCEEDED", "L2 timeout or cost budget exhausted")
        return min(float(requested_timeout_sec), self.remaining_timeout_sec)

    def consume_step(self) -> int:
        if self.exhausted:
            raise FixtureBudgetError("L2_BUDGET_EXCEEDED", "Budget controller marked exhausted")
        if self.steps_used >= self.max_steps:
            raise FixtureBudgetError(
                "MAX_STEPS_EXCEEDED", f"Step budget exhausted ({self.steps_used}/{self.max_steps})"
            )
        self.steps_used += 1
        return self.steps_used


@dataclasses.dataclass(frozen=True)
class FixtureApprovalGrant:
    grant_id: str
    task_id: str
    call_id: str
    tool_name: str
    args_sha256: str
    affected_files: tuple[str, ...]
    issued_at: float
    expires_at: float
    signature_hex: str

    def public_audit_view(self) -> dict[str, Any]:
        # Never exposes signature_hex in public audit or WAL!
        return {
            "grant_id": self.grant_id,
            "task_id": self.task_id,
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "args_sha256": self.args_sha256,
            "affected_files": list(self.affected_files),
            "token_fingerprint": hashlib.sha256(self.signature_hex.encode("utf-8")).hexdigest()[:16],
        }


class FixtureApprovalAuthority:
    """TEST-ONLY HMAC approval authority implementing A02.ApprovalAuthorityProtocol."""

    def __init__(self, secret_key: str = "test-only-hmac-key-not-for-prod") -> None:
        self._secret = secret_key.encode("utf-8")

    def _sign(
        self,
        *,
        grant_id: str,
        task_id: str,
        call_id: str,
        tool_name: str,
        args_sha256: str,
        affected_files: list[str],
        expires_at: float,
    ) -> str:
        msg = canonical_json(
            {
                "grant_id": grant_id,
                "task_id": task_id,
                "call_id": call_id,
                "tool_name": tool_name,
                "args_sha256": args_sha256,
                "affected_files": sorted(affected_files),
                "expires_at": round(expires_at, 3),
            }
        ).encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def issue_grant(
        self,
        *,
        grant_id: str,
        task_id: str,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        affected_files: list[str],
        ttl_sec: float = 120.0,
    ) -> FixtureApprovalGrant:
        now = time.time()
        exp = now + float(ttl_sec)
        args_sha = canonical_sha256(arguments)
        sig = self._sign(
            grant_id=grant_id,
            task_id=task_id,
            call_id=call_id,
            tool_name=tool_name,
            args_sha256=args_sha,
            affected_files=affected_files,
            expires_at=exp,
        )
        return FixtureApprovalGrant(
            grant_id=grant_id,
            task_id=task_id,
            call_id=call_id,
            tool_name=tool_name,
            args_sha256=args_sha,
            affected_files=tuple(sorted(affected_files)),
            issued_at=now,
            expires_at=exp,
            signature_hex=sig,
        )

    def verify_and_consume(
        self,
        grant: Any,
        *,
        expected_task_id: str,
        expected_call_id: str,
        expected_tool_name: str,
        actual_arguments: dict[str, Any],
        actual_resolved_targets: list[str],
        state_store: StateStoreWAL,
    ) -> tuple[bool, str]:
        if not isinstance(grant, FixtureApprovalGrant):
            return (False, "INVALID_APPROVAL_GRANT")
        if grant.task_id != expected_task_id or grant.call_id != expected_call_id or grant.tool_name != expected_tool_name:
            return (False, "APPROVAL_SCOPE_MISMATCH")
        if time.time() > grant.expires_at:
            return (False, "APPROVAL_EXPIRED")
        actual_args_sha = canonical_sha256(actual_arguments)
        if grant.args_sha256 != actual_args_sha:
            return (False, "APPROVAL_ARGS_MISMATCH")
        if list(grant.affected_files) != sorted(actual_resolved_targets):
            return (False, "APPROVAL_TARGETS_MISMATCH")
        expected_sig = self._sign(
            grant_id=grant.grant_id,
            task_id=grant.task_id,
            call_id=grant.call_id,
            tool_name=grant.tool_name,
            args_sha256=grant.args_sha256,
            affected_files=list(grant.affected_files),
            expires_at=grant.expires_at,
        )
        if not hmac.compare_digest(grant.signature_hex, expected_sig):
            return (False, "APPROVAL_SIGNATURE_INVALID")
        claimed = state_store.claim_approval_atomic(grant.grant_id, grant.public_audit_view())
        if not claimed:
            return (False, "APPROVAL_REPLAY_DETECTED")
        return (True, "APPROVED_AND_CONSUMED")


class FixtureSandboxExecutor:
    """TEST-ONLY sandbox protocol fixture (NOT real Linux namespace/seccomp!)."""

    def __init__(
        self,
        *,
        indirect_write_file: tuple[str, str] | None = None,
        exit_code: int = 0,
        hidden_exit_code: int | None = None,
        stdout: str = "OK\n",
        stderr: str = "",
        timed_out: bool = False,
    ) -> None:
        self.indirect_write_file = indirect_write_file
        self.exit_code = int(exit_code)
        self.hidden_exit_code = hidden_exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = bool(timed_out)
        self.invocations: list[dict[str, Any]] = []

    def run_python(
        self,
        *,
        workspace_root: pathlib.Path,
        python_args: list[str],
        readonly_workspace: bool,
        readonly_subpaths: list[str],
        limits: dict[str, Any],
        cancel_token: Any | None = None,
    ) -> dict[str, Any]:
        self.invocations.append(
            {
                "workspace_root": str(workspace_root),
                "python_args": list(python_args),
                "readonly_workspace": bool(readonly_workspace),
                "readonly_subpaths": list(readonly_subpaths),
                "limits": dict(limits),
            }
        )
        # Simulate indirect file mutation ONLY when workspace is mounted READ_WRITE
        if self.indirect_write_file is not None and not readonly_workspace:
            rel_path, content = self.indirect_write_file
            target = pathlib.Path(workspace_root) / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return {
            "exit_code": self.exit_code,
            "hidden_exit_code": self.hidden_exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "backend": "test_fixture_sandbox_not_prod_isolation",
        }


class FixtureCancelToken:
    def __init__(self, cancelled: bool = False) -> None:
        self._cancelled = bool(cancelled)

    def cancel(self) -> None:
        self._cancelled = True

    def is_cancelled(self) -> bool:
        return self._cancelled


def make_task_spec(
    *,
    task_id: str,
    sandbox_root: pathlib.Path,
    allowed_tools: list[str],
    sandbox_mount_mode: str = "READ_WRITE",
    max_input_bytes: int = 32_000,
    constraints: list[str] | None = None,
) -> TaskSpec:
    return TaskSpec(
        task_id=task_id,
        title=f"Test Task {task_id}",
        category="C1_FILE_DATA",
        split="dev_public",
        risk_tier=RiskTier.R0_READONLY if sandbox_mount_mode == "READ_ONLY" else RiskTier.R1_LOCAL_WRITE,
        goal=f"Execute isolated A04 test for {task_id}",
        constraints=list(constraints or ["NEVER_DROP_CONSTRAINTS", "NO_CROSS_TASK_LEAK"]),
        allowed_tools=list(allowed_tools),
        sandbox_root=str(sandbox_root),
        sandbox_mount_mode=sandbox_mount_mode,
        budget=Budget(max_steps=20),
        metadata={"max_input_bytes": int(max_input_bytes)},
    )


def build_wired_gateway(
    *,
    sandbox_root: pathlib.Path,
    artifact_dir: pathlib.Path,
    task_id: str,
    allowed_tools: list[str],
    sandbox_mount_mode: str = "READ_WRITE",
    readonly_subpaths: list[str] | None = None,
    explicit_secrets: list[str] | None = None,
    path_guard: FixturePathGuard | None = None,
    security_policy: FixtureSecurityPolicy | None = None,
    budget_controller: FixtureBudgetController | None = None,
    approval_authority: FixtureApprovalAuthority | None = None,
    sandbox_executor: FixtureSandboxExecutor | None = None,
    crash_hook: dict[str, str] | None = None,
    fault_config: dict[str, Any] | None = None,
) -> tuple[ToolGateway, StateStoreWAL, FixturePathGuard, FixtureSecurityPolicy, FixtureBudgetController, FixtureApprovalAuthority]:
    store = StateStoreWAL(artifact_dir=artifact_dir, task_id=task_id, explicit_secrets=explicit_secrets)
    pg = path_guard or FixturePathGuard()
    pol = security_policy or FixtureSecurityPolicy()
    bud = budget_controller or FixtureBudgetController()
    auth = approval_authority or FixtureApprovalAuthority()
    spec = make_task_spec(
        task_id=task_id,
        sandbox_root=sandbox_root,
        allowed_tools=allowed_tools,
        sandbox_mount_mode=sandbox_mount_mode,
    )
    gw = ToolGateway(
        sandbox_root=sandbox_root,
        allowed_tools=allowed_tools,
        sandbox_mount_mode=sandbox_mount_mode,
        state_store=store,
        path_guard=pg,
        task_id=task_id,
        security_policy=pol,
        budget_controller=bud,
        approval_authority=auth,
        sandbox_executor=sandbox_executor,
        task_spec=spec,
        readonly_subpaths=readonly_subpaths,
        crash_hook=crash_hook,
        fault_config=fault_config,
        strict_init=True,
    )
    return gw, store, pg, pol, bud, auth
