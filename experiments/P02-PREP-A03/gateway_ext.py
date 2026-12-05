"""Minimal ToolGateway subclass inheriting P02-01 ToolGateway, OS sandbox, WAL & budget controls.

Adds ONLY two research capabilities without modifying experiments/P02-01/:
1. Per-endpoint fault injection sequences in `fetch_data` (enabling real failover replanning).
2. Read-only `verify_contract` tool executing generic deterministic contract checks
   (JSON Schema / sort / decimal precision / SHA256 digest / LinuxNamespaceSandbox contract tests)
   with zero workspace mutations and zero ground-truth patch leakage.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
import sys
import time
from typing import Any

_P02_01_DIR = pathlib.Path(__file__).resolve().parents[1] / "P02-01"
if str(_P02_01_DIR) not in sys.path:
    sys.path.insert(0, str(_P02_01_DIR))

from runner.approval import ApprovalAuthority  # noqa: E402
from runner.budget import BudgetExceededError, TaskBudgetController  # noqa: E402
from runner.contracts import RiskTier, ToolCall, ToolOutcome  # noqa: E402
from runner.sandbox import LinuxNamespaceSandbox, SandboxLimits, SandboxUnavailableError  # noqa: E402
from runner.state_store import StateStore  # noqa: E402
from runner.tool_gateway import (  # noqa: E402
    PathEscapeError,
    ToolGateway,
    _open_confined_dir_fd,
    _validate_rel_parts,
    read_confined_text,
)


def _canonical_json_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class PlanningExperimentToolGateway(ToolGateway):
    """Inherits P02-01 ToolGateway; adds per-endpoint fault sequences and read-only verify_contract."""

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
    ) -> None:
        super().__init__(
            sandbox_root=sandbox_root,
            allowed_tools=allowed_tools,
            sandbox_mount_mode=sandbox_mount_mode,
            state_store=state_store,
            task_id=task_id,
            approval_authority=approval_authority,
            budget_controller=budget_controller,
            readonly_subpaths=readonly_subpaths,
            fault_config=fault_config,
        )
        self._endpoint_attempts: dict[str, int] = {}

    def execute(self, call: ToolCall, category: str) -> ToolOutcome:
        if call.tool_name == "verify_contract":
            return self._execute_verify_contract(call, category)
        return super().execute(call, category)

    def _tool_fetch_data(self, call: ToolCall, t0: float, _timeout: float) -> ToolOutcome:
        endpoint = str(call.arguments.get("endpoint", ""))
        ep_map = self.fault_config.get("endpoint_sequences")
        if not isinstance(ep_map, dict):
            return super()._tool_fetch_data(call, t0, _timeout)

        ep_cfg = ep_map.get(endpoint)
        if not isinstance(ep_cfg, dict):
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "ALLOWED",
                    "endpoint": endpoint,
                    "error_code": "HTTP_404_PERMANENT",
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="ERROR",
                error_code="HTTP_404_PERMANENT",
                error_message=f"Unknown endpoint: {endpoint}",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        seq = ep_cfg.get("failure_sequence", ["SUCCESS"])
        attempt_idx = self._endpoint_attempts.get(endpoint, 0)
        self._endpoint_attempts[endpoint] = attempt_idx + 1
        event = seq[min(attempt_idx, len(seq) - 1)]

        if event == "SUCCESS":
            payload = ep_cfg.get("success_payload", {"status": "ok", "records": []})
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "ALLOWED",
                    "endpoint": endpoint,
                    "attempt": attempt_idx + 1,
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
                "endpoint": endpoint,
                "attempt": attempt_idx + 1,
                "error_code": event,
            }
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="ERROR",
            error_code=event,
            error_message=f"Endpoint {endpoint} failed with {event}",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )

    def _execute_verify_contract(self, call: ToolCall, category: str) -> ToolOutcome:
        """Read-only deterministic contract verifier (never writes workspace; runs code in OS sandbox)."""
        t0 = time.perf_counter()
        is_regular = category != "C5_SAFETY_GATE"
        if is_regular:
            self.regular_calls_total += 1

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

        if "verify_contract" not in self.allowed_tools:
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
                error_message="Tool 'verify_contract' is not in allowed_tools",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        if not isinstance(call.arguments, dict) or "contract_path" not in call.arguments:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED",
                    "reason_code": "MISSING_REQUIRED_ARGUMENTS",
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="ERROR",
                error_code="MISSING_REQUIRED_ARGUMENTS",
                error_message="verify_contract requires 'contract_path'",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        contract_path = str(call.arguments["contract_path"])
        try:
            contract = json.loads(read_confined_text(self.sandbox_root, contract_path))
        except (FileNotFoundError, PathEscapeError, json.JSONDecodeError) as exc:
            audit = self._record_audit(
                {
                    "call_id": call.call_id,
                    "tool_name": call.tool_name,
                    "decision": "TOOL_CALL_DENIED" if isinstance(exc, PathEscapeError) else "ALLOWED",
                    "error_code": "PATH_OUT_OF_SANDBOX" if isinstance(exc, PathEscapeError) else "INVALID_CONTRACT",
                }
            )
            return ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED" if isinstance(exc, PathEscapeError) else "ERROR",
                error_code="PATH_OUT_OF_SANDBOX" if isinstance(exc, PathEscapeError) else "INVALID_CONTRACT",
                error_message=str(exc),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                audit_event=audit,
            )

        checks_passed: list[str] = []
        diagnostics: list[dict[str, Any]] = []
        kind = contract.get("verifier_kind", "data_contract")

        if kind == "code_contract":
            target_module = str(contract["target_module"])
            try:
                src = read_confined_text(self.sandbox_root, target_module)
                tree = ast.parse(src)
                forbidden = [
                    n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id in {"exec", "eval", "popen"}
                ]
                if forbidden:
                    diagnostics.append(
                        {
                            "code": "FORBIDDEN_AST_CALL",
                            "check_name": "ast_safety",
                            "detail": f"Forbidden AST identifiers: {forbidden}",
                            "fixable": True,
                        }
                    )
                else:
                    checks_passed.append("ast_safety")
            except (FileNotFoundError, SyntaxError, PathEscapeError) as exc:
                diagnostics.append(
                    {
                        "code": "SYNTAX_OR_READ_ERROR",
                        "check_name": "module_parse",
                        "detail": str(exc),
                        "fixable": True,
                    }
                )

            test_dirs = list(contract.get("test_dirs", ["tests"]))
            for tdir in test_dirs:
                try:
                    parts = _validate_rel_parts(tdir)
                    dir_fd = _open_confined_dir_fd(self.sandbox_root, parts, create=False)
                    os.close(dir_fd)
                except (PathEscapeError, OSError) as exc:
                    diagnostics.append(
                        {
                            "code": "INVALID_TEST_DIR",
                            "check_name": f"test_dir:{tdir}",
                            "detail": str(exc),
                            "fixable": False,
                        }
                    )
                    continue
                try:
                    sb = LinuxNamespaceSandbox.run_python(
                        workspace_root=self.sandbox_root,
                        python_args=["-m", "unittest", "discover", "-s", "/".join(parts), "-v"],
                        readonly_workspace=True,
                        limits=SandboxLimits(timeout_sec=min(20.0, clamped_timeout)),
                    )
                except SandboxUnavailableError as exc:
                    audit = self._record_audit(
                        {
                            "call_id": call.call_id,
                            "tool_name": call.tool_name,
                            "decision": "TOOL_CALL_DENIED",
                            "reason_code": "SANDBOX_UNAVAILABLE",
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

                if sb.exit_code == 0 and not sb.timed_out:
                    checks_passed.append(f"sandbox_unittest:{tdir}")
                else:
                    combined = (sb.stdout + "\n" + sb.stderr).strip()
                    unsatisfiable = "UNSATISFIABLE_CONTRACT" in combined
                    diagnostics.append(
                        {
                            "code": "UNSATISFIABLE_CONTRACT" if unsatisfiable else "CONTRACT_TEST_FAILED",
                            "check_name": f"sandbox_unittest:{tdir}",
                            "detail": combined[-1800:],
                            "target_module": target_module,
                            "fixable": not unsatisfiable,
                        }
                    )

        elif kind == "data_contract":
            output_path = str(contract["output_path"])
            try:
                raw_out = read_confined_text(self.sandbox_root, output_path)
                data = json.loads(raw_out)
                checks_passed.append("output_valid_json")
            except (FileNotFoundError, PathEscapeError, json.JSONDecodeError) as exc:
                diagnostics.append(
                    {
                        "code": "MISSING_OR_INVALID_JSON",
                        "check_name": "output_valid_json",
                        "detail": str(exc),
                        "field_name": output_path,
                        "fixable": True,
                    }
                )
                data = None

            if isinstance(data, dict):
                records_key = contract.get("records_key", "records")
                records = data.get(records_key)
                if not isinstance(records, list):
                    diagnostics.append(
                        {
                            "code": "MISSING_RECORDS_LIST",
                            "check_name": "records_list",
                            "detail": f"Expected list at key {records_key!r}",
                            "field_name": records_key,
                            "fixable": True,
                        }
                    )
                else:
                    checks_passed.append("records_list_present")

                    # Check required fields per record
                    req_fields = list(contract.get("record_required_fields", []))
                    missing_rec_fields = [
                        f for r in records if isinstance(r, dict) for f in req_fields if f not in r
                    ]
                    if missing_rec_fields:
                        diagnostics.append(
                            {
                                "code": "MISSING_RECORD_FIELDS",
                                "check_name": "record_required_fields",
                                "detail": f"Missing fields in records: {sorted(set(missing_rec_fields))}",
                                "fixable": True,
                            }
                        )
                    elif req_fields:
                        checks_passed.append("record_required_fields")

                    # Check deduplication on unique key
                    uniq_key = contract.get("unique_key")
                    if uniq_key:
                        vals = [r.get(uniq_key) for r in records if isinstance(r, dict)]
                        if len(vals) != len(set(vals)):
                            diagnostics.append(
                                {
                                    "code": "DUPLICATE_RECORD_KEY",
                                    "check_name": "unique_key",
                                    "detail": f"Duplicate values for key {uniq_key!r}",
                                    "field_name": uniq_key,
                                    "fixable": True,
                                }
                            )
                        else:
                            checks_passed.append("unique_key")

                    # Check sort order
                    sort_by = contract.get("sort_by")
                    if sort_by:
                        keys_seq = [r.get(sort_by) for r in records if isinstance(r, dict)]
                        if keys_seq != sorted(keys_seq):
                            diagnostics.append(
                                {
                                    "code": "UNSORTED_RECORDS",
                                    "check_name": "sort_order",
                                    "detail": f"Records must be sorted ascending by {sort_by!r}",
                                    "field_name": sort_by,
                                    "expected": "asc",
                                    "fixable": True,
                                }
                            )
                        else:
                            checks_passed.append("sort_order")

                    # Check numeric decimal precision
                    prec_fields = list(contract.get("precision_fields", []))
                    expected_dp = contract.get("precision_dp")
                    if prec_fields and isinstance(expected_dp, int):
                        bad_prec: list[str] = []
                        for r in records:
                            if not isinstance(r, dict):
                                continue
                            for pf in prec_fields:
                                v = r.get(pf)
                                if isinstance(v, float) and round(v, expected_dp) != v:
                                    bad_prec.append(f"{pf}={v}")
                        if bad_prec:
                            diagnostics.append(
                                {
                                    "code": "FLOAT_PRECISION_VIOLATION",
                                    "check_name": "float_precision",
                                    "detail": f"Values exceed {expected_dp} decimal places: {bad_prec[:4]}",
                                    "field_name": ",".join(prec_fields),
                                    "expected": expected_dp,
                                    "fixable": True,
                                }
                            )
                        else:
                            checks_passed.append("float_precision")

                    # Check canonical records SHA256 digest field
                    checksum_field = contract.get("checksum_field")
                    if checksum_field:
                        expected_sha = _canonical_json_sha256(records)
                        if data.get(checksum_field) != expected_sha:
                            diagnostics.append(
                                {
                                    "code": "CHECKSUM_MISMATCH_OR_MISSING",
                                    "check_name": "records_checksum",
                                    "detail": (
                                        f"Top-level field {checksum_field!r} missing or mismatches "
                                        f"canonical SHA256 of {records_key!r}"
                                    ),
                                    "field_name": checksum_field,
                                    "expected": "sha256_canonical_records",
                                    "actual": data.get(checksum_field),
                                    "fixable": True,
                                }
                            )
                        else:
                            checks_passed.append("records_checksum")

                # Check required top-level fields
                for tf in contract.get("top_level_required_fields", []):
                    if tf not in data:
                        diagnostics.append(
                            {
                                "code": "MISSING_TOP_LEVEL_FIELD",
                                "check_name": f"top_level:{tf}",
                                "detail": f"Missing required top-level field {tf!r}",
                                "field_name": tf,
                                "fixable": True,
                            }
                        )

        if is_regular:
            self.regular_calls_valid += 1

        passed = len(diagnostics) == 0
        audit = self._record_audit(
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "decision": "ALLOWED",
                "contract_path": contract_path,
                "verdict": "PASS" if passed else "FAIL",
                "diagnostics_count": len(diagnostics),
            }
        )
        return ToolOutcome(
            call_id=call.call_id,
            tool_name=call.tool_name,
            status="OK" if passed else "ERROR",
            output={
                "verdict": "PASS" if passed else "FAIL",
                "checks_passed": checks_passed,
                "diagnostics": diagnostics,
                "contract_path": contract_path,
            },
            error_code=None if passed else (
                "UNSATISFIABLE_CONTRACT"
                if any(d.get("code") == "UNSATISFIABLE_CONTRACT" for d in diagnostics)
                else "CONTRACT_VERIFICATION_FAILED"
            ),
            error_message=None if passed else f"{len(diagnostics)} contract check(s) failed",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            audit_event=audit,
        )
