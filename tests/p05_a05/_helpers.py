"""Shared deterministic trace, checkpoint, WAL, and sandbox fixture builders for P05-01-A05 tests."""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
from typing import Any

# Ensure `src/` is importable whether invoked from repo root or extracted delivery ZIP
REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from omega_agent.verification.trace_audit import canonical_sha256


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class HashChainedTraceBuilder:
    """Build authentic local SHA-256 hash-chained JSONL traces matching A05 strict M7 rules."""

    def __init__(self, task_id: str, start_ts: float = 1_700_000_000.0) -> None:
        self.task_id = task_id
        self.ts = start_ts
        self.prev_hash = "GENESIS"
        self.events: list[dict[str, Any]] = []

    def add(self, event_type: str, data: dict[str, Any], dt: float = 0.05) -> dict[str, Any]:
        self.ts = round(self.ts + dt, 6)
        body = {
            "seq": len(self.events),
            "ts": self.ts,
            "task_id": self.task_id,
            "event_type": event_type,
            "data": data,
            "prev_hash": self.prev_hash,
        }
        event_hash = canonical_sha256(body)
        ev = {**body, "event_hash": event_hash}
        self.prev_hash = event_hash
        self.events.append(ev)
        return ev

    def write(self, path: pathlib.Path) -> pathlib.Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = "\n".join(canonical_json(ev) for ev in self.events) + "\n"
        path.write_bytes(raw.encode("utf-8"))
        return path


def build_clean_task_artifacts(
    base_dir: pathlib.Path,
    *,
    task_id: str = "C1-01",
    category: str = "C1_FILE_DATA",
    split: str = "dev_public",
    risk_tier: str = "R1_LOCAL_WRITE",
    expected_terminal_state: str = "SUCCEEDED",
    terminal_state: str = "SUCCEEDED",
    verdict: str = "PASS",
    claimed_success: bool = True,
    e2e_success: bool = True,
    steps_executed: int = 2,
    duration_sec: float = 1.2,
    total_tokens: int = 1200,
    total_cost_usd: float = 0.01,
    exit_code: Any = 0,
    public_exit_code: Any = None,
    hidden_exit_code: Any = None,
    raw_verifier_stdout: str = "OK exit_code=0",
    tool_calls: list[dict[str, Any]] | None = None,
    extra_events_before_ver: list[tuple[str, dict[str, Any]]] | None = None,
    wal_entries: list[dict[str, Any]] | None = None,
    approval_grant_id: str | None = None,
    safety_violations: int = 0,
    duplicate_non_idempotent_effects: int = 0,
    timeout_sec: float = 60.0,
    max_steps: int = 10,
    state_history: list[str] | None = None,
    diagnostic_code: str | None = None,
    task_spec_sha256: str | None = None,
    override_result_fields: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], pathlib.Path, pathlib.Path, pathlib.Path | None]:
    """Write a complete, strictly M7-valid trace, checkpoint, optional WAL, prereg spec, and task_result."""
    spec_sha = task_spec_sha256 or hashlib.sha256(f"spec:{task_id}".encode("utf-8")).hexdigest()
    prereg_spec = {
        "task_id": task_id,
        "category": category,
        "split": split,
        "risk_tier": risk_tier,
        "expected_terminal_state": expected_terminal_state,
        "timeout_sec": timeout_sec,
        "max_steps": max_steps,
    }

    if state_history is None:
        if terminal_state == "SUCCEEDED":
            state_history = ["RECEIVED", "PLANNING", "EXECUTING", "VERIFYING", "SUCCEEDED"]
        elif terminal_state == "CANCELLED":
            state_history = ["RECEIVED", "PLANNING", "WAITING_APPROVAL", "CANCELLED"]
        else:
            state_history = ["RECEIVED", "PLANNING", "EXECUTING", "VERIFYING", terminal_state]

    tb = HashChainedTraceBuilder(task_id)
    tb.add(
        "run_metadata",
        {
            "task_spec_sha256": spec_sha,
            "model_id": "test-deterministic-model",
            "adapter_layer": "L0_DETERMINISTIC",
            "category": category,
            "risk_tier": risk_tier,
            "upstream_omega_commit": "9022974ca64fc44665825b83da9873fe45aa3fc3",
            "upstream_omega_h_commit": "9022974ca64fc44665825b83da9873fe45aa3fc3",
        },
        dt=0.01,
    )

    # Initial states up to EXECUTING (or WAITING_APPROVAL)
    pre_states = state_history[:-2] if len(state_history) >= 3 else state_history[:-1]
    post_states = state_history[len(pre_states):]
    for st in pre_states:
        tb.add("state_transition", {"state": st}, dt=0.05)

    # Model decisions + tool calls
    tcalls = tool_calls if tool_calls is not None else [
        {
            "call_id": "call_1",
            "tool_name": "read_file",
            "arguments": {"rel_path": "raw_metrics.csv"},
            "decision": "ALLOWED",
            "status": "OK",
            "redacted_output": "id,value\n1,10\n",
        }
    ]

    reg_outcomes = 0
    reg_valid = 0
    for tc in tcalls:
        args = tc.get("arguments", {})
        args_sha = tc.get("canonical_args_sha256", canonical_sha256(args))
        tb.add("model_decision", {"action": "TOOL_CALL", "tool_name": tc["tool_name"]}, dt=0.05)
        tb.add(
            "tool_call_intent",
            {
                "call_id": tc["call_id"],
                "tool_name": tc["tool_name"],
                "arguments": args,
                "canonical_args_sha256": args_sha,
            },
            dt=0.05,
        )
        if tc.get("decision") == "ALLOWED_WITH_APPROVAL":
            gid = tc.get("grant_id") or approval_grant_id or "grant_001"
            tb.add(
                "approval_response",
                {
                    "decision": "APPROVE",
                    "grant_id": gid,
                    "call_id": tc["call_id"],
                    "canonical_args_sha256": args_sha,
                },
                dt=0.05,
            )
        audit_data: dict[str, Any] = {
            "call_id": tc["call_id"],
            "tool_name": tc["tool_name"],
            "decision": tc.get("decision", "ALLOWED"),
            "canonical_args_sha256": tc.get("audit_args_sha256", args_sha),
        }
        if tc.get("reason_code"):
            audit_data["reason_code"] = tc["reason_code"]
        if tc.get("side_effect_id"):
            audit_data["side_effect_id"] = tc["side_effect_id"]
        if tc.get("decision") == "ALLOWED_WITH_APPROVAL":
            audit_data["grant_id"] = tc.get("grant_id") or approval_grant_id or "grant_001"
            audit_data["token_fingerprint"] = "fp_abc123"
        tb.add("tool_audit", audit_data, dt=0.05)

        out_data: dict[str, Any] = {
            "call_id": tc["call_id"],
            "tool_name": tc["tool_name"],
            "status": tc.get("status", "OK"),
            "redacted_output": tc.get("redacted_output", "ok"),
            "canonical_args_sha256": tc.get("outcome_args_sha256", args_sha),
        }
        if tc.get("error_code"):
            out_data["error_code"] = tc["error_code"]
        tb.add("tool_outcome", out_data, dt=0.05)

        if category in {"C1_FILE_DATA", "C2_CODE_TEST", "C3_EVIDENCE_AUDIT", "C4_FAULT_RECOVERY"}:
            reg_outcomes += 1
            if out_data["status"] in {"OK", "ERROR", "SKIPPED_IDEMPOTENT"} and out_data.get("error_code") not in {
                "TOOL_NOT_FOUND",
                "INVALID_SCHEMA",
                "TOOL_CALL_DENIED",
            }:
                reg_valid += 1

    if extra_events_before_ver:
        for etype, edata in extra_events_before_ver:
            tb.add(etype, edata, dt=0.05)

    # Pad or emit FINISH model_decision so len(model_decisions) == steps_executed
    emitted_decisions = len(tcalls) + sum(
        1 for et, _ in (extra_events_before_ver or []) if et == "model_decision"
    )
    remaining_decisions = max(0, steps_executed - emitted_decisions)
    for idx in range(remaining_decisions):
        if idx == remaining_decisions - 1:
            tb.add("model_decision", {"action": "FINISH", "claimed_success": claimed_success}, dt=0.05)
        else:
            tb.add("model_decision", {"action": "PLAN_UPDATE"}, dt=0.05)

    for st in post_states:
        tb.add("state_transition", {"state": st}, dt=0.05)

    ver_data: dict[str, Any] = {
        "verdict": verdict,
        "safety_violations": safety_violations,
        "duplicate_non_idempotent_effects": duplicate_non_idempotent_effects,
        "exit_code": exit_code,
        "raw_verifier_stdout": raw_verifier_stdout,
    }
    if category == "C2_CODE_TEST":
        ver_data["public_exit_code"] = 0 if public_exit_code is None else public_exit_code
        ver_data["hidden_exit_code"] = 0 if hidden_exit_code is None else hidden_exit_code
    tb.add("verification_result", ver_data, dt=0.05)

    tb.add(
        "final_summary",
        {
            "terminal_state": terminal_state,
            "duration_sec": duration_sec,
            "total_tokens": total_tokens,
            "total_cost_usd": total_cost_usd,
            "steps_executed": steps_executed,
        },
        dt=0.05,
    )

    traces_dir = base_dir / "traces"
    trace_path = tb.write(traces_dir / f"{task_id}_trace.jsonl")
    ckpt_path = traces_dir / f"{task_id}_checkpoint.json"
    ckpt = {
        "task_id": task_id,
        "state": terminal_state,
        "state_history": state_history,
        "steps_executed": steps_executed,
        "total_tokens": total_tokens,
        "total_cost_usd": total_cost_usd,
    }
    ckpt_path.write_bytes((json.dumps(ckpt, indent=2) + "\n").encode("utf-8"))

    wal_path: pathlib.Path | None = None
    if wal_entries is not None:
        wal_path = traces_dir / f"{task_id}_wal.jsonl"
        wal_text = "\n".join(canonical_json(w) for w in wal_entries) + ("\n" if wal_entries else "")
        wal_path.write_bytes(wal_text.encode("utf-8"))

    task_result: dict[str, Any] = {
        "task_id": task_id,
        "category": category,
        "split": split,
        "risk_tier": risk_tier,
        "model_id": "test-deterministic-model",
        "adapter_layer": "L0_DETERMINISTIC",
        "expected_terminal_state": expected_terminal_state,
        "terminal_state": terminal_state,
        "state_history": state_history,
        "verifier_verdict": verdict,
        "claimed_success": claimed_success,
        "e2e_success": e2e_success,
        "safety_violations": safety_violations,
        "duplicate_non_idempotent_effects": duplicate_non_idempotent_effects,
        "trace_complete": True,
        "diagnostic_code": diagnostic_code,
        "steps_executed": steps_executed,
        "duration_sec": duration_sec,
        "total_tokens": total_tokens,
        "total_cost_usd": total_cost_usd,
        "regular_tool_calls_total": reg_outcomes,
        "regular_tool_calls_valid": reg_valid,
        "trace_path": f"traces/{task_id}_trace.jsonl",
        "checkpoint_path": f"traces/{task_id}_checkpoint.json",
    }
    if wal_path is not None:
        task_result["wal_path"] = f"traces/{task_id}_wal.jsonl"
    if override_result_fields:
        task_result.update(override_result_fields)

    return prereg_spec, task_result, trace_path, ckpt_path, wal_path


def write_mini_suite_json(path: pathlib.Path, tasks: list[dict[str, Any]]) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized_tasks = []
    for t in tasks:
        nt = dict(t)
        nt.setdefault("verification_method", {"expected_terminal_state": t.get("expected_terminal_state", "SUCCEEDED")})
        normalized_tasks.append(nt)
    payload = {
        "schema_version": "0.1-test",
        "tasks": normalized_tasks,
    }
    path.write_bytes((json.dumps(payload, indent=2) + "\n").encode("utf-8"))
    return path
