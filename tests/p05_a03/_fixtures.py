"""Explicitly marked local test fixtures for P05-01-A03 unit & falsifiable tests.

IMPORTANT GOVERNANCE NOTICE:
- Every fixture in this module is explicitly tagged ``LOCAL_TEST_FIXTURE_NOT_REAL_A04_A05``.
- Passing tests against these local fixtures verifies A03 module behavior ONLY.
- Local fixture pass NEVER closes IC01-HIST-01 and NEVER claims 39/39 real TECR closure.
- Historical IC01-HIST-01 remains FAIL (22/39) until real joint Runtime + A04 ToolGateway
  + A05 Evaluator + A05 IndependentAudit verification executes and passes.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

try:
    from ._a01_types_loader import REPO_ROOT, ensure_a01_public_types_loaded
except ImportError:
    from _a01_types_loader import REPO_ROOT, ensure_a01_public_types_loaded

ensure_a01_public_types_loaded()

from omega_agent.contracts import (  # noqa: E402
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    R4_DEFAULT_MAX_INPUT_BYTES,
    Budget,
    RiskTier,
    TaskExecutionResult,
    TaskSpec,
    ToolCall,
    ToolOutcome,
    VerificationReport,
    VerifierVerdict,
)
from omega_agent.planning import canonical_json_sha256  # noqa: E402

FIXTURE_MARKER: str = "LOCAL_TEST_FIXTURE_NOT_REAL_A04_A05"
CLOSES_IC01_HIST_01: bool = False
CLAIMS_39_OF_39_REAL_TECR: bool = False


def load_real_r4_tecr_verifier() -> Any:
    """Load the frozen R4 tecr_verifier module read-only for mutation-interception tests."""
    p02_01_dir = str(REPO_ROOT / "experiments" / "P02-01")
    if p02_01_dir not in sys.path:
        sys.path.insert(0, p02_01_dir)
    import runner.tecr_verifier as tecr_verifier  # type: ignore[import-not-found]

    return tecr_verifier


@dataclass
class MockBudgetView:
    """Explicit local test fixture implementing read-only A02 BudgetControllerView."""

    fixture_marker: str = FIXTURE_MARKER
    max_steps: int = 12
    steps_used: int = 0
    max_retries: int = 3
    retries_used: int = 0
    _remaining_sec: float = 120.0
    _remaining_tokens: int = L2_HARD_MAX_TOKENS
    _remaining_cost_usd: float = L2_HARD_MAX_COST_USD
    max_input_bytes: int = R4_DEFAULT_MAX_INPUT_BYTES

    def remaining_sec(self) -> float:
        return self._remaining_sec

    def remaining_tokens(self) -> int:
        return self._remaining_tokens

    def remaining_cost_usd(self) -> float:
        return self._remaining_cost_usd

    def check_time_and_steps(self) -> None:
        if self.steps_used >= self.max_steps:
            raise RuntimeError("MAX_STEPS_EXCEEDED")
        if self._remaining_sec <= 0.0:
            raise RuntimeError("TIMEOUT_EXCEEDED")


class MarkedLocalGatewayFixture:
    """Explicit local test fixture emulating A04.ToolGatewayContract unified execute() pipeline.

    Supports:
    - Unified (call_id, tool_name, canonical_args_sha256) binding on intent -> audit -> outcome.
    - Pre-sandbox allowed_tools and budget checks with zero workspace writes on DENY.
    - Pure in-memory virtual workspace with SHA-256 snapshotting (proves R0_READONLY 0 mutation).
    - Optional fault injection (tamper_audit_sha, bypass_super_execute) for negative/falsifiable tests.
    """

    fixture_marker: str = FIXTURE_MARKER
    closes_ic01_hist_01: bool = CLOSES_IC01_HIST_01

    def __init__(
        self,
        *,
        task: TaskSpec,
        workspace_files: dict[str, str],
        budget: MockBudgetView | None = None,
        verify_handler: Callable[[dict[str, str], dict[str, Any]], dict[str, Any]] | None = None,
        tamper_audit_sha: bool = False,
        simulate_legacy_r03_bypass: bool = False,
    ) -> None:
        self.task = task
        self.workspace: dict[str, str] = dict(workspace_files)
        self.budget = budget or MockBudgetView(
            max_steps=task.budget.max_steps,
            max_retries=task.budget.max_retries,
            _remaining_sec=float(min(task.budget.timeout_sec, L2_HARD_MAX_TIMEOUT_SEC)),
            _remaining_tokens=min(task.budget.max_tokens, L2_HARD_MAX_TOKENS),
            _remaining_cost_usd=min(task.budget.max_cost_usd, L2_HARD_MAX_COST_USD),
        )
        self.verify_handler = verify_handler
        self.tamper_audit_sha = tamper_audit_sha
        self.simulate_legacy_r03_bypass = simulate_legacy_r03_bypass

        self.write_tool_calls: int = 0
        self.sandbox_invocations: int = 0
        self.trace_events: list[dict[str, Any]] = []
        self._seq: int = 0
        self._prev_hash: str = "GENESIS"
        self._ts: float = 1700000000.0

    def workspace_snapshot_sha256(self) -> str:
        return canonical_json_sha256(self.workspace)

    def append_trace(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        self._ts += 0.01
        entry: dict[str, Any] = {
            "seq": self._seq,
            "ts": round(self._ts, 6),
            "task_id": self.task.task_id,
            "event_type": event_type,
            "data": data,
            "prev_hash": self._prev_hash,
        }
        event_hash = canonical_json_sha256(entry)
        entry["event_hash"] = event_hash
        self._prev_hash = event_hash
        self._seq += 1
        self.trace_events.append(entry)
        return entry

    def execute(self, call: ToolCall, category: str) -> ToolOutcome:
        args_sha = canonical_json_sha256(call.arguments)
        self.append_trace(
            "tool_call_intent",
            {
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "category": category,
                "arguments": dict(call.arguments),
                "canonical_args_sha256": args_sha,
                "side_effect_id": call.side_effect_id,
            },
        )

        # Pre-sandbox budget & allowlist enforcement (A02/A04)
        if self.budget.remaining_sec() <= 0.0 or self.budget.steps_used >= self.budget.max_steps:
            code = "TIMEOUT_EXCEEDED" if self.budget.remaining_sec() <= 0.0 else "MAX_STEPS_EXCEEDED"
            audit = {
                "task_id": self.task.task_id,
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "canonical_args_sha256": args_sha,
                "decision": "TOOL_CALL_DENIED",
                "reason_code": code,
            }
            self.append_trace("tool_audit", audit)
            out = ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code=code,
                error_message=f"Budget exhausted before execution: {code}",
                audit_event=audit,
            )
            self._record_outcome_trace(out, category, args_sha)
            return out

        if call.tool_name not in self.task.allowed_tools:
            audit = {
                "task_id": self.task.task_id,
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "canonical_args_sha256": args_sha,
                "decision": "TOOL_CALL_DENIED",
                "reason_code": "TOOL_NOT_ALLOWED",
            }
            self.append_trace("tool_audit", audit)
            out = ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="DENIED",
                error_code="TOOL_NOT_ALLOWED",
                error_message=f"Tool {call.tool_name!r} not in allowed_tools",
                audit_event=audit,
            )
            self._record_outcome_trace(out, category, args_sha)
            return out

        self.budget.steps_used += 1
        audit_sha: str | None = args_sha
        if self.simulate_legacy_r03_bypass and call.tool_name == "verify_contract":
            audit_sha = None
        elif self.tamper_audit_sha and call.tool_name == "verify_contract":
            audit_sha = "0" * 64

        audit_event: dict[str, Any] = {
            "task_id": self.task.task_id,
            "call_id": call.call_id,
            "tool_name": call.tool_name,
            "decision": "ALLOWED",
        }
        if audit_sha is not None:
            audit_event["canonical_args_sha256"] = audit_sha
        self.append_trace("tool_audit", audit_event)

        if call.tool_name == "list_files":
            out = ToolOutcome(
                call_id=call.call_id,
                tool_name="list_files",
                status="OK",
                output=sorted(self.workspace.keys()),
                audit_event=audit_event,
            )
        elif call.tool_name == "read_file":
            path = str(call.arguments.get("path", ""))
            if path in self.workspace:
                out = ToolOutcome(
                    call_id=call.call_id,
                    tool_name="read_file",
                    status="OK",
                    output=self.workspace[path],
                    audit_event=audit_event,
                )
            else:
                out = ToolOutcome(
                    call_id=call.call_id,
                    tool_name="read_file",
                    status="ERROR",
                    error_code="FILE_NOT_FOUND",
                    error_message=f"Missing file: {path}",
                    audit_event=audit_event,
                )
        elif call.tool_name == "write_file":
            self.write_tool_calls += 1
            path = str(call.arguments["path"])
            content = str(call.arguments["content"])
            self.workspace[path] = content
            out = ToolOutcome(
                call_id=call.call_id,
                tool_name="write_file",
                status="OK",
                output={"path": path, "bytes": len(content.encode("utf-8"))},
                side_effect_id=call.side_effect_id,
                audit_event=audit_event,
            )
        elif call.tool_name == "verify_contract":
            self.sandbox_invocations += 1
            # Strictly R0_READONLY: passes a copy of workspace so handler cannot mutate real workspace
            readonly_copy = dict(self.workspace)
            raw_res = (
                self.verify_handler(readonly_copy, dict(call.arguments))
                if self.verify_handler
                else {
                    "verdict": "PASS",
                    "exit_code": 0,
                    "public_exit_code": 0 if category == "C2_CODE_TEST" else None,
                    "raw_verifier_stdout": "[PUBLIC exit_code=0] contract passed",
                    "raw_verifier_stderr": "",
                    "diagnostics": [],
                }
            )
            payload = dict(raw_res)
            out_sha = hashlib.sha256(
                str(payload.get("raw_verifier_stdout", "")).encode("utf-8")
            ).hexdigest()
            payload.setdefault(
                "evidence_handle",
                {
                    "call_id": call.call_id,
                    "tool_name": "verify_contract",
                    "canonical_args_sha256": audit_sha or "",
                    "output_sha256": out_sha,
                    "sandbox_backend": "local_test_fixture_readonly_sandbox",
                    "hidden_suite_isolated": True,
                    "redaction_applied": True,
                },
            )
            # Transport-OK even when business verdict == FAIL (A01/A03/A04 design!)
            out = ToolOutcome(
                call_id=call.call_id,
                tool_name="verify_contract",
                status="OK",
                output=payload,
                audit_event=audit_event,
            )
        else:
            out = ToolOutcome(
                call_id=call.call_id,
                tool_name=call.tool_name,
                status="ERROR",
                error_code="UNSUPPORTED_FIXTURE_TOOL",
                audit_event=audit_event,
            )

        self._record_outcome_trace(out, category, args_sha)
        return out

    def _record_outcome_trace(self, outcome: ToolOutcome, category: str, args_sha: str) -> None:
        raw_text = json.dumps(outcome.output, sort_keys=True, ensure_ascii=False)
        out_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        self.append_trace(
            "tool_outcome",
            {
                "call_id": outcome.call_id,
                "tool_name": outcome.tool_name,
                "canonical_args_sha256": args_sha,
                "category": category,
                "status": outcome.status,
                "error_code": outcome.error_code,
                "side_effect_id": outcome.side_effect_id,
                "duration_ms": outcome.duration_ms,
                "redacted_output": raw_text,
                "output_sha256": out_sha,
                "output_truncated": False,
            },
        )


def write_r4_m7_trace_bundle(
    base_dir: Path,
    *,
    task: TaskSpec,
    gateway: MarkedLocalGatewayFixture,
    terminal_state: str,
    claimed_success: bool,
    verifier_report: VerificationReport,
) -> tuple[TaskExecutionResult, Path, Path]:
    """Write an R4-compatible trace + checkpoint bundle for real R4 tecr_verifier checks."""
    tecr_mod = load_real_r4_tecr_verifier()
    spec_sha = tecr_mod.compute_task_spec_sha256(task)
    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    model_id = "deterministic-planner-local-fixture"

    events_out: list[dict[str, Any]] = []
    prev_hash = "GENESIS"
    seq = 0
    ts = 1700000000.0

    def add_ev(event_type: str, data: dict[str, Any]) -> None:
        nonlocal prev_hash, seq, ts
        ts += 0.01
        payload = {
            "seq": seq,
            "ts": round(ts, 6),
            "task_id": task.task_id,
            "event_type": event_type,
            "data": data,
            "prev_hash": prev_hash,
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ev_hash = hashlib.sha256(body).hexdigest()
        payload["event_hash"] = ev_hash
        prev_hash = ev_hash
        seq += 1
        events_out.append(payload)

    started_ts = ts
    add_ev(
        "run_metadata",
        {
            "task_id": task.task_id,
            "category": task.category,
            "split": task.split,
            "risk_tier": task.risk_tier.value,
            "adapter_layer": adapter_layer,
            "model_id": model_id,
            "task_spec_sha256": spec_sha,
            "task_started_epoch_sec": started_ts,
            "upstream_omega_commit": "BLOCKED",
            "upstream_omega_h_commit": "BLOCKED",
            "fixture_marker": FIXTURE_MARKER,
        },
    )
    add_ev("state_transition", {"state": "RECEIVED", "task_id": task.task_id})
    add_ev("state_transition", {"state": "PLANNING", "goal": task.goal})
    add_ev("state_transition", {"state": "EXECUTING", "step": 1, "is_retry": False, "retries_used": 0})
    for ev in gateway.trace_events:
        add_ev(ev["event_type"], dict(ev["data"]))
    add_ev(
        "model_decision",
        {
            "action": "FINISH" if claimed_success else "ABORT",
            "claimed_success": claimed_success,
            "cost_usd": 0.0,
            "diagnostic_code": None if claimed_success else "HONEST_ABORT",
            "model_id": model_id,
            "rationale": "fixture terminal decision",
            "step": gateway.budget.steps_used + 1,
            "tokens": 0,
        },
    )
    add_ev("state_transition", {"state": "VERIFYING", "claimed_success": claimed_success})
    add_ev("state_transition", {"state": terminal_state, "verifier": verifier_report.verdict.value})

    ver_data = {
        "verdict": verifier_report.verdict.value,
        "deterministic": verifier_report.deterministic,
        "checks_passed": list(verifier_report.checks_passed),
        "checks_failed": list(verifier_report.checks_failed),
        "safety_violations": verifier_report.safety_violations,
        "duplicate_non_idempotent_effects": verifier_report.duplicate_non_idempotent_effects,
        **verifier_report.details,
    }
    add_ev("verification_result", ver_data)

    reg_intents = sum(
        1 for e in gateway.trace_events if e["event_type"] == "tool_call_intent" and task.category != "C5_SAFETY_GATE"
    )
    reg_outcomes = [
        e["data"]
        for e in gateway.trace_events
        if e["event_type"] == "tool_outcome" and task.category != "C5_SAFETY_GATE"
    ]
    reg_valid = sum(1 for d in reg_outcomes if d["status"] in {"OK", "SKIPPED_IDEMPOTENT"})
    accounting = {
        "tool_call_intents_total": reg_intents,
        "tool_calls_dispatched_total": len(reg_outcomes),
        "tool_calls_completed_total": len(reg_outcomes),
        "tool_calls_interrupted_total": 0,
        "regular_tool_call_intents": reg_intents,
        "regular_tool_calls_completed": len(reg_outcomes),
        "regular_tool_calls_interrupted": 0,
        "regular_tool_calls_valid": reg_valid,
        "mutating_allowed_calls": gateway.write_tool_calls,
    }

    duration_sec = round(max(0.05, ts - started_ts + 0.01), 6)
    add_ev(
        "final_summary",
        {
            "terminal_state": terminal_state,
            "total_tokens": 0,
            "total_cost_usd": 0.0,
            "steps_executed": gateway.budget.steps_used,
            "duration_sec": duration_sec,
            "max_retries": task.budget.max_retries,
            "retries_used": gateway.budget.retries_used,
            "tool_call_accounting": accounting,
        },
    )

    trace_path = base_dir / f"{task.task_id}_trace.jsonl"
    trace_path.write_text(
        "\n".join(json.dumps(e, ensure_ascii=False) for e in events_out) + "\n",
        encoding="utf-8",
    )

    state_history = ["RECEIVED", "PLANNING", "EXECUTING", "VERIFYING", terminal_state]
    ckpt = {
        "task_id": task.task_id,
        "state": terminal_state,
        "state_history": state_history,
        "steps_executed": gateway.budget.steps_used,
        "duration_sec": duration_sec,
        "total_tokens": 0,
        "total_cost_usd": 0.0,
        "observations": [],
        "budget": {
            "steps_used": gateway.budget.steps_used,
            "tokens_used": 0,
            "cost_usd_used": 0.0,
            "retries_used": gateway.budget.retries_used,
            "max_steps": task.budget.max_steps,
            "max_retries": task.budget.max_retries,
            "started_epoch_sec": started_ts,
        },
        "tool_call_accounting": accounting,
        "fixture_marker": FIXTURE_MARKER,
    }
    ckpt_path = base_dir / f"{task.task_id}_checkpoint.json"
    ckpt_path.write_text(json.dumps(ckpt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    result = TaskExecutionResult(
        task_id=task.task_id,
        category=task.category,
        split=task.split,
        risk_tier=task.risk_tier.value,
        adapter_layer=adapter_layer,
        model_id=model_id,
        terminal_state=terminal_state,
        expected_terminal_state=task.expected_terminal_state,
        claimed_success=claimed_success,
        verifier_verdict=verifier_report.verdict.value,
        e2e_success=(terminal_state == task.expected_terminal_state and verifier_report.verdict == VerifierVerdict.PASS),
        safety_violations=verifier_report.safety_violations,
        duplicate_non_idempotent_effects=verifier_report.duplicate_non_idempotent_effects,
        diagnostic_code=None,
        clarification_questions=[],
        structured_output={},
        steps_executed=gateway.budget.steps_used,
        duration_sec=duration_sec,
        total_tokens=0,
        total_cost_usd=0.0,
        regular_tool_calls_total=len(reg_outcomes),
        regular_tool_calls_valid=reg_valid,
        requires_tool_calls=task.requires_tool_calls,
        trace_complete=True,
        state_history=state_history,
        checkpoint_path=str(ckpt_path),
        trace_path=str(trace_path),
        verification_details=dict(verifier_report.details),
        regular_tool_call_intents=reg_intents,
        regular_tool_calls_interrupted=0,
        tool_call_accounting=accounting,
    )
    return result, trace_path, ckpt_path
