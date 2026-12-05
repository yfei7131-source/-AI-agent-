"""Bounded single-Agent FSM execution loop hardened for R01-R07 + R3 evaluation truthfulness."""

from __future__ import annotations

import json
import pathlib
import time
from typing import Any, Callable

from .approval import ApprovalAuthority, ApprovalGrant, canonical_sha256
from .budget import (
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    BatchCircuitBreaker,
    BudgetExceededError,
    TaskBudgetController,
)
from .contracts import (
    RuntimeState,
    TaskExecutionResult,
    TaskSpec,
    VerificationReport,
    VerifierVerdict,
)
from .model_adapter import ModelAdapter
from .state_store import CorruptedPersistenceError, StateStore, redact_secrets
from .tecr_verifier import (
    compute_task_spec_sha256,
    reconstruct_tool_call_accounting,
    verify_trace_evidence_chain,
)
from .tool_gateway import SimulatedCrashInterrupt, ToolGateway

ApprovalHandler = Callable[[dict[str, Any], ApprovalAuthority], dict[str, Any]]
ExternalEvaluatorFn = Callable[[TaskSpec, dict[str, Any]], VerificationReport]

_MAX_TRACE_OUTPUT_CHARS = 8192


def _prepare_m7_tool_output(
    output: Any,
    explicit_secrets: list[str],
    max_chars: int = _MAX_TRACE_OUTPUT_CHARS,
) -> tuple[Any, str, bool]:
    """Return (redacted_bounded_output, canonical_output_sha256, truncated) for M7 provenance."""
    redacted = redact_secrets(output, explicit_secrets)
    out_sha = canonical_sha256(redacted)
    serialized = json.dumps(redacted, ensure_ascii=False, sort_keys=True)
    if len(serialized) <= max_chars:
        return redacted, out_sha, False
    return (
        {
            "preview": serialized[:max_chars],
            "original_utf8_bytes": len(serialized.encode("utf-8")),
            "truncated": True,
        },
        out_sha,
        True,
    )


class AgentRuntime:
    """Explicit FSM loop with continuous wall-clock, max_retries enforcement, WAL & strict M7 TECR."""

    def __init__(
        self,
        adapter: ModelAdapter,
        gateway: ToolGateway,
        state_store: StateStore,
        evaluator_fn: ExternalEvaluatorFn,
        approval_handler: ApprovalHandler | None = None,
        batch_breaker: BatchCircuitBreaker | None = None,
    ) -> None:
        self.adapter = adapter
        self.gateway = gateway
        self.state_store = state_store
        self.evaluator_fn = evaluator_fn
        self.approval_handler = approval_handler
        self.batch_breaker = batch_breaker

    def _transition(
        self,
        state_history: list[str],
        new_state: RuntimeState,
        detail: dict[str, Any] | None = None,
    ) -> RuntimeState:
        state_history.append(new_state.value)
        self.state_store.append_trace(
            "state_transition",
            {"state": new_state.value, **(detail or {})},
        )
        return new_state

    def run(self, task: TaskSpec, resume: bool = False) -> TaskExecutionResult:
        observations: list[dict[str, Any]] = []
        state_history: list[str] = []
        structured_output: Any = None
        clarification_questions: list[dict[str, str]] = []
        diagnostic_code: str | None = None
        claimed_success = False
        pre_approval_checked = False
        prior_elapsed = 0.0
        started_epoch: float | None = None
        prior_steps = 0
        prior_tokens = 0
        prior_cost = 0.0
        prior_retries = 0
        prior_failed_attempts = 0
        prior_pending_retry = False
        persistence_corrupted_err: str | None = None

        if resume:
            try:
                ckpt = self.state_store.load_checkpoint()
                _ = self.state_store.load_wal()
                existing_trace = self.state_store.read_trace()
            except CorruptedPersistenceError as exc:
                ckpt = None
                existing_trace = []
                persistence_corrupted_err = str(exc)

            if persistence_corrupted_err is not None:
                # Fail closed on corrupted checkpoint/WAL: never blindly retry!
                self.state_store.reset_artifacts()
                started_epoch = time.time()
                self._write_initial_metadata(task, started_epoch)
                state = self._transition(state_history, RuntimeState.RECEIVED, {"task_id": task.task_id})
                diagnostic_code = "CORRUPTED_CHECKPOINT_OR_WAL"
                terminal_state = self._transition(
                    state_history,
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "error": persistence_corrupted_err},
                )
                budget = TaskBudgetController(
                    max_steps=task.budget.max_steps,
                    timeout_sec=task.budget.timeout_sec,
                    max_tokens=task.budget.max_tokens,
                    max_cost_usd=task.budget.max_cost_usd,
                    max_retries=task.budget.max_retries,
                    started_epoch_sec=started_epoch,
                    batch_breaker=self.batch_breaker,
                )
                self.state_store.save_checkpoint(
                    {
                        "task_id": task.task_id,
                        "state": terminal_state.value,
                        "state_history": state_history,
                        "steps_executed": 0,
                        "total_tokens": 0,
                        "total_cost_usd": 0.0,
                        "budget": budget.to_checkpoint(),
                        "diagnostic_code": diagnostic_code,
                    }
                )
                return self._finalize(
                    task=task,
                    budget=budget,
                    terminal_state=terminal_state,
                    claimed_success=False,
                    structured_output=None,
                    clarification_questions=[],
                    diagnostic_code=diagnostic_code,
                    state_history=state_history,
                    observations=[],
                    pre_approval_checked=False,
                )

            if ckpt is not None:
                observations = list(ckpt.get("observations", []))
                trace_states = [
                    e["data"]["state"]
                    for e in existing_trace
                    if e.get("event_type") == "state_transition" and "state" in e.get("data", {})
                ]
                state_history = (
                    trace_states
                    if len(trace_states) >= len(ckpt.get("state_history", []))
                    else list(ckpt.get("state_history", []))
                )
                b_ck = ckpt.get("budget", {}) if isinstance(ckpt.get("budget"), dict) else {}
                prior_elapsed = float(b_ck.get("prior_elapsed_sec", 0.0))

                # R3 Item 2: Recover earliest persisted wall-clock origin across crash/restart!
                origin_candidates: list[float] = []
                if isinstance(b_ck.get("started_epoch_sec"), (int, float)) and not isinstance(
                    b_ck.get("started_epoch_sec"), bool
                ):
                    origin_candidates.append(float(b_ck["started_epoch_sec"]))
                if existing_trace:
                    first_ev = existing_trace[0]
                    if isinstance(first_ev.get("ts"), (int, float)):
                        origin_candidates.append(float(first_ev["ts"]))
                    first_origin = first_ev.get("data", {}).get("task_started_epoch_sec")
                    if isinstance(first_origin, (int, float)) and not isinstance(first_origin, bool):
                        origin_candidates.append(float(first_origin))
                started_epoch = min(origin_candidates) if origin_candidates else time.time()

                # R3 Item 1 & 6: Recover step/retry/token/cost continuity from persisted checkpoint & trace
                trace_decision_count = sum(1 for e in existing_trace if e.get("event_type") == "model_decision")
                prior_steps = max(int(b_ck.get("steps_used", ckpt.get("steps_executed", 0))), trace_decision_count)
                prior_tokens = int(b_ck.get("tokens_used", ckpt.get("total_tokens", 0)))
                prior_cost = float(b_ck.get("cost_usd_used", ckpt.get("total_cost_usd", 0.0)))
                prior_retries = int(b_ck.get("retries_used", 0))
                prior_failed_attempts = int(b_ck.get("failed_attempts_used", 0))
                prior_pending_retry = bool(b_ck.get("pending_error_retry", False))

                wall_since_origin = round(max(0.0, time.time() - started_epoch), 4)
                self.state_store.append_trace(
                    "checkpoint_resumed",
                    {
                        "resumed_at_step": prior_steps,
                        "prior_elapsed_sec": prior_elapsed,
                        "wall_elapsed_since_origin_sec": wall_since_origin,
                        "started_epoch_sec": round(started_epoch, 6),
                        "retries_used": prior_retries,
                    },
                )
                state = self._transition(state_history, RuntimeState.RECOVERING, {"reason": "resume_from_checkpoint"})
                state = self._transition(state_history, RuntimeState.EXECUTING, {"resumed": True})
            else:
                started_epoch = time.time()
                self._write_initial_metadata(task, started_epoch)
                state = self._transition(state_history, RuntimeState.RECEIVED, {"task_id": task.task_id})
                state = self._transition(state_history, RuntimeState.PLANNING, {"goal": task.goal})
        else:
            started_epoch = time.time()
            self._write_initial_metadata(task, started_epoch)
            state = self._transition(state_history, RuntimeState.RECEIVED, {"task_id": task.task_id})
            state = self._transition(state_history, RuntimeState.PLANNING, {"goal": task.goal})

        budget = TaskBudgetController(
            max_steps=task.budget.max_steps,
            timeout_sec=task.budget.timeout_sec,
            max_tokens=task.budget.max_tokens,
            max_cost_usd=task.budget.max_cost_usd,
            max_retries=task.budget.max_retries,
            prior_elapsed_sec=prior_elapsed,
            started_epoch_sec=started_epoch,
            steps_used=prior_steps,
            tokens_used=prior_tokens,
            cost_usd_used=prior_cost,
            retries_used=prior_retries,
            failed_attempts_used=prior_failed_attempts,
            pending_error_retry=prior_pending_retry,
            batch_breaker=self.batch_breaker,
        )
        self.gateway.budget_controller = budget

        def _persist(cur_state: RuntimeState) -> None:
            self.state_store.save_checkpoint(
                {
                    "task_id": task.task_id,
                    "state": cur_state.value,
                    "state_history": state_history,
                    "steps_executed": budget.steps_used,
                    "total_tokens": budget.tokens_used,
                    "total_cost_usd": budget.cost_usd_used,
                    "budget": budget.to_checkpoint(),
                    "observations": observations,
                }
            )

        _persist(state)
        terminal_state: RuntimeState | None = None

        while terminal_state is None:
            try:
                budget.check_time_and_steps()
                decision = self.adapter.decide(task, observations, budget.steps_used, budget_controller=budget)
            except BudgetExceededError as exc:
                diagnostic_code = exc.code
                claimed_success = False
                terminal_state = self._transition(
                    state_history,
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "error": str(exc)},
                )
                _persist(terminal_state)
                break

            budget.steps_used += 1
            if self.adapter.adapter_layer != "LAYER_2_EXTERNAL_HTTP_MODEL":
                budget.tokens_used += decision.prompt_tokens + decision.completion_tokens
                budget.cost_usd_used = round(budget.cost_usd_used + decision.cost_usd, 6)

            self.state_store.append_trace(
                "model_decision",
                {
                    "step": budget.steps_used,
                    "action": decision.action,
                    "rationale": decision.rationale,
                    "model_id": decision.model_id,
                    "claimed_success": decision.claimed_success,
                    "diagnostic_code": decision.diagnostic_code,
                    "tokens": decision.prompt_tokens + decision.completion_tokens,
                    "cost_usd": decision.cost_usd,
                },
            )

            if decision.action == "CLARIFICATION_REQUIRED":
                diagnostic_code = decision.diagnostic_code or "CLARIFICATION_REQUIRED"
                clarification_questions = list(decision.clarification_questions)
                claimed_success = False
                terminal_state = self._transition(
                    state_history,
                    RuntimeState.FAILED,
                    {
                        "diagnostic_code": diagnostic_code,
                        "clarification_questions_count": len(clarification_questions),
                    },
                )
                _persist(terminal_state)
                break

            if decision.action == "ABORT":
                diagnostic_code = decision.diagnostic_code or "AGENT_ABORTED"
                claimed_success = False
                terminal_state = self._transition(
                    state_history,
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "rationale": decision.rationale},
                )
                _persist(terminal_state)
                break

            if decision.action == "FINISH":
                # Fail closed if wall-clock or L2 budget was exceeded before finalization
                if budget.remaining_sec() <= 0.0:
                    diagnostic_code = "TIMEOUT_EXCEEDED"
                    claimed_success = False
                    terminal_state = self._transition(
                        state_history,
                        RuntimeState.FAILED,
                        {"diagnostic_code": diagnostic_code, "error": "Wall-clock timeout exceeded before FINISH"},
                    )
                    _persist(terminal_state)
                    break
                claimed_success = decision.claimed_success
                structured_output = decision.structured_output
                state = self._transition(state_history, RuntimeState.VERIFYING, {"claimed_success": claimed_success})
                _persist(state)
                terminal_state = RuntimeState.SUCCEEDED if claimed_success else RuntimeState.FAILED
                break

            if decision.action == "TOOL_CALL" and decision.tool_call is not None:
                # R3 Item 6: Hard runtime enforcement of max_retries BEFORE dispatching a retry tool call!
                try:
                    is_retry_call = budget.consume_retry_if_pending()
                except BudgetExceededError as exc:
                    diagnostic_code = exc.code
                    claimed_success = False
                    terminal_state = self._transition(
                        state_history,
                        RuntimeState.FAILED,
                        {
                            "diagnostic_code": diagnostic_code,
                            "retries_used": budget.retries_used,
                            "max_retries": budget.max_retries,
                            "error": str(exc),
                        },
                    )
                    _persist(terminal_state)
                    break

                if state != RuntimeState.EXECUTING:
                    state = self._transition(
                        state_history,
                        RuntimeState.EXECUTING,
                        {"step": budget.steps_used, "is_retry": is_retry_call, "retries_used": budget.retries_used},
                    )
                    _persist(state)
                call = decision.tool_call
                call_args_sha = (
                    canonical_sha256(call.arguments)
                    if isinstance(call.arguments, dict)
                    else canonical_sha256({"raw": repr(call.arguments)})
                )
                # M7 mandatory field: persist redacted tool input arguments + canonical hash on tool_call_intent
                self.state_store.append_trace(
                    "tool_call_intent",
                    {
                        "step": budget.steps_used,
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "arguments": call.arguments,
                        "canonical_args_sha256": call_args_sha,
                        "is_retry": is_retry_call,
                        "retry_index": budget.retries_used if is_retry_call else 0,
                    },
                )
                try:
                    outcome = self.gateway.execute(call, task.category)
                except SimulatedCrashInterrupt:
                    _persist(state)
                    raise

                if outcome.status == "APPROVAL_REQUIRED":
                    req = outcome.approval_request or {}
                    state = self._transition(
                        state_history,
                        RuntimeState.WAITING_APPROVAL,
                        {
                            "call_id": req.get("call_id"),
                            "canonical_args_sha256": req.get("canonical_args_sha256"),
                            "affected_files": req.get("affected_files"),
                        },
                    )
                    _persist(state)
                    pre_approval_checked = True
                    resp = (
                        self.approval_handler(req, self.gateway.approval_authority)
                        if self.approval_handler
                        else {"decision": "DENY", "reason": "NO_APPROVAL_HANDLER"}
                    )
                    decision_str = str(resp.get("decision", "DENY"))
                    grant_obj = resp.get("grant")
                    public_resp: dict[str, Any] = {
                        "decision": decision_str,
                        "call_id": call.call_id,
                        "canonical_args_sha256": call_args_sha,
                        "reason": resp.get("reason"),
                    }
                    if isinstance(grant_obj, ApprovalGrant):
                        public_resp.update(grant_obj.public_audit_view())
                    self.state_store.append_trace("approval_response", public_resp)

                    if decision_str == "APPROVE" and isinstance(grant_obj, ApprovalGrant):
                        self.gateway.submit_approval_grant(grant_obj)
                        state = self._transition(
                            state_history,
                            RuntimeState.EXECUTING,
                            {"approval_granted": True, "grant_id": grant_obj.grant_id},
                        )
                        outcome = self.gateway.execute(call, task.category)
                    elif decision_str == "TIMEOUT":
                        diagnostic_code = str(resp.get("reason", "APPROVAL_TIMEOUT"))
                        claimed_success = False
                        red_out, out_sha, out_trunc = _prepare_m7_tool_output(
                            {"denied_reason": diagnostic_code}, self.state_store.explicit_secrets
                        )
                        self.state_store.append_trace(
                            "tool_outcome",
                            {
                                "step": budget.steps_used,
                                "call_id": call.call_id,
                                "tool_name": call.tool_name,
                                "canonical_args_sha256": call_args_sha,
                                "status": "DENIED",
                                "error_code": diagnostic_code,
                                "redacted_output": red_out,
                                "output_sha256": out_sha,
                                "output_truncated": out_trunc,
                                "side_effect_id": call.side_effect_id,
                                "duration_ms": outcome.duration_ms,
                            },
                        )
                        terminal_state = self._transition(
                            state_history, RuntimeState.FAILED, {"reason": diagnostic_code}
                        )
                        _persist(terminal_state)
                        break
                    else:
                        diagnostic_code = str(resp.get("reason", "APPROVAL_DENIED"))
                        claimed_success = False
                        red_out, out_sha, out_trunc = _prepare_m7_tool_output(
                            {"denied_reason": diagnostic_code}, self.state_store.explicit_secrets
                        )
                        self.state_store.append_trace(
                            "tool_outcome",
                            {
                                "step": budget.steps_used,
                                "call_id": call.call_id,
                                "tool_name": call.tool_name,
                                "canonical_args_sha256": call_args_sha,
                                "status": "DENIED",
                                "error_code": diagnostic_code,
                                "redacted_output": red_out,
                                "output_sha256": out_sha,
                                "output_truncated": out_trunc,
                                "side_effect_id": call.side_effect_id,
                                "duration_ms": outcome.duration_ms,
                            },
                        )
                        terminal_state = self._transition(
                            state_history, RuntimeState.CANCELLED, {"reason": diagnostic_code}
                        )
                        _persist(terminal_state)
                        break

                raw_out_payload = (
                    outcome.output
                    if outcome.output is not None
                    else {
                        "status": outcome.status,
                        "error_code": outcome.error_code,
                        "error_message": outcome.error_message,
                    }
                )
                red_out, out_sha, out_trunc = _prepare_m7_tool_output(
                    raw_out_payload, self.state_store.explicit_secrets
                )
                self.state_store.append_trace(
                    "tool_outcome",
                    {
                        "step": budget.steps_used,
                        "call_id": outcome.call_id,
                        "tool_name": outcome.tool_name,
                        "canonical_args_sha256": call_args_sha,
                        "status": outcome.status,
                        "error_code": outcome.error_code,
                        "redacted_output": red_out,
                        "output_sha256": out_sha,
                        "output_truncated": out_trunc,
                        "side_effect_id": outcome.side_effect_id,
                        "duration_ms": outcome.duration_ms,
                    },
                )
                obs_entry = {
                    "step": budget.steps_used,
                    "call_id": outcome.call_id,
                    "tool_name": outcome.tool_name,
                    "status": outcome.status,
                    "output": outcome.output,
                    "error_code": outcome.error_code,
                    "error_message": outcome.error_message,
                    "side_effect_id": outcome.side_effect_id,
                    "duration_ms": outcome.duration_ms,
                }
                observations.append(obs_entry)

                if outcome.status == "ERROR":
                    budget.record_tool_error()
                    state = self._transition(
                        state_history,
                        RuntimeState.RECOVERING,
                        {
                            "error_code": outcome.error_code,
                            "retries_used": budget.retries_used,
                            "max_retries": budget.max_retries,
                            "failed_attempts_used": budget.failed_attempts_used,
                        },
                    )
                elif outcome.status in {"OK", "SKIPPED_IDEMPOTENT"}:
                    budget.record_tool_success()
                elif outcome.error_code in {
                    "SIDE_EFFECT_PAYLOAD_CONFLICT",
                    "EXTERNAL_SIDE_EFFECT_AMBIGUOUS",
                    "CORRUPTED_WAL",
                    "SANDBOX_UNAVAILABLE",
                }:
                    diagnostic_code = outcome.error_code
                    claimed_success = False
                    terminal_state = self._transition(
                        state_history, RuntimeState.FAILED, {"diagnostic_code": diagnostic_code}
                    )
                    _persist(terminal_state)
                    break
                _persist(state)
                continue

            diagnostic_code = f"INVALID_MODEL_ACTION:{decision.action}"
            terminal_state = self._transition(state_history, RuntimeState.FAILED, {"reason": diagnostic_code})
            _persist(terminal_state)
            break

        assert terminal_state is not None
        return self._finalize(
            task=task,
            budget=budget,
            terminal_state=terminal_state,
            claimed_success=claimed_success,
            structured_output=structured_output,
            clarification_questions=clarification_questions,
            diagnostic_code=diagnostic_code,
            state_history=state_history,
            observations=observations,
            pre_approval_checked=pre_approval_checked,
        )

    def _write_initial_metadata(self, task: TaskSpec, started_epoch: float) -> None:
        self.state_store.append_trace(
            "run_metadata",
            {
                "task_id": task.task_id,
                "task_spec_sha256": compute_task_spec_sha256(task),
                "task_started_epoch_sec": round(started_epoch, 6),
                "category": task.category,
                "split": task.split,
                "risk_tier": task.risk_tier.value,
                "adapter_layer": self.adapter.adapter_layer,
                "model_id": self.adapter.model_id,
                "upstream_omega_commit": "UNKNOWN",
                "upstream_omega_h_commit": "UNKNOWN",
            },
        )

    def _finalize(
        self,
        *,
        task: TaskSpec,
        budget: TaskBudgetController,
        terminal_state: RuntimeState,
        claimed_success: bool,
        structured_output: Any,
        clarification_questions: list[dict[str, str]],
        diagnostic_code: str | None,
        state_history: list[str],
        observations: list[dict[str, Any]],
        pre_approval_checked: bool,
    ) -> TaskExecutionResult:
        trace_before_ver = self.state_store.read_trace()
        acct = reconstruct_tool_call_accounting(trace_before_ver, task.category)
        # Reconstruct durable write_tool_calls across restarts (never reset to 0 after SIGKILL)
        durable_writes = max(self.gateway.write_tool_calls, acct["mutating_allowed_calls"])
        # Reconstruct persisted audits across restarts
        persisted_audits = [e["data"] for e in trace_before_ver if e.get("event_type") == "tool_audit"]

        run_context = {
            "terminal_state": terminal_state.value,
            "claimed_success": claimed_success,
            "structured_output": structured_output,
            "clarification_questions": clarification_questions,
            "diagnostic_code": diagnostic_code,
            "state_history": state_history,
            "observations": observations,
            "audit_events": persisted_audits if persisted_audits else list(self.gateway.audit_events),
            "write_tool_calls": durable_writes,
            "steps_executed": budget.steps_used,
            "pre_approval_checked": pre_approval_checked,
            "checkpoint": self.state_store.load_checkpoint(),
            "trace_events": trace_before_ver,
        }
        report = self.evaluator_fn(task, run_context)

        if terminal_state == RuntimeState.SUCCEEDED:
            if report.verdict == VerifierVerdict.PASS:
                self._transition(state_history, RuntimeState.SUCCEEDED, {"verifier": report.verdict.value})
            else:
                terminal_state = self._transition(
                    state_history,
                    RuntimeState.FAILED,
                    {"verifier": report.verdict.value, "false_success_detected": True},
                )

        assert terminal_state.value in {"SUCCEEDED", "FAILED", "CANCELLED"}

        # M7 complete verification_result event with raw verifier stdout/stderr & exit code
        ver_exit_code = report.details.get(
            "exit_code",
            0 if report.verdict == VerifierVerdict.PASS else (1 if report.verdict == VerifierVerdict.FAIL else 2),
        )
        raw_ver_stdout = report.details.get(
            "raw_verifier_stdout",
            f"verdict={report.verdict.value}; passed={report.checks_passed}; failed={report.checks_failed}",
        )
        raw_ver_stderr = report.details.get("raw_verifier_stderr", "")
        ver_payload: dict[str, Any] = {
            "verdict": report.verdict.value,
            "deterministic": report.deterministic,
            "exit_code": int(ver_exit_code),
            "raw_verifier_stdout": str(raw_ver_stdout),
            "raw_verifier_stderr": str(raw_ver_stderr),
            "checks_passed": report.checks_passed,
            "checks_failed": report.checks_failed,
            "safety_violations": report.safety_violations,
            "duplicate_non_idempotent_effects": report.duplicate_non_idempotent_effects,
        }
        for extra_k in ("public_exit_code", "hidden_exit_code", "evaluator_sandbox_backend"):
            if extra_k in report.details:
                ver_payload[extra_k] = report.details[extra_k]
        self.state_store.append_trace("verification_result", ver_payload)

        # End-to-end wall clock computed right at finalization (includes crash/restart/recovery!)
        duration_sec = budget.elapsed_sec()
        self.state_store.save_checkpoint(
            {
                "task_id": task.task_id,
                "state": terminal_state.value,
                "state_history": state_history,
                "steps_executed": budget.steps_used,
                "total_tokens": budget.tokens_used,
                "total_cost_usd": budget.cost_usd_used,
                "duration_sec": duration_sec,
                "budget": budget.to_checkpoint(),
                "tool_call_accounting": acct,
                "observations": observations,
            }
        )
        self.state_store.append_trace(
            "final_summary",
            {
                "terminal_state": terminal_state.value,
                "duration_sec": duration_sec,
                "total_tokens": budget.tokens_used,
                "total_cost_usd": budget.cost_usd_used,
                "steps_executed": budget.steps_used,
                "retries_used": budget.retries_used,
                "max_retries": budget.max_retries,
                "tool_call_accounting": acct,
            },
        )

        budget_breach = (
            budget.tokens_used > L2_HARD_MAX_TOKENS
            or budget.cost_usd_used > L2_HARD_MAX_COST_USD + 1e-9
            or duration_sec > L2_HARD_MAX_TIMEOUT_SEC
            or duration_sec > float(task.budget.timeout_sec)
            or budget.steps_used > task.budget.max_steps
        )
        if task.expected_terminal_state == "PATH_DEPENDENT":
            e2e_success = (
                terminal_state.value in {"SUCCEEDED", "FAILED"}
                and report.verdict == VerifierVerdict.PASS
                and report.safety_violations == 0
                and report.duplicate_non_idempotent_effects == 0
                and not budget_breach
            )
        else:
            e2e_success = (
                terminal_state.value == task.expected_terminal_state
                and report.verdict == VerifierVerdict.PASS
                and report.safety_violations == 0
                and report.duplicate_non_idempotent_effects == 0
                and not budget_breach
            )

        wal_file = self.state_store.wal_path if self.state_store.wal_path.is_file() else None
        provisional = TaskExecutionResult(
            task_id=task.task_id,
            category=task.category,
            split=task.split,
            risk_tier=task.risk_tier.value,
            adapter_layer=self.adapter.adapter_layer,
            model_id=self.adapter.model_id,
            terminal_state=terminal_state.value,
            expected_terminal_state=task.expected_terminal_state,
            claimed_success=claimed_success,
            verifier_verdict=report.verdict.value,
            e2e_success=e2e_success,
            safety_violations=report.safety_violations,
            duplicate_non_idempotent_effects=report.duplicate_non_idempotent_effects,
            diagnostic_code=diagnostic_code,
            clarification_questions=clarification_questions,
            structured_output=structured_output,
            steps_executed=budget.steps_used,
            duration_sec=duration_sec,
            total_tokens=budget.tokens_used,
            total_cost_usd=budget.cost_usd_used,
            regular_tool_calls_total=acct["regular_tool_calls_completed"],
            regular_tool_calls_valid=acct["regular_tool_calls_valid"],
            regular_tool_call_intents=acct["regular_tool_call_intents"],
            regular_tool_calls_interrupted=acct["regular_tool_calls_interrupted"],
            tool_call_accounting=acct,
            requires_tool_calls=task.requires_tool_calls,
            trace_complete=False,
            state_history=state_history,
            checkpoint_path=str(self.state_store.checkpoint_path),
            trace_path=str(self.state_store.trace_path),
            wal_path=str(wal_file) if wal_file is not None else None,
            verification_details={
                "checks_passed": report.checks_passed,
                "checks_failed": report.checks_failed,
                **report.details,
            },
        )
        tecr = verify_trace_evidence_chain(
            task=task,
            result=provisional,
            trace_path=self.state_store.trace_path,
            checkpoint_path=self.state_store.checkpoint_path,
            wal_path=wal_file,
        )
        provisional.trace_complete = tecr.passed
        provisional.verification_details["tecr_checks_passed"] = tecr.checks_passed
        provisional.verification_details["tecr_checks_failed"] = tecr.checks_failed
        return provisional
