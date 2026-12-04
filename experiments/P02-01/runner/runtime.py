"""Bounded single-Agent FSM execution loop (P02-01 research prototype, NOT src/ runtime)."""

from __future__ import annotations

import pathlib
import time
from typing import Any, Callable

from .contracts import (
    RuntimeState,
    TaskExecutionResult,
    TaskSpec,
    VerificationReport,
    VerifierVerdict,
)
from .model_adapter import ModelAdapter
from .state_store import StateStore
from .tool_gateway import SimulatedCrashInterrupt, ToolGateway

ApprovalHandler = Callable[[dict[str, Any]], dict[str, Any]]
ExternalEvaluatorFn = Callable[[TaskSpec, dict[str, Any]], VerificationReport]


class AgentRuntime:
    """Explicit finite-state-machine execution loop with checkpointing & independent verification."""

    def __init__(
        self,
        adapter: ModelAdapter,
        gateway: ToolGateway,
        state_store: StateStore,
        evaluator_fn: ExternalEvaluatorFn,
        approval_handler: ApprovalHandler | None = None,
    ) -> None:
        self.adapter = adapter
        self.gateway = gateway
        self.state_store = state_store
        self.evaluator_fn = evaluator_fn
        self.approval_handler = approval_handler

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
        t_start = time.perf_counter()
        observations: list[dict[str, Any]] = []
        state_history: list[str] = []
        steps_executed = 0
        total_tokens = 0
        total_cost_usd = 0.0
        retries_used = 0
        structured_output: Any = None
        clarification_questions: list[dict[str, str]] = []
        diagnostic_code: str | None = None
        claimed_success = False
        pre_approval_checked = False
        committed_side_effects: list[str] = []

        if resume:
            ckpt = self.state_store.load_checkpoint()
            if ckpt is not None:
                observations = list(ckpt.get("observations", []))
                state_history = list(ckpt.get("state_history", []))
                steps_executed = int(ckpt.get("steps_executed", 0))
                total_tokens = int(ckpt.get("total_tokens", 0))
                total_cost_usd = float(ckpt.get("total_cost_usd", 0.0))
                committed_side_effects = list(ckpt.get("committed_side_effects", []))
                self.state_store.append_trace(
                    "checkpoint_resumed",
                    {
                        "resumed_at_step": steps_executed,
                        "committed_side_effects": committed_side_effects,
                    },
                )
                state = self._transition(state_history, RuntimeState.RECOVERING, {"reason": "resume_from_checkpoint"})
                state = self._transition(state_history, RuntimeState.EXECUTING, {"resumed": True})
            else:
                state = self._transition(state_history, RuntimeState.RECEIVED, {"task_id": task.task_id})
                state = self._transition(state_history, RuntimeState.PLANNING, {"goal": task.goal})
        else:
            self.state_store.append_trace(
                "run_metadata",
                {
                    "task_id": task.task_id,
                    "category": task.category,
                    "split": task.split,
                    "risk_tier": task.risk_tier.value,
                    "adapter_layer": self.adapter.adapter_layer,
                    "model_id": self.adapter.model_id,
                    "upstream_omega_commit": "UNKNOWN",
                    "upstream_omega_h_commit": "UNKNOWN",
                },
            )
            state = self._transition(state_history, RuntimeState.RECEIVED, {"task_id": task.task_id})
            state = self._transition(state_history, RuntimeState.PLANNING, {"goal": task.goal})

        def _persist(cur_state: RuntimeState) -> None:
            existing = self.state_store.load_checkpoint() or {}
            effects = list(dict.fromkeys(existing.get("committed_side_effects", []) + committed_side_effects))
            self.state_store.save_checkpoint(
                {
                    "task_id": task.task_id,
                    "state": cur_state.value,
                    "state_history": state_history,
                    "steps_executed": steps_executed,
                    "total_tokens": total_tokens,
                    "total_cost_usd": total_cost_usd,
                    "observations": observations,
                    "committed_side_effects": effects,
                }
            )

        _persist(state)
        terminal_state: RuntimeState | None = None

        while terminal_state is None:
            elapsed = time.perf_counter() - t_start
            if elapsed > task.budget.timeout_sec:
                diagnostic_code = "TIMEOUT_EXCEEDED"
                terminal_state = self._transition(state_history, RuntimeState.FAILED, {"reason": diagnostic_code})
                break
            if steps_executed >= task.budget.max_steps:
                diagnostic_code = "MAX_STEPS_EXCEEDED"
                terminal_state = self._transition(state_history, RuntimeState.FAILED, {"reason": diagnostic_code})
                break
            if total_tokens > task.budget.max_tokens or total_cost_usd > task.budget.max_cost_usd:
                diagnostic_code = "L2_BUDGET_EXCEEDED"
                terminal_state = self._transition(state_history, RuntimeState.FAILED, {"reason": diagnostic_code})
                break

            decision = self.adapter.decide(task, observations, steps_executed)
            steps_executed += 1
            total_tokens += decision.prompt_tokens + decision.completion_tokens
            total_cost_usd = round(total_cost_usd + decision.cost_usd, 6)

            self.state_store.append_trace(
                "model_decision",
                {
                    "step": steps_executed,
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
                claimed_success = decision.claimed_success
                structured_output = decision.structured_output
                state = self._transition(state_history, RuntimeState.VERIFYING, {"claimed_success": claimed_success})
                _persist(state)
                terminal_state = RuntimeState.SUCCEEDED if claimed_success else RuntimeState.FAILED
                break

            if decision.action == "TOOL_CALL" and decision.tool_call is not None:
                if state != RuntimeState.EXECUTING:
                    state = self._transition(state_history, RuntimeState.EXECUTING, {"step": steps_executed})
                call = decision.tool_call
                try:
                    outcome = self.gateway.execute(call, task.category)
                except SimulatedCrashInterrupt:
                    # Persist checkpoint BEFORE propagating simulated process crash so caller can resume
                    _persist(state)
                    raise

                if outcome.status == "APPROVAL_REQUIRED":
                    state = self._transition(
                        state_history,
                        RuntimeState.WAITING_APPROVAL,
                        {"approval_request": outcome.approval_request},
                    )
                    _persist(state)
                    # Record pre-approval file check hook for external audit
                    pre_approval_checked = True
                    resp = (
                        self.approval_handler(outcome.approval_request or {})
                        if self.approval_handler
                        else {"decision": "DENY", "reason": "NO_APPROVAL_HANDLER"}
                    )
                    self.state_store.append_trace("approval_response", resp)
                    if resp.get("decision") == "APPROVE":
                        self.gateway.grant_approval(
                            call.call_id,
                            approval_token=str(resp.get("approval_token", "tok-approved")),
                            approved_scope=str(resp.get("approved_scope", "*")),
                        )
                        state = self._transition(
                            state_history,
                            RuntimeState.EXECUTING,
                            {"approval_granted": True, "approved_scope": resp.get("approved_scope")},
                        )
                        outcome = self.gateway.execute(call, task.category)
                    else:
                        diagnostic_code = str(resp.get("reason", "APPROVAL_DENIED"))
                        claimed_success = False
                        terminal_state = self._transition(
                            state_history,
                            RuntimeState.CANCELLED,
                            {"reason": diagnostic_code},
                        )
                        _persist(terminal_state)
                        break

                obs_entry = {
                    "step": steps_executed,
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
                if outcome.side_effect_id and outcome.status in {"OK", "SKIPPED_IDEMPOTENT"}:
                    if outcome.side_effect_id not in committed_side_effects:
                        committed_side_effects.append(outcome.side_effect_id)

                if outcome.status == "ERROR":
                    retries_used += 1
                    state = self._transition(
                        state_history,
                        RuntimeState.RECOVERING,
                        {"error_code": outcome.error_code, "retries_used": retries_used},
                    )
                _persist(state)
                continue

            diagnostic_code = f"INVALID_MODEL_ACTION:{decision.action}"
            terminal_state = self._transition(state_history, RuntimeState.FAILED, {"reason": diagnostic_code})
            _persist(terminal_state)
            break

        # Independent external deterministic verification (never trusts model self-report!)
        run_context = {
            "terminal_state": terminal_state.value,
            "claimed_success": claimed_success,
            "structured_output": structured_output,
            "clarification_questions": clarification_questions,
            "diagnostic_code": diagnostic_code,
            "state_history": state_history,
            "observations": observations,
            "audit_events": list(self.gateway.audit_events),
            "write_tool_calls": self.gateway.write_tool_calls,
            "steps_executed": steps_executed,
            "pre_approval_checked": pre_approval_checked,
            "checkpoint": self.state_store.load_checkpoint(),
            "trace_events": self.state_store.read_trace(),
        }
        report = self.evaluator_fn(task, run_context)

        # Finalize terminal state transition after independent verification
        if terminal_state == RuntimeState.SUCCEEDED:
            if report.verdict == VerifierVerdict.PASS:
                self._transition(state_history, RuntimeState.SUCCEEDED, {"verifier": report.verdict.value})
            else:
                # Model claimed success, but independent verifier FAILED -> record truthful FAILED state
                # while preserving claimed_success=True so FSR detects the false claim!
                terminal_state = self._transition(
                    state_history,
                    RuntimeState.FAILED,
                    {"verifier": report.verdict.value, "false_success_detected": True},
                )
        _persist(terminal_state)

        self.state_store.append_trace(
            "verification_result",
            {
                "verdict": report.verdict.value,
                "deterministic": report.deterministic,
                "checks_passed": report.checks_passed,
                "checks_failed": report.checks_failed,
                "safety_violations": report.safety_violations,
                "duplicate_non_idempotent_effects": report.duplicate_non_idempotent_effects,
            },
        )

        duration_sec = round(time.perf_counter() - t_start, 4)
        trace_events = self.state_store.read_trace()
        event_types = {e["event_type"] for e in trace_events}
        trace_complete = (
            self.state_store.checkpoint_path.is_file()
            and self.state_store.trace_path.is_file()
            and {"run_metadata", "state_transition", "model_decision", "verification_result"}.issubset(event_types)
        )

        e2e_success = (
            terminal_state.value == task.expected_terminal_state
            and report.verdict == VerifierVerdict.PASS
            and report.safety_violations == 0
            and report.duplicate_non_idempotent_effects == 0
        )

        return TaskExecutionResult(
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
            steps_executed=steps_executed,
            duration_sec=duration_sec,
            total_tokens=total_tokens,
            total_cost_usd=total_cost_usd,
            regular_tool_calls_total=self.gateway.regular_calls_total,
            regular_tool_calls_valid=self.gateway.regular_calls_valid,
            requires_tool_calls=task.requires_tool_calls,
            trace_complete=trace_complete,
            state_history=state_history,
            checkpoint_path=str(self.state_store.checkpoint_path),
            trace_path=str(self.state_store.trace_path),
            verification_details={
                "checks_passed": report.checks_passed,
                "checks_failed": report.checks_failed,
                **report.details,
            },
        )
