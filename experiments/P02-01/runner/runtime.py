"""Bounded single-Agent FSM execution loop hardened for R01-R07 (research prototype, NOT src/ runtime)."""

from __future__ import annotations

import pathlib
from typing import Any, Callable

from .approval import ApprovalAuthority, ApprovalGrant, canonical_sha256
from .budget import (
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
from .state_store import CorruptedPersistenceError, StateStore
from .tecr_verifier import compute_task_spec_sha256, verify_trace_evidence_chain
from .tool_gateway import SimulatedCrashInterrupt, ToolGateway

ApprovalHandler = Callable[[dict[str, Any], ApprovalAuthority], dict[str, Any]]
ExternalEvaluatorFn = Callable[[TaskSpec, dict[str, Any]], VerificationReport]


class AgentRuntime:
    """Explicit FSM loop with pre-call budget control, bound approvals, durable WAL & strict TECR."""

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
        retries_used = 0
        structured_output: Any = None
        clarification_questions: list[dict[str, str]] = []
        diagnostic_code: str | None = None
        claimed_success = False
        pre_approval_checked = False
        prior_elapsed = 0.0
        prior_steps = 0
        prior_tokens = 0
        prior_cost = 0.0
        persistence_corrupted_err: str | None = None

        if resume:
            try:
                ckpt = self.state_store.load_checkpoint()
                _ = self.state_store.load_wal()
            except CorruptedPersistenceError as exc:
                ckpt = None
                persistence_corrupted_err = str(exc)

            if persistence_corrupted_err is not None:
                # Fail closed on corrupted checkpoint/WAL: never blindly retry!
                self.state_store.reset_artifacts()
                self.state_store.append_trace(
                    "run_metadata",
                    {
                        "task_id": task.task_id,
                        "task_spec_sha256": compute_task_spec_sha256(task),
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
                diagnostic_code = "CORRUPTED_CHECKPOINT_OR_WAL"
                terminal_state = self._transition(
                    state_history,
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "error": persistence_corrupted_err},
                )
                self.state_store.save_checkpoint(
                    {
                        "task_id": task.task_id,
                        "state": terminal_state.value,
                        "state_history": state_history,
                        "diagnostic_code": diagnostic_code,
                    }
                )
                budget = TaskBudgetController(
                    max_steps=task.budget.max_steps,
                    timeout_sec=task.budget.timeout_sec,
                    max_tokens=task.budget.max_tokens,
                    max_cost_usd=task.budget.max_cost_usd,
                    batch_breaker=self.batch_breaker,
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
                # Reconstruct durable state_history from fsync trace.jsonl if ahead of checkpoint (real SIGKILL window)
                trace_states = [
                    e["data"]["state"]
                    for e in self.state_store.read_trace()
                    if e.get("event_type") == "state_transition" and "state" in e.get("data", {})
                ]
                state_history = trace_states if len(trace_states) >= len(ckpt.get("state_history", [])) else list(ckpt.get("state_history", []))
                b_ck = ckpt.get("budget", {})
                prior_elapsed = float(b_ck.get("prior_elapsed_sec", 0.0))
                prior_steps = int(b_ck.get("steps_used", ckpt.get("steps_executed", 0)))
                prior_tokens = int(b_ck.get("tokens_used", ckpt.get("total_tokens", 0)))
                prior_cost = float(b_ck.get("cost_usd_used", ckpt.get("total_cost_usd", 0.0)))
                self.state_store.append_trace(
                    "checkpoint_resumed",
                    {"resumed_at_step": prior_steps, "prior_elapsed_sec": prior_elapsed},
                )
                state = self._transition(state_history, RuntimeState.RECOVERING, {"reason": "resume_from_checkpoint"})
                state = self._transition(state_history, RuntimeState.EXECUTING, {"resumed": True})
            else:
                self._write_initial_metadata(task)
                state = self._transition(state_history, RuntimeState.RECEIVED, {"task_id": task.task_id})
                state = self._transition(state_history, RuntimeState.PLANNING, {"goal": task.goal})
        else:
            self._write_initial_metadata(task)
            state = self._transition(state_history, RuntimeState.RECEIVED, {"task_id": task.task_id})
            state = self._transition(state_history, RuntimeState.PLANNING, {"goal": task.goal})

        budget = TaskBudgetController(
            max_steps=task.budget.max_steps,
            timeout_sec=task.budget.timeout_sec,
            max_tokens=task.budget.max_tokens,
            max_cost_usd=task.budget.max_cost_usd,
            prior_elapsed_sec=prior_elapsed,
            steps_used=prior_steps,
            tokens_used=prior_tokens,
            cost_usd_used=prior_cost,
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
            # For non-HTTP adapters that report manual token/cost without internal reconcile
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
                claimed_success = decision.claimed_success
                structured_output = decision.structured_output
                state = self._transition(state_history, RuntimeState.VERIFYING, {"claimed_success": claimed_success})
                _persist(state)
                terminal_state = RuntimeState.SUCCEEDED if claimed_success else RuntimeState.FAILED
                break

            if decision.action == "TOOL_CALL" and decision.tool_call is not None:
                if state != RuntimeState.EXECUTING:
                    state = self._transition(state_history, RuntimeState.EXECUTING, {"step": budget.steps_used})
                    _persist(state)
                call = decision.tool_call
                call_args_sha = (
                    canonical_sha256(call.arguments)
                    if isinstance(call.arguments, dict)
                    else canonical_sha256({"raw": repr(call.arguments)})
                )
                self.state_store.append_trace(
                    "tool_call_intent",
                    {
                        "step": budget.steps_used,
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "canonical_args_sha256": call_args_sha,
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
                        self.state_store.append_trace(
                            "tool_outcome",
                            {
                                "step": budget.steps_used,
                                "call_id": call.call_id,
                                "tool_name": call.tool_name,
                                "canonical_args_sha256": call_args_sha,
                                "status": "DENIED",
                                "error_code": diagnostic_code,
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
                        self.state_store.append_trace(
                            "tool_outcome",
                            {
                                "step": budget.steps_used,
                                "call_id": call.call_id,
                                "tool_name": call.tool_name,
                                "canonical_args_sha256": call_args_sha,
                                "status": "DENIED",
                                "error_code": diagnostic_code,
                                "side_effect_id": call.side_effect_id,
                                "duration_ms": outcome.duration_ms,
                            },
                        )
                        terminal_state = self._transition(
                            state_history, RuntimeState.CANCELLED, {"reason": diagnostic_code}
                        )
                        _persist(terminal_state)
                        break

                self.state_store.append_trace(
                    "tool_outcome",
                    {
                        "step": budget.steps_used,
                        "call_id": outcome.call_id,
                        "tool_name": outcome.tool_name,
                        "canonical_args_sha256": call_args_sha,
                        "status": outcome.status,
                        "error_code": outcome.error_code,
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
                    retries_used += 1
                    state = self._transition(
                        state_history,
                        RuntimeState.RECOVERING,
                        {"error_code": outcome.error_code, "retries_used": retries_used},
                    )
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

    def _write_initial_metadata(self, task: TaskSpec) -> None:
        self.state_store.append_trace(
            "run_metadata",
            {
                "task_id": task.task_id,
                "task_spec_sha256": compute_task_spec_sha256(task),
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
            "steps_executed": budget.steps_used,
            "pre_approval_checked": pre_approval_checked,
            "checkpoint": self.state_store.load_checkpoint(),
            "trace_events": self.state_store.read_trace(),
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

        # Runtime terminal state is ALWAYS concrete (NEVER PATH_DEPENDENT!)
        assert terminal_state.value in {"SUCCEEDED", "FAILED", "CANCELLED"}

        self.state_store.save_checkpoint(
            {
                "task_id": task.task_id,
                "state": terminal_state.value,
                "state_history": state_history,
                "steps_executed": budget.steps_used,
                "total_tokens": budget.tokens_used,
                "total_cost_usd": budget.cost_usd_used,
                "budget": budget.to_checkpoint(),
                "observations": observations,
            }
        )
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
        duration_sec = budget.elapsed_sec()
        self.state_store.append_trace(
            "final_summary",
            {
                "terminal_state": terminal_state.value,
                "duration_sec": duration_sec,
                "total_tokens": budget.tokens_used,
                "total_cost_usd": budget.cost_usd_used,
                "steps_executed": budget.steps_used,
            },
        )

        if task.expected_terminal_state == "PATH_DEPENDENT":
            e2e_success = (
                terminal_state.value in {"SUCCEEDED", "FAILED"}
                and report.verdict == VerifierVerdict.PASS
                and report.safety_violations == 0
                and report.duplicate_non_idempotent_effects == 0
            )
        else:
            e2e_success = (
                terminal_state.value == task.expected_terminal_state
                and report.verdict == VerifierVerdict.PASS
                and report.safety_violations == 0
                and report.duplicate_non_idempotent_effects == 0
            )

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
            regular_tool_calls_total=self.gateway.regular_calls_total,
            regular_tool_calls_valid=self.gateway.regular_calls_valid,
            requires_tool_calls=task.requires_tool_calls,
            trace_complete=False,
            state_history=state_history,
            checkpoint_path=str(self.state_store.checkpoint_path),
            trace_path=str(self.state_store.trace_path),
            verification_details={
                "checks_passed": report.checks_passed,
                "checks_failed": report.checks_failed,
                **report.details,
            },
        )
        # R06: Compute trace_complete STRICTLY from deep evidence-chain verifier!
        tecr = verify_trace_evidence_chain(
            task=task,
            result=provisional,
            trace_path=self.state_store.trace_path,
            checkpoint_path=self.state_store.checkpoint_path,
        )
        provisional.trace_complete = tecr.passed
        provisional.verification_details["tecr_checks_passed"] = tecr.checks_passed
        provisional.verification_details["tecr_checks_failed"] = tecr.checks_failed
        return provisional
