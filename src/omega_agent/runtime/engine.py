"""Bounded deterministic single-Agent Runtime engine (A01.AgentRuntime).

Implements the P04-approved 9-state / 22-transition FSM, strict 9-step deterministic
scheduling loop, fail-closed dependency injection, continuous end-to-end wall-clock
and retry persistence across resume, cooperative cancellation, approval flow, gated
RETRIEVE_EVIDENCE, and mandatory independent verification (FSR = 0%).
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import time
from dataclasses import asdict
from typing import Any, Callable

from omega_agent.contracts import (
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    RuntimeState,
    TaskExecutionResult,
    TaskSpec,
    ToolCall,
    ToolOutcome,
    VerificationReport,
    VerifierVerdict,
)
from omega_agent.runtime.cancellation import CancellationToken
from omega_agent.runtime.exceptions import (
    AnomalousBillingError,
    BudgetEstimationError,
    BudgetExceededError,
    CorruptedPersistenceError,
    ExternalModelBlockedError,
    MissingDependencyError,
    PinnedBudgetOverflowError,
    RuntimeContractError,
    SimulatedCrashInterrupt,
)
from omega_agent.runtime.fsm import RuntimeStateMachine
from omega_agent.runtime.model_adapter import (
    ModelAdapter,
    invoke_model_adapter,
    validate_and_execute_retrieve_evidence,
)
from omega_agent.runtime.protocols import (
    ApprovalHandler,
    BudgetControllerFactory,
    BudgetControllerProtocol,
    ContextManagerProtocol,
    ExternalEvaluatorFn,
    IndependentAuditProtocol,
    SecurityPolicyProtocol,
    StateStoreProtocol,
    ToolGatewayProtocol,
)

_MAX_TRACE_OUTPUT_CHARS = 8192
_FATAL_TOOL_ERROR_CODES = frozenset(
    {
        "SIDE_EFFECT_PAYLOAD_CONFLICT",
        "EXTERNAL_SIDE_EFFECT_AMBIGUOUS",
        "CORRUPTED_WAL",
        "SANDBOX_UNAVAILABLE",
    }
)
_REGULAR_CATEGORIES = frozenset({"C1_FILE_DATA", "C2_CODE_TEST", "C3_EVIDENCE_AUDIT", "C4_FAULT_RECOVERY"})
_MUTATING_TOOLS = frozenset({"write_file", "append_ledger", "external_notify", "batch_overwrite"})
_INVALID_TOOL_ERROR_CODES = frozenset(
    {"INVALID_ARGUMENTS_SCHEMA", "MISSING_REQUIRED_ARGUMENT", "UNKNOWN_TOOL", "TOOL_NOT_ALLOWED"}
)
_SECRET_PATTERNS = (
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"),
)


def _canonical_sha256(obj: Any) -> str:
    serialized = json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _compute_task_spec_sha256(task: TaskSpec) -> str:
    payload = asdict(task)
    payload["risk_tier"] = task.risk_tier.value
    return _canonical_sha256(payload)


def _redact_value(value: Any, explicit_secrets: list[str]) -> Any:
    if isinstance(value, str):
        redacted = value
        for secret in explicit_secrets:
            if secret:
                redacted = redacted.replace(secret, "[REDACTED]")
        for pat in _SECRET_PATTERNS:
            redacted = pat.sub("[REDACTED]", redacted)
        return redacted
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            lk = str(k).lower()
            if any(tok in lk for tok in ("signature", "api_key", "secret", "password", "token_secret")):
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact_value(v, explicit_secrets)
        return out
    if isinstance(value, list):
        return [_redact_value(item, explicit_secrets) for item in value]
    return value


def _prepare_m7_tool_output(
    output: Any,
    explicit_secrets: list[str],
    max_chars: int = _MAX_TRACE_OUTPUT_CHARS,
) -> tuple[Any, str, bool]:
    """Return (redacted_bounded_output, canonical_output_sha256, truncated) for M7 provenance."""
    redacted = _redact_value(output, explicit_secrets)
    out_sha = _canonical_sha256(redacted)
    serialized = json.dumps(redacted, ensure_ascii=False, sort_keys=True, default=str)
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


def _extract_budget_error_code(exc: BaseException) -> str | None:
    """Support both A01 BudgetExceededError and duck-typed A02 BudgetExceededError."""
    if isinstance(exc, (BudgetExceededError, BudgetEstimationError, AnomalousBillingError)):
        return exc.code
    cls_name = type(exc).__name__
    if cls_name in {"BudgetExceededError", "BudgetEstimationError", "AnomalousBillingError", "BatchCircuitBreakerError"}:
        return str(getattr(exc, "code", cls_name.upper()))
    return None


def _is_corrupted_persistence_error(exc: BaseException) -> bool:
    return isinstance(exc, CorruptedPersistenceError) or type(exc).__name__ in {
        "CorruptedPersistenceError",
        "CorruptedContextError",
        "PersistenceLockError",
    }


def _is_pinned_budget_overflow_error(exc: BaseException) -> bool:
    return isinstance(exc, PinnedBudgetOverflowError) or type(exc).__name__ == "PinnedBudgetOverflowError"


def _is_simulated_crash(exc: BaseException) -> bool:
    return isinstance(exc, SimulatedCrashInterrupt) or type(exc).__name__ == "SimulatedCrashInterrupt"


def _fallback_tool_call_accounting(trace_events: list[dict[str, Any]], category: str) -> dict[str, int]:
    """Minimal persisted-trace tool accounting used when A05 IndependentAuditProtocol is not attached."""
    is_regular = category in _REGULAR_CATEGORIES
    intents: list[dict[str, Any]] = []
    outcomes_by_call: dict[str, dict[str, Any]] = {}
    for ev in trace_events:
        etype = ev.get("event_type")
        data = ev.get("data", {})
        if etype == "tool_call_intent":
            intents.append(data)
        elif etype == "tool_outcome" and "call_id" in data:
            outcomes_by_call[str(data["call_id"])] = data

    completed = 0
    valid = 0
    mutating_allowed = 0
    for intent in intents:
        cid = str(intent.get("call_id", ""))
        out = outcomes_by_call.get(cid)
        if out is not None:
            completed += 1
            err_code = out.get("error_code")
            if err_code not in _INVALID_TOOL_ERROR_CODES:
                valid += 1
            if str(out.get("tool_name", "")) in _MUTATING_TOOLS and out.get("status") == "OK":
                mutating_allowed += 1

    total_intents = len(intents)
    interrupted = max(0, total_intents - completed)
    return {
        "regular_tool_call_intents": total_intents if is_regular else 0,
        "regular_tool_calls_completed": completed if is_regular else 0,
        "regular_tool_calls_valid": valid if is_regular else 0,
        "regular_tool_calls_interrupted": interrupted if is_regular else 0,
        "mutating_allowed_calls": mutating_allowed,
    }


def _validate_required_methods(obj: Any, name: str, required_methods: tuple[str, ...]) -> None:
    if obj is None:
        raise MissingDependencyError(f"Mandatory runtime dependency '{name}' is None (fail-closed)")
    missing = [m for m in required_methods if not callable(getattr(obj, m, None))]
    if missing:
        raise MissingDependencyError(
            f"Mandatory runtime dependency '{name}' is missing callable methods {missing} (fail-closed)"
        )


def _validate_task_budget_l2_caps(task: TaskSpec) -> str | None:
    b = task.budget
    if b.max_steps <= 0:
        return "INVALID_BUDGET_MAX_STEPS"
    if b.max_retries < 0:
        return "INVALID_BUDGET_MAX_RETRIES"
    if b.max_tokens <= 0 or b.max_tokens > L2_HARD_MAX_TOKENS:
        return "L2_BUDGET_TOKENS_CAP_VIOLATION"
    if b.max_cost_usd <= 0.0 or b.max_cost_usd > L2_HARD_MAX_COST_USD + 1e-9:
        return "L2_BUDGET_COST_CAP_VIOLATION"
    if b.timeout_sec <= 0 or b.timeout_sec > L2_HARD_MAX_TIMEOUT_SEC:
        return "L2_BUDGET_TIMEOUT_CAP_VIOLATION"
    return None


class AgentRuntime:
    """Bounded single-Agent execution engine implementing A01.AgentRuntime contract.

    All peer capabilities (A02 budget/security/approval, A04 gateway/state/context,
    A05 evaluator/audit) are strictly dependency-injected and validated fail-closed.
    """

    def __init__(
        self,
        adapter: ModelAdapter,
        gateway: ToolGatewayProtocol,
        state_store: StateStoreProtocol,
        evaluator_fn: ExternalEvaluatorFn,
        budget_controller_factory: BudgetControllerFactory,
        approval_handler: ApprovalHandler | None = None,
        batch_breaker: Any | None = None,
        context_manager: ContextManagerProtocol | None = None,
        security_policy: SecurityPolicyProtocol | None = None,
        audit_verifier: IndependentAuditProtocol | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        _validate_required_methods(adapter, "adapter", ("decide",))
        _validate_required_methods(gateway, "gateway", ("execute", "submit_approval_grant"))
        _validate_required_methods(
            state_store,
            "state_store",
            ("append_trace", "read_trace", "save_checkpoint", "load_checkpoint", "load_wal", "reset_artifacts"),
        )
        if not callable(evaluator_fn):
            raise MissingDependencyError("Mandatory runtime dependency 'evaluator_fn' must be callable (fail-closed)")
        if not callable(budget_controller_factory):
            raise MissingDependencyError(
                "Mandatory runtime dependency 'budget_controller_factory' must be callable (fail-closed)"
            )
        if context_manager is not None:
            _validate_required_methods(
                context_manager,
                "context_manager",
                ("build_context_packet", "retrieve_evidence"),
            )

        self.adapter = adapter
        self.gateway = gateway
        self.state_store = state_store
        self.evaluator_fn = evaluator_fn
        self.budget_controller_factory = budget_controller_factory
        self.approval_handler = approval_handler
        self.batch_breaker = batch_breaker
        self.context_manager = context_manager
        self.security_policy = security_policy
        self.audit_verifier = audit_verifier
        self._clock = clock

    def _gateway_accepts_cancel_token(self) -> bool:
        sig = inspect.signature(self.gateway.execute)
        for param in sig.parameters.values():
            if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == "cancel_token":
                return True
        return False

    def _dispatch_gateway(
        self,
        call: ToolCall,
        category: str,
        cancel_token: CancellationToken | None,
    ) -> ToolOutcome:
        if self._gateway_accepts_cancel_token():
            outcome = self.gateway.execute(call, category, cancel_token=cancel_token)
        else:
            outcome = self.gateway.execute(call, category)
        if not isinstance(outcome, ToolOutcome):
            raise RuntimeContractError(
                f"ToolGateway.execute must return ToolOutcome, got {type(outcome).__name__}"
            )
        return outcome

    def _make_budget(self, task: TaskSpec, state_kwargs: dict[str, Any]) -> BudgetControllerProtocol:
        ctrl = self.budget_controller_factory(task, state_kwargs)
        _validate_required_methods(
            ctrl,
            "budget_controller",
            (
                "check_time_and_steps",
                "remaining_sec",
                "elapsed_sec",
                "consume_retry_if_pending",
                "record_tool_error",
                "record_tool_success",
                "to_checkpoint",
            ),
        )
        return ctrl

    def run(
        self,
        task: TaskSpec,
        resume: bool = False,
        *,
        cancel_token: CancellationToken | None = None,
    ) -> TaskExecutionResult:
        """Execute or resume a single TaskSpec within bounded 9-state FSM and L2 limits."""
        observations: list[dict[str, Any]] = []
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
        initial_history: list[str] = []

        def _on_transition(new_state: RuntimeState, detail: dict[str, Any]) -> None:
            self.state_store.append_trace(
                "state_transition",
                {"state": new_state.value, **detail},
            )

        # Helper to persist durable checkpoint
        def _persist(
            cur_state: RuntimeState,
            budget_ctrl: BudgetControllerProtocol,
            history: list[str],
            extra: dict[str, Any] | None = None,
        ) -> None:
            payload: dict[str, Any] = {
                "task_id": task.task_id,
                "state": cur_state.value,
                "state_history": list(history),
                "steps_executed": budget_ctrl.steps_used,
                "total_tokens": budget_ctrl.tokens_used,
                "total_cost_usd": budget_ctrl.cost_usd_used,
                "budget": budget_ctrl.to_checkpoint(),
                "observations": observations,
            }
            if extra:
                payload.update(extra)
            self.state_store.save_checkpoint(payload)

        # Validate immutable L2 caps on TaskSpec.budget BEFORE starting execution
        l2_cap_err = _validate_task_budget_l2_caps(task)
        if l2_cap_err is not None:
            started_epoch = self._clock()
            self._write_initial_metadata(task, started_epoch)
            fsm = RuntimeStateMachine(on_transition=_on_transition)
            fsm.transition(RuntimeState.RECEIVED, {"task_id": task.task_id})
            diagnostic_code = l2_cap_err
            terminal_state = fsm.transition(
                RuntimeState.FAILED,
                {"diagnostic_code": diagnostic_code, "error": "TaskSpec.budget violates immutable L2 hard ceiling"},
            )
            safe_task = TaskSpec(
                task_id=task.task_id,
                title=task.title,
                category=task.category,
                split=task.split,
                risk_tier=task.risk_tier,
                goal=task.goal,
                constraints=task.constraints,
                allowed_tools=task.allowed_tools,
                sandbox_root=task.sandbox_root,
                sandbox_mount_mode=task.sandbox_mount_mode,
                expected_terminal_state=task.expected_terminal_state,
                requires_tool_calls=task.requires_tool_calls,
                metadata=task.metadata,
            )
            fallback_budget = self._make_budget(
                safe_task,
                {"started_epoch_sec": started_epoch, "batch_breaker": self.batch_breaker},
            )
            _persist(terminal_state, fallback_budget, fsm.history, {"diagnostic_code": diagnostic_code})
            return self._finalize(
                task=task,
                budget=fallback_budget,
                fsm=fsm,
                provisional_terminal=terminal_state,
                claimed_success=False,
                structured_output=None,
                clarification_questions=[],
                diagnostic_code=diagnostic_code,
                observations=[],
                pre_approval_checked=False,
            )

        # Resume path: WAL-first integrity check before checkpoint load (IC01-CF-06 aligned)
        resumed_valid_checkpoint = False
        ckpt: dict[str, Any] | None = None
        existing_trace: list[dict[str, Any]] = []
        if resume:
            try:
                ordered_recovery = getattr(self.state_store, "execute_ordered_recovery", None)
                used_ordered = False
                if callable(ordered_recovery):
                    rec_sig = inspect.signature(ordered_recovery)
                    required_params = [
                        p.name
                        for p in rec_sig.parameters.values()
                        if p.default is inspect.Parameter.empty
                        and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
                    ]
                    if not required_params or required_params == ["expected_task_spec_sha256"]:
                        rec_data = (
                            ordered_recovery(expected_task_spec_sha256=_compute_task_spec_sha256(task))
                            if "expected_task_spec_sha256" in rec_sig.parameters
                            else ordered_recovery()
                        )
                        if isinstance(rec_data, dict):
                            ckpt = rec_data.get("verified_checkpoint", rec_data.get("checkpoint"))
                            existing_trace = rec_data.get("verified_trace_events") or self.state_store.read_trace()
                        else:
                            ckpt = self.state_store.load_checkpoint()
                            existing_trace = self.state_store.read_trace()
                        used_ordered = True
                if not used_ordered:
                    # WAL check first, then checkpoint, then trace (fail-closed on any corruption)
                    _ = self.state_store.load_wal()
                    ckpt = self.state_store.load_checkpoint()
                    existing_trace = self.state_store.read_trace()
            except Exception as exc:
                if _is_corrupted_persistence_error(exc):
                    ckpt = None
                    existing_trace = []
                    persistence_corrupted_err = str(exc)
                else:
                    raise

            if persistence_corrupted_err is not None:
                self.state_store.reset_artifacts()
                started_epoch = self._clock()
                self._write_initial_metadata(task, started_epoch)
                fsm = RuntimeStateMachine(on_transition=_on_transition)
                fsm.transition(RuntimeState.RECEIVED, {"task_id": task.task_id})
                diagnostic_code = "CORRUPTED_CHECKPOINT_OR_WAL"
                terminal_state = fsm.transition(
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "error": persistence_corrupted_err},
                )
                budget = self._make_budget(
                    task,
                    {"started_epoch_sec": started_epoch, "batch_breaker": self.batch_breaker},
                )
                _persist(terminal_state, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                return self._finalize(
                    task=task,
                    budget=budget,
                    fsm=fsm,
                    provisional_terminal=terminal_state,
                    claimed_success=False,
                    structured_output=None,
                    clarification_questions=[],
                    diagnostic_code=diagnostic_code,
                    observations=[],
                    pre_approval_checked=False,
                )

            if ckpt is not None:
                resumed_valid_checkpoint = True
                observations = list(ckpt.get("observations", []))
                trace_states = [
                    e["data"]["state"]
                    for e in existing_trace
                    if e.get("event_type") == "state_transition" and "state" in e.get("data", {})
                ]
                initial_history = (
                    trace_states
                    if len(trace_states) >= len(ckpt.get("state_history", []))
                    else list(ckpt.get("state_history", []))
                )
                b_ck = ckpt.get("budget", {}) if isinstance(ckpt.get("budget"), dict) else {}
                prior_elapsed = float(b_ck.get("prior_elapsed_sec", 0.0))

                # Recover earliest persisted wall-clock origin across crash/restart
                origin_candidates: list[float] = []
                if isinstance(b_ck.get("started_epoch_sec"), (int, float)) and not isinstance(
                    b_ck.get("started_epoch_sec"), bool
                ):
                    origin_candidates.append(float(b_ck["started_epoch_sec"]))
                if existing_trace:
                    first_ev = existing_trace[0]
                    if isinstance(first_ev.get("ts"), (int, float)) and not isinstance(first_ev.get("ts"), bool):
                        origin_candidates.append(float(first_ev["ts"]))
                    first_origin = first_ev.get("data", {}).get("task_started_epoch_sec")
                    if isinstance(first_origin, (int, float)) and not isinstance(first_origin, bool):
                        origin_candidates.append(float(first_origin))
                started_epoch = min(origin_candidates) if origin_candidates else self._clock()

                trace_decision_count = sum(1 for e in existing_trace if e.get("event_type") == "model_decision")
                prior_steps = max(int(b_ck.get("steps_used", ckpt.get("steps_executed", 0))), trace_decision_count)
                prior_tokens = int(b_ck.get("tokens_used", ckpt.get("total_tokens", 0)))
                prior_cost = float(b_ck.get("cost_usd_used", ckpt.get("total_cost_usd", 0.0)))
                prior_retries = int(b_ck.get("retries_used", 0))
                prior_failed_attempts = int(b_ck.get("failed_attempts_used", 0))
                prior_pending_retry = bool(b_ck.get("pending_error_retry", False))

        if not resumed_valid_checkpoint:
            started_epoch = self._clock()

        budget = self._make_budget(
            task,
            {
                "prior_elapsed_sec": prior_elapsed,
                "started_epoch_sec": started_epoch,
                "steps_used": prior_steps,
                "tokens_used": prior_tokens,
                "cost_usd_used": prior_cost,
                "retries_used": prior_retries,
                "failed_attempts_used": prior_failed_attempts,
                "pending_error_retry": prior_pending_retry,
                "batch_breaker": self.batch_breaker,
            },
        )
        self.gateway.budget_controller = budget

        fsm = RuntimeStateMachine(initial_history=initial_history, on_transition=_on_transition)
        provisional_terminal: RuntimeState | None = None

        if resumed_valid_checkpoint:
            wall_since_origin = round(max(0.0, self._clock() - (started_epoch or self._clock())), 4)
            self.state_store.append_trace(
                "checkpoint_resumed",
                {
                    "resumed_at_step": prior_steps,
                    "prior_elapsed_sec": prior_elapsed,
                    "wall_elapsed_since_origin_sec": wall_since_origin,
                    "started_epoch_sec": round(started_epoch or self._clock(), 6),
                    "retries_used": prior_retries,
                },
            )
            fsm.transition(RuntimeState.RECOVERING, {"reason": "resume_from_checkpoint"})
            if cancel_token is not None and cancel_token.is_cancelled():
                diagnostic_code = cancel_token.reason() or "USER_CANCELLED"
                self.state_store.append_trace(
                    "cancellation_requested", {"reason": diagnostic_code, "phase": "RECOVERING"}
                )
                provisional_terminal = fsm.transition(RuntimeState.CANCELLED, {"reason": diagnostic_code})
                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
            else:
                try:
                    budget.check_time_and_steps()
                except Exception as exc:
                    bcode = _extract_budget_error_code(exc)
                    if bcode is None:
                        raise
                    diagnostic_code = bcode
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {"diagnostic_code": diagnostic_code, "error": str(exc)},
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                else:
                    fsm.transition(RuntimeState.EXECUTING, {"resumed": True})
                    _persist(RuntimeState.EXECUTING, budget, fsm.history)
        else:
            self._write_initial_metadata(task, started_epoch or self._clock())
            fsm.transition(RuntimeState.RECEIVED, {"task_id": task.task_id})
            fsm.transition(RuntimeState.PLANNING, {"goal": task.goal})
            _persist(RuntimeState.PLANNING, budget, fsm.history)

        # Deterministic 9-step scheduling loop
        while provisional_terminal is None:
            # Step 1: Cooperative cancellation check
            if cancel_token is not None and cancel_token.is_cancelled():
                diagnostic_code = cancel_token.reason() or "USER_CANCELLED"
                claimed_success = False
                self.state_store.append_trace(
                    "cancellation_requested",
                    {"reason": diagnostic_code, "step": budget.steps_used},
                )
                provisional_terminal = fsm.transition(RuntimeState.CANCELLED, {"reason": diagnostic_code})
                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                break

            # Step 2 + 3 + 4: Budget precheck, optional bounded context_packet build, and ModelAdapter.decide
            try:
                budget.check_time_and_steps()
                decision, dispatch_meta = invoke_model_adapter(
                    adapter=self.adapter,
                    task=task,
                    observations=observations,
                    step_index=budget.steps_used,
                    budget_controller=budget,
                    context_manager=self.context_manager,
                )
            except ExternalModelBlockedError as exc:
                diagnostic_code = "ADAPTER_BLOCKED"
                claimed_success = False
                provisional_terminal = fsm.transition(
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "error": str(exc), "details": exc.details},
                )
                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                break
            except Exception as exc:
                if _is_simulated_crash(exc):
                    assert fsm.current_state is not None
                    _persist(fsm.current_state, budget, fsm.history)
                    raise
                bcode = _extract_budget_error_code(exc)
                if bcode is not None:
                    diagnostic_code = bcode
                elif _is_pinned_budget_overflow_error(exc):
                    diagnostic_code = str(getattr(exc, "code", "PINNED_BUDGET_OVERFLOW"))
                else:
                    diagnostic_code = "ADAPTER_RUNTIME_ERROR"
                claimed_success = False
                provisional_terminal = fsm.transition(
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "error": str(exc)},
                )
                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                break

            # Account step + decision token/cost usage (reject negative/bool anomalous billing fail-closed)
            budget.steps_used += 1
            if (
                isinstance(decision.prompt_tokens, bool)
                or isinstance(decision.completion_tokens, bool)
                or isinstance(decision.cost_usd, bool)
                or decision.prompt_tokens < 0
                or decision.completion_tokens < 0
                or decision.cost_usd < 0.0
            ):
                diagnostic_code = "ANOMALOUS_PROVIDER_BILLING"
                claimed_success = False
                provisional_terminal = fsm.transition(
                    RuntimeState.FAILED,
                    {
                        "diagnostic_code": diagnostic_code,
                        "prompt_tokens": decision.prompt_tokens,
                        "completion_tokens": decision.completion_tokens,
                        "cost_usd": decision.cost_usd,
                    },
                )
                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                break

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
                    "plan_revision_id": decision.plan_revision_id,
                    "tokens": decision.prompt_tokens + decision.completion_tokens,
                    "cost_usd": decision.cost_usd,
                    **dispatch_meta,
                },
            )

            # Enforce L2 token/cost ceilings immediately after accounting
            if budget.tokens_used > L2_HARD_MAX_TOKENS or budget.tokens_used > task.budget.max_tokens:
                diagnostic_code = "MAX_TOKENS_EXCEEDED"
                claimed_success = False
                provisional_terminal = fsm.transition(
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "tokens_used": budget.tokens_used},
                )
                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                break
            if budget.cost_usd_used > L2_HARD_MAX_COST_USD + 1e-9 or budget.cost_usd_used > task.budget.max_cost_usd + 1e-9:
                diagnostic_code = "MAX_COST_EXCEEDED"
                claimed_success = False
                provisional_terminal = fsm.transition(
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "cost_usd_used": budget.cost_usd_used},
                )
                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                break

            # Step 5: Decision action routing
            if decision.action == "CLARIFICATION_REQUIRED":
                diagnostic_code = decision.diagnostic_code or "CLARIFICATION_REQUIRED"
                clarification_questions = list(decision.clarification_questions)
                claimed_success = False
                provisional_terminal = fsm.transition(
                    RuntimeState.FAILED,
                    {
                        "diagnostic_code": diagnostic_code,
                        "clarification_questions_count": len(clarification_questions),
                    },
                )
                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                break

            if decision.action == "ABORT":
                diagnostic_code = decision.diagnostic_code or "AGENT_ABORTED"
                claimed_success = False
                provisional_terminal = fsm.transition(
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "rationale": decision.rationale},
                )
                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                break

            if decision.action == "PLAN":
                # Explicit bounded planning step: stays in current state (no FSM expansion)
                assert fsm.current_state is not None
                _persist(
                    fsm.current_state,
                    budget,
                    fsm.history,
                    {
                        "plan_steps": list(decision.plan_steps),
                        "plan_revision_id": decision.plan_revision_id,
                    },
                )
                continue

            if decision.action == "RETRIEVE_EVIDENCE":
                ev_record, ev_err = validate_and_execute_retrieve_evidence(
                    decision=decision,
                    adapter=self.adapter,
                    task=task,
                    budget_controller=budget,
                    context_manager=self.context_manager,
                    security_policy=self.security_policy,
                )
                if ev_err is not None or ev_record is None:
                    diagnostic_code = ev_err or "RETRIEVE_EVIDENCE_DENIED"
                    claimed_success = False
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {"diagnostic_code": diagnostic_code},
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break

                red_ev, ev_sha, ev_trunc = _prepare_m7_tool_output(
                    ev_record["payload"], self.state_store.explicit_secrets
                )
                self.state_store.append_trace(
                    "evidence_retrieval",
                    {
                        "step": budget.steps_used,
                        "task_id": ev_record["task_id"],
                        "evidence_id": ev_record["evidence_id"],
                        "operation": ev_record["operation"],
                        "returned_bytes": ev_record["returned_bytes"],
                        "effective_hard_cap_bytes": ev_record["effective_hard_cap_bytes"],
                        "slice_sha256": ev_sha,
                        "output_truncated": ev_trunc,
                        "non_m_reg": True,
                        "trust_level": "UNTRUSTED_TOOL_DATA",
                        "executable_as_instruction": False,
                    },
                )
                observations.append(
                    {
                        "step": budget.steps_used,
                        "kind": "evidence_retrieval",
                        "non_m_reg": True,
                        "trust_level": "UNTRUSTED_TOOL_DATA",
                        "executable_as_instruction": False,
                        "evidence_id": ev_record["evidence_id"],
                        "operation": ev_record["operation"],
                        "output": red_ev,
                    }
                )
                if fsm.current_state == RuntimeState.EXECUTING:
                    fsm.transition(
                        RuntimeState.EXECUTING,
                        {"step": budget.steps_used, "gated_retrieve_evidence": True},
                    )
                assert fsm.current_state is not None
                _persist(fsm.current_state, budget, fsm.history)
                continue

            if decision.action == "FINISH":
                if budget.remaining_sec() <= 0.0:
                    diagnostic_code = "TIMEOUT_EXCEEDED"
                    claimed_success = False
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {"diagnostic_code": diagnostic_code, "error": "Wall-clock timeout exceeded before FINISH"},
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break
                if fsm.current_state == RuntimeState.RECOVERING:
                    # Honor exact 22-edge FSM: RECOVERING -> EXECUTING -> VERIFYING
                    fsm.transition(RuntimeState.EXECUTING, {"reason": "recovery_concluded_before_finish"})
                claimed_success = bool(decision.claimed_success)
                structured_output = decision.structured_output
                fsm.transition(RuntimeState.VERIFYING, {"claimed_success": claimed_success})
                _persist(RuntimeState.VERIFYING, budget, fsm.history)
                provisional_terminal = RuntimeState.SUCCEEDED if claimed_success else RuntimeState.FAILED
                break

            # Step 6: Retry budget hard interception & tool_call_intent trace
            if decision.action == "TOOL_CALL" and decision.tool_call is not None:
                try:
                    is_retry_call = budget.consume_retry_if_pending()
                except Exception as exc:
                    bcode = _extract_budget_error_code(exc) or "MAX_RETRIES_EXCEEDED"
                    diagnostic_code = bcode
                    claimed_success = False
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {
                            "diagnostic_code": diagnostic_code,
                            "retries_used": budget.retries_used,
                            "max_retries": budget.max_retries,
                            "error": str(exc),
                        },
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break

                if fsm.current_state != RuntimeState.EXECUTING:
                    fsm.transition(
                        RuntimeState.EXECUTING,
                        {
                            "step": budget.steps_used,
                            "is_retry": is_retry_call,
                            "retries_used": budget.retries_used,
                        },
                    )
                    _persist(RuntimeState.EXECUTING, budget, fsm.history)

                call = decision.tool_call
                call_args_sha = (
                    _canonical_sha256(call.arguments)
                    if isinstance(call.arguments, dict)
                    else _canonical_sha256({"raw": repr(call.arguments)})
                )
                redacted_args = _redact_value(call.arguments, self.state_store.explicit_secrets)
                self.state_store.append_trace(
                    "tool_call_intent",
                    {
                        "step": budget.steps_used,
                        "call_id": call.call_id,
                        "tool_name": call.tool_name,
                        "arguments": redacted_args,
                        "canonical_args_sha256": call_args_sha,
                        "is_retry": is_retry_call,
                        "retry_index": budget.retries_used if is_retry_call else 0,
                    },
                )

                # Step 7: ToolGateway dispatch & optional R2 approval flow
                try:
                    outcome = self._dispatch_gateway(call, task.category, cancel_token)
                except Exception as exc:
                    if _is_simulated_crash(exc):
                        _persist(RuntimeState.EXECUTING, budget, fsm.history)
                        raise
                    bcode = _extract_budget_error_code(exc)
                    diagnostic_code = bcode or "GATEWAY_RUNTIME_ERROR"
                    claimed_success = False
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {"diagnostic_code": diagnostic_code, "error": str(exc)},
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break

                if outcome.status == "APPROVAL_REQUIRED":
                    req = outcome.approval_request or {}
                    fsm.transition(
                        RuntimeState.WAITING_APPROVAL,
                        {
                            "call_id": req.get("call_id", call.call_id),
                            "canonical_args_sha256": req.get("canonical_args_sha256", call_args_sha),
                            "affected_files": req.get("affected_files"),
                        },
                    )
                    _persist(RuntimeState.WAITING_APPROVAL, budget, fsm.history)
                    pre_approval_checked = True

                    if cancel_token is not None and cancel_token.is_cancelled():
                        diagnostic_code = cancel_token.reason() or "USER_CANCELLED"
                        self._record_denied_approval_outcome(
                            step=budget.steps_used,
                            call=call,
                            call_args_sha=call_args_sha,
                            diagnostic_code=diagnostic_code,
                            duration_ms=outcome.duration_ms,
                        )
                        provisional_terminal = fsm.transition(RuntimeState.CANCELLED, {"reason": diagnostic_code})
                        _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                        break

                    try:
                        resp = (
                            self.approval_handler(req, getattr(self.gateway, "approval_authority", None))
                            if self.approval_handler is not None
                            else {"decision": "DENY", "reason": "NO_APPROVAL_HANDLER"}
                        )
                    except Exception as exc:
                        if _is_simulated_crash(exc):
                            _persist(RuntimeState.WAITING_APPROVAL, budget, fsm.history)
                            raise
                        diagnostic_code = "APPROVAL_HANDLER_ERROR"
                        claimed_success = False
                        self._record_denied_approval_outcome(
                            step=budget.steps_used,
                            call=call,
                            call_args_sha=call_args_sha,
                            diagnostic_code=diagnostic_code,
                            duration_ms=outcome.duration_ms,
                        )
                        provisional_terminal = fsm.transition(
                            RuntimeState.FAILED,
                            {"diagnostic_code": diagnostic_code, "error": str(exc)},
                        )
                        _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                        break

                    if not isinstance(resp, dict):
                        resp = {"decision": "DENY", "reason": "INVALID_APPROVAL_RESPONSE"}
                    decision_str = str(resp.get("decision", "DENY"))
                    grant_obj = resp.get("grant")

                    public_resp: dict[str, Any] = {
                        "decision": decision_str,
                        "call_id": call.call_id,
                        "canonical_args_sha256": call_args_sha,
                        "reason": resp.get("reason"),
                    }
                    if grant_obj is not None and callable(getattr(grant_obj, "public_audit_view", None)):
                        public_resp.update(_redact_value(grant_obj.public_audit_view(), self.state_store.explicit_secrets))
                    self.state_store.append_trace("approval_response", public_resp)

                    if cancel_token is not None and cancel_token.is_cancelled():
                        diagnostic_code = cancel_token.reason() or "USER_CANCELLED"
                        self._record_denied_approval_outcome(
                            step=budget.steps_used,
                            call=call,
                            call_args_sha=call_args_sha,
                            diagnostic_code=diagnostic_code,
                            duration_ms=outcome.duration_ms,
                        )
                        provisional_terminal = fsm.transition(RuntimeState.CANCELLED, {"reason": diagnostic_code})
                        _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                        break

                    if decision_str == "APPROVE" and grant_obj is not None:
                        try:
                            self.gateway.submit_approval_grant(grant_obj)
                        except Exception as exc:
                            if _is_simulated_crash(exc):
                                _persist(RuntimeState.WAITING_APPROVAL, budget, fsm.history)
                                raise
                            diagnostic_code = "APPROVAL_GRANT_REJECTED"
                            claimed_success = False
                            self._record_denied_approval_outcome(
                                step=budget.steps_used,
                                call=call,
                                call_args_sha=call_args_sha,
                                diagnostic_code=diagnostic_code,
                                duration_ms=outcome.duration_ms,
                            )
                            provisional_terminal = fsm.transition(
                                RuntimeState.FAILED,
                                {"diagnostic_code": diagnostic_code, "error": str(exc)},
                            )
                            _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                            break

                        fsm.transition(
                            RuntimeState.EXECUTING,
                            {"approval_granted": True, "grant_id": getattr(grant_obj, "grant_id", "unknown")},
                        )
                        try:
                            outcome = self._dispatch_gateway(call, task.category, cancel_token)
                        except Exception as exc:
                            if _is_simulated_crash(exc):
                                _persist(RuntimeState.EXECUTING, budget, fsm.history)
                                raise
                            diagnostic_code = _extract_budget_error_code(exc) or "GATEWAY_RUNTIME_ERROR"
                            claimed_success = False
                            provisional_terminal = fsm.transition(
                                RuntimeState.FAILED,
                                {"diagnostic_code": diagnostic_code, "error": str(exc)},
                            )
                            _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                            break
                    elif decision_str == "TIMEOUT":
                        diagnostic_code = str(resp.get("reason") or "APPROVAL_TIMEOUT")
                        claimed_success = False
                        self._record_denied_approval_outcome(
                            step=budget.steps_used,
                            call=call,
                            call_args_sha=call_args_sha,
                            diagnostic_code=diagnostic_code,
                            duration_ms=outcome.duration_ms,
                        )
                        provisional_terminal = fsm.transition(RuntimeState.FAILED, {"reason": diagnostic_code})
                        _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                        break
                    else:
                        diagnostic_code = (
                            "MISSING_APPROVAL_GRANT"
                            if decision_str == "APPROVE" and grant_obj is None
                            else str(resp.get("reason") or "APPROVAL_DENIED")
                        )
                        claimed_success = False
                        self._record_denied_approval_outcome(
                            step=budget.steps_used,
                            call=call,
                            call_args_sha=call_args_sha,
                            diagnostic_code=diagnostic_code,
                            duration_ms=outcome.duration_ms,
                        )
                        provisional_terminal = fsm.transition(RuntimeState.CANCELLED, {"reason": diagnostic_code})
                        _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                        break

                # Step 8: M7 redacted tool_outcome trace, observations, optional context ingest & checkpoint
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
                observations.append(
                    {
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
                )
                ingest_fn = getattr(self.context_manager, "ingest_tool_outcome", None)
                if callable(ingest_fn):
                    try:
                        ingest_fn(
                            step=budget.steps_used,
                            call=call,
                            canonical_args_sha256=call_args_sha,
                            outcome=outcome,
                        )
                    except Exception as exc:
                        if _is_simulated_crash(exc):
                            _persist(RuntimeState.EXECUTING, budget, fsm.history)
                            raise
                        diagnostic_code = (
                            str(getattr(exc, "code", "PINNED_BUDGET_OVERFLOW"))
                            if _is_pinned_budget_overflow_error(exc)
                            else "CONTEXT_INGEST_ERROR"
                        )
                        claimed_success = False
                        provisional_terminal = fsm.transition(
                            RuntimeState.FAILED,
                            {"diagnostic_code": diagnostic_code, "error": str(exc)},
                        )
                        _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                        break

                if outcome.status == "ERROR":
                    budget.record_tool_error()
                    fsm.transition(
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
                    fsm.transition(
                        RuntimeState.EXECUTING,
                        {"step": budget.steps_used, "outcome_status": outcome.status},
                    )
                elif outcome.error_code in _FATAL_TOOL_ERROR_CODES:
                    diagnostic_code = outcome.error_code
                    claimed_success = False
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {"diagnostic_code": diagnostic_code},
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break
                else:
                    # Non-fatal DENIED stays in EXECUTING via explicit allowed self-edge
                    fsm.transition(
                        RuntimeState.EXECUTING,
                        {"step": budget.steps_used, "outcome_status": outcome.status},
                    )

                assert fsm.current_state is not None
                _persist(fsm.current_state, budget, fsm.history)
                continue

            # Unrecognized or malformed action -> fail closed
            diagnostic_code = f"INVALID_MODEL_ACTION:{decision.action}"
            claimed_success = False
            provisional_terminal = fsm.transition(RuntimeState.FAILED, {"reason": diagnostic_code})
            _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
            break

        assert provisional_terminal is not None
        return self._finalize(
            task=task,
            budget=budget,
            fsm=fsm,
            provisional_terminal=provisional_terminal,
            claimed_success=claimed_success,
            structured_output=structured_output,
            clarification_questions=clarification_questions,
            diagnostic_code=diagnostic_code,
            observations=observations,
            pre_approval_checked=pre_approval_checked,
        )

    def _record_denied_approval_outcome(
        self,
        *,
        step: int,
        call: ToolCall,
        call_args_sha: str,
        diagnostic_code: str,
        duration_ms: float,
    ) -> None:
        red_out, out_sha, out_trunc = _prepare_m7_tool_output(
            {"denied_reason": diagnostic_code}, self.state_store.explicit_secrets
        )
        self.state_store.append_trace(
            "tool_outcome",
            {
                "step": step,
                "call_id": call.call_id,
                "tool_name": call.tool_name,
                "canonical_args_sha256": call_args_sha,
                "status": "DENIED",
                "error_code": diagnostic_code,
                "redacted_output": red_out,
                "output_sha256": out_sha,
                "output_truncated": out_trunc,
                "side_effect_id": call.side_effect_id,
                "duration_ms": duration_ms,
            },
        )

    def _write_initial_metadata(self, task: TaskSpec, started_epoch: float) -> None:
        self.state_store.append_trace(
            "run_metadata",
            {
                "task_id": task.task_id,
                "task_spec_sha256": _compute_task_spec_sha256(task),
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
        budget: BudgetControllerProtocol,
        fsm: RuntimeStateMachine,
        provisional_terminal: RuntimeState,
        claimed_success: bool,
        structured_output: Any,
        clarification_questions: list[dict[str, str]],
        diagnostic_code: str | None,
        observations: list[dict[str, Any]],
        pre_approval_checked: bool,
    ) -> TaskExecutionResult:
        trace_before_ver = self.state_store.read_trace()
        if self.audit_verifier is not None:
            acct = self.audit_verifier.reconstruct_tool_call_accounting(trace_before_ver, task.category)
        else:
            acct = _fallback_tool_call_accounting(trace_before_ver, task.category)

        gateway_writes = int(getattr(self.gateway, "write_tool_calls", 0))
        durable_writes = max(gateway_writes, int(acct.get("mutating_allowed_calls", 0)))
        persisted_audits = [e["data"] for e in trace_before_ver if e.get("event_type") == "tool_audit"]

        run_context = {
            "terminal_state": provisional_terminal.value,
            "claimed_success": claimed_success,
            "structured_output": structured_output,
            "clarification_questions": clarification_questions,
            "diagnostic_code": diagnostic_code,
            "state_history": list(fsm.history),
            "observations": observations,
            "audit_events": persisted_audits if persisted_audits else list(getattr(self.gateway, "audit_events", [])),
            "write_tool_calls": durable_writes,
            "steps_executed": budget.steps_used,
            "pre_approval_checked": pre_approval_checked,
            "checkpoint": self.state_store.load_checkpoint(),
            "trace_events": trace_before_ver,
        }
        report = self.evaluator_fn(task, run_context)
        if not isinstance(report, VerificationReport):
            raise RuntimeContractError(
                f"evaluator_fn must return VerificationReport, got {type(report).__name__}"
            )

        # Mandatory independent verification gate on VERIFYING (FSR = 0%)
        if fsm.current_state == RuntimeState.VERIFYING:
            if claimed_success and report.verdict == VerifierVerdict.PASS:
                terminal_state = fsm.transition(RuntimeState.SUCCEEDED, {"verifier": report.verdict.value})
            else:
                terminal_state = fsm.transition(
                    RuntimeState.FAILED,
                    {
                        "verifier": report.verdict.value,
                        "false_success_detected": bool(claimed_success and report.verdict != VerifierVerdict.PASS),
                    },
                )
        else:
            terminal_state = provisional_terminal

        assert terminal_state in {RuntimeState.SUCCEEDED, RuntimeState.FAILED, RuntimeState.CANCELLED}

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

        duration_sec = float(budget.elapsed_sec())
        self.state_store.save_checkpoint(
            {
                "task_id": task.task_id,
                "state": terminal_state.value,
                "state_history": list(fsm.history),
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
            or budget.tokens_used > task.budget.max_tokens
            or budget.cost_usd_used > L2_HARD_MAX_COST_USD + 1e-9
            or budget.cost_usd_used > task.budget.max_cost_usd + 1e-9
            or duration_sec > float(L2_HARD_MAX_TIMEOUT_SEC)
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

        wal_path_attr = getattr(self.state_store, "wal_path", None)
        wal_file = wal_path_attr if (wal_path_attr is not None and wal_path_attr.is_file()) else None
        result = TaskExecutionResult(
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
            regular_tool_calls_total=int(acct.get("regular_tool_calls_completed", 0)),
            regular_tool_calls_valid=int(acct.get("regular_tool_calls_valid", 0)),
            regular_tool_call_intents=int(acct.get("regular_tool_call_intents", 0)),
            regular_tool_calls_interrupted=int(acct.get("regular_tool_calls_interrupted", 0)),
            tool_call_accounting=dict(acct),
            requires_tool_calls=task.requires_tool_calls,
            trace_complete=False,
            state_history=list(fsm.history),
            checkpoint_path=str(self.state_store.checkpoint_path),
            trace_path=str(self.state_store.trace_path),
            wal_path=str(wal_file) if wal_file is not None else None,
            verification_details={
                "checks_passed": list(report.checks_passed),
                "checks_failed": list(report.checks_failed),
                "audit_verifier_attached": self.audit_verifier is not None,
                **report.details,
            },
        )

        if self.audit_verifier is not None:
            tecr = self.audit_verifier.verify_trace_evidence_chain(
                task=task,
                result=result,
                trace_path=self.state_store.trace_path,
                checkpoint_path=self.state_store.checkpoint_path,
                wal_path=wal_file,
            )
            result.trace_complete = bool(tecr.passed)
            result.verification_details["tecr_checks_passed"] = list(getattr(tecr, "checks_passed", []))
            result.verification_details["tecr_checks_failed"] = list(getattr(tecr, "checks_failed", []))
        else:
            # Minimal structural check only; explicitly NOT an A05 independent TECR audit
            final_trace = self.state_store.read_trace()
            etypes = {e.get("event_type") for e in final_trace}
            required_structural = {"run_metadata", "state_transition", "verification_result", "final_summary"}
            result.trace_complete = required_structural.issubset(etypes)
            result.verification_details["structural_trace_only_no_a05_audit"] = True
        return result


__all__ = ["AgentRuntime"]
