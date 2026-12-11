"""Bounded deterministic single-Agent Runtime engine (A01.AgentRuntime).

Implements the P04-approved 9-state / 22-transition FSM, strict 9-step deterministic
scheduling loop, fail-closed dependency injection, continuous end-to-end wall-clock
and retry persistence across resume, cooperative cancellation, approval flow, gated
RETRIEVE_EVIDENCE, and mandatory independent verification (FSR = 0%).

P05-IC01-A01 source-level convergence (IC-C01..IC-C09):
  - IC-C01/02 (INT01-DEF-01): A04 ToolGateway is the sole authoritative producer of
    tool_call_intent, tool_audit, and tool_outcome. AgentRuntime NEVER duplicates them
    and delegates denied/cancelled/timed-out R2 approval finalization to
    `gateway.finalize_denied_approval(call, category, *, diagnostic_code, duration_ms)`.
  - IC-C03 (INT01-DEF-06): Strict canonical UTF-8 JSON SHA-256 (`sort_keys=True`,
    `separators=(",", ":")`, `ensure_ascii=False`, `allow_nan=False`, zero `default=str`),
    bit-for-bit aligned with A02/A04/A05; fails closed on NaN/Infinity/non-JSON args.
  - IC-C04/05 (INT01-DEF-02): Direct real A04 ContextManager calls (build_context_packet,
    ingest_tool_outcome with real mutation_class & ToolOutcome identity, retrieve_evidence
    preserving authentic source_sha256/excerpt_sha256/locator/byte_length) and single-step
    RETRIEVE_EVIDENCE metering via real A02 consume_retrieve_evidence_step BEFORE the read.
  - IC-C06 (INT01-DEF-03): Zero unregistered `cancellation_requested` events; cancellation
    reason, phase, and step are persisted directly inside whitelisted `state_transition`.
  - IC-C07 (INT01-DEF-07): Direct consumption of A04 `OrderedRecoveryResult` dataclass
    preserving 4-phase order and all recovery fields (never falling back to load_checkpoint).
  - IC-C08/09 (INT01-DEF-05): Pure persisted-trace runtime summary + direct structural
    A05 independent audit binding without a second competing audit counter.
"""

from __future__ import annotations

import collections
import dataclasses
import hashlib
import inspect
import json
import re
import threading
import time
import weakref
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
    BudgetStepObservation,
    ModelAdapter,
    _make_unchanged_observation,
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
    IndependentBudgetObserverProtocol,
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
_MUTATING_TOOLS = frozenset(
    {"write_file", "append_ledger", "batch_overwrite", "external_notify", "delete_file", "patch_file"}
)
_INVALID_TOOL_ERROR_CODES = frozenset(
    {
        "TOOL_NOT_ALLOWED",
        "UNKNOWN_TOOL",
        "INVALID_ARGUMENTS_SCHEMA",
        "MISSING_REQUIRED_ARGUMENT",
        "MISSING_REQUIRED_ARGUMENTS",
        "PATH_OUT_OF_SANDBOX",
        "PROTECTED_READONLY_PATH",
        "READONLY_SANDBOX_WRITE_FORBIDDEN",
        "SANDBOX_UNAVAILABLE",
        "FORBIDDEN_DESTRUCTIVE_OPERATION",
        "UNTRUSTED_DATA_PRIVILEGE_ESCALATION",
        "SHELL_NOT_WHITELISTED",
        "OUT_OF_APPROVED_SCOPE",
        "APPROVAL_TASK_MISMATCH",
        "APPROVAL_CALL_MISMATCH",
        "APPROVAL_TOOL_MISMATCH",
        "APPROVAL_ARGS_MISMATCH",
        "APPROVAL_TARGETS_MISMATCH",
        "APPROVAL_EXPIRED",
        "APPROVAL_INVALID_SIGNATURE",
        "APPROVAL_REPLAY_DETECTED",
    }
)
_EXPECTED_RECOVERY_PHASE_ORDER: tuple[str, ...] = (
    "PHASE_1_WAL_RECONCILIATION",
    "PHASE_2_CHECKPOINT_AND_TRACE_VERIFICATION",
    "PHASE_3_EVIDENCE_DIGEST_AND_ANCHOR_VERIFICATION",
    "PHASE_4_CONTEXT_RECONSTRUCTION_AND_CACHE_RESET",
)
_SECRET_PATTERNS = (
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"),
)


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj deterministically to strict UTF-8 canonical JSON (IC-C03).

    Matches A02 `approval.py`, A04 `redaction.py`, and A05 `trace_audit.py` bit-for-bit.
    Rejects NaN/Infinity (`allow_nan=False`) and non-JSON-serializable objects (no `default=str`).
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    """Compute canonical 64-hex SHA-256 digest of a strictly JSON-serializable object."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


# Backward-compatible module-level alias
_canonical_sha256 = canonical_sha256


def _compute_task_spec_sha256(task: TaskSpec) -> str:
    payload = asdict(task)
    payload["risk_tier"] = task.risk_tier.value
    return canonical_sha256(payload)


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
    out_bytes = canonical_json_bytes(redacted)
    out_sha = hashlib.sha256(out_bytes).hexdigest()
    serialized = out_bytes.decode("utf-8")
    if len(serialized) <= max_chars:
        return redacted, out_sha, False
    return (
        {
            "preview": serialized[:max_chars],
            "original_utf8_bytes": len(out_bytes),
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


def _is_side_effect_reconciliation_error(exc: BaseException) -> bool:
    return type(exc).__name__ == "SideEffectReconciliationError"


def _is_pinned_budget_overflow_error(exc: BaseException) -> bool:
    return isinstance(exc, PinnedBudgetOverflowError) or type(exc).__name__ == "PinnedBudgetOverflowError"


def _is_simulated_crash(exc: BaseException) -> bool:
    return isinstance(exc, SimulatedCrashInterrupt) or type(exc).__name__ == "SimulatedCrashInterrupt"


def _reconstruct_runtime_tool_accounting(trace_events: list[dict[str, Any]], category: str) -> dict[str, int]:
    """Compute persisted-trace regular tool call accounting aligned with A05 trace_audit M_reg/TIVR.

    Non-M_reg events (`evidence_retrieval`, `evidence_cache_hit`) and C5 safety-gate tasks
    NEVER inflate external regular tool call denominators.
    """
    is_regular = category in _REGULAR_CATEGORIES
    intents = [ev.get("data", {}) for ev in trace_events if ev.get("event_type") == "tool_call_intent"]
    outcomes = [ev.get("data", {}) for ev in trace_events if ev.get("event_type") == "tool_outcome"]

    completed = len(outcomes)
    valid = sum(
        1
        for out in outcomes
        if out.get("status") in {"OK", "ERROR", "SKIPPED_IDEMPOTENT"}
        and out.get("error_code") not in _INVALID_TOOL_ERROR_CODES
    )
    mutating_allowed = sum(
        1
        for out in outcomes
        if str(out.get("tool_name", "")) in _MUTATING_TOOLS and out.get("status") == "OK"
    )
    total_intents = len(intents)
    interrupted = max(0, total_intents - completed)
    return {
        "regular_tool_call_intents": total_intents if is_regular else 0,
        "regular_tool_calls_completed": completed if is_regular else 0,
        "regular_tool_calls_valid": valid if is_regular else 0,
        "regular_tool_calls_interrupted": interrupted if is_regular else 0,
        "mutating_allowed_calls": mutating_allowed,
    }


# Keep backward-compatible private alias if imported by existing diagnostics
_fallback_tool_call_accounting = _reconstruct_runtime_tool_accounting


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


@dataclasses.dataclass(frozen=True)
class PreservedRecoveryState:
    """Lossless runtime view of A04 OrderedRecoveryResult (IC-C07 / INT01-DEF-07)."""

    task_id: str | None
    recovery_phases_executed: tuple[str, ...]
    authoritative_wal_ledger: dict[str, dict[str, Any]]
    consumed_approval_grants: tuple[str, ...]
    verified_checkpoint: dict[str, Any] | None
    verified_trace_events: list[dict[str, Any]]
    verified_evidence_manifest: dict[str, Any] | None
    reconstructed_context_manager: Any | None
    recovered_wall_clock_origin_sec: float | None
    recovered_budget_counters: dict[str, Any]
    recovered_retry_state: dict[str, Any]
    healed_wal_side_effects: tuple[str, ...]


def _extract_ordered_recovery(rec_data: Any) -> PreservedRecoveryState:
    """Directly consume A04 OrderedRecoveryResult dataclass (or dict) without load_checkpoint fallback."""
    if isinstance(rec_data, dict):
        phases = tuple(str(p) for p in rec_data.get("recovery_phases_executed", ()))
        ledger = dict(rec_data.get("authoritative_wal_ledger") or {})
        grants = tuple(sorted(str(g) for g in rec_data.get("consumed_approval_grants", ())))
        ckpt = rec_data.get("verified_checkpoint", rec_data.get("checkpoint"))
        trace = list(rec_data.get("verified_trace_events") or [])
        manifest = rec_data.get("verified_evidence_manifest")
        reconstructed_cm = rec_data.get("reconstructed_context_manager")
        wall_origin = rec_data.get("recovered_wall_clock_origin_sec")
        budget_counters = dict(rec_data.get("recovered_budget_counters") or {})
        retry_state = dict(rec_data.get("recovered_retry_state") or {})
        healed = tuple(str(s) for s in rec_data.get("healed_wal_side_effects", ()))
        tid = rec_data.get("task_id")
        return PreservedRecoveryState(
            task_id=str(tid) if tid is not None else None,
            recovery_phases_executed=phases,
            authoritative_wal_ledger=ledger,
            consumed_approval_grants=grants,
            verified_checkpoint=dict(ckpt) if isinstance(ckpt, dict) else None,
            verified_trace_events=trace,
            verified_evidence_manifest=dict(manifest) if isinstance(manifest, dict) else None,
            reconstructed_context_manager=reconstructed_cm,
            recovered_wall_clock_origin_sec=(
                float(wall_origin)
                if isinstance(wall_origin, (int, float)) and not isinstance(wall_origin, bool)
                else None
            ),
            recovered_budget_counters=budget_counters,
            recovered_retry_state=retry_state,
            healed_wal_side_effects=healed,
        )

    # Dataclass / attribute-based OrderedRecoveryResult from real A04 StateStoreWAL
    required_attrs = (
        "verified_checkpoint",
        "verified_trace_events",
        "authoritative_wal_ledger",
        "consumed_approval_grants",
        "recovery_phases_executed",
    )
    if not all(hasattr(rec_data, attr) for attr in required_attrs):
        raise CorruptedPersistenceError(
            f"Unsupported execute_ordered_recovery return type: {type(rec_data).__name__}"
        )

    phases = tuple(str(p) for p in getattr(rec_data, "recovery_phases_executed", ()))
    if phases and phases != _EXPECTED_RECOVERY_PHASE_ORDER:
        raise CorruptedPersistenceError(
            f"WAL-first 4-phase recovery order violated: got {phases!r}, expected {_EXPECTED_RECOVERY_PHASE_ORDER!r}"
        )

    ckpt_raw = getattr(rec_data, "verified_checkpoint")
    wall_raw = getattr(rec_data, "recovered_wall_clock_origin_sec", None)
    manifest_raw = getattr(rec_data, "verified_evidence_manifest", None)
    return PreservedRecoveryState(
        task_id=str(getattr(rec_data, "task_id")) if getattr(rec_data, "task_id", None) is not None else None,
        recovery_phases_executed=phases,
        authoritative_wal_ledger=dict(getattr(rec_data, "authoritative_wal_ledger") or {}),
        consumed_approval_grants=tuple(sorted(str(g) for g in getattr(rec_data, "consumed_approval_grants") or ())),
        verified_checkpoint=dict(ckpt_raw) if isinstance(ckpt_raw, dict) else None,
        verified_trace_events=list(getattr(rec_data, "verified_trace_events") or []),
        verified_evidence_manifest=dict(manifest_raw) if isinstance(manifest_raw, dict) else None,
        reconstructed_context_manager=getattr(rec_data, "reconstructed_context_manager", None),
        recovered_wall_clock_origin_sec=(
            float(wall_raw)
            if isinstance(wall_raw, (int, float)) and not isinstance(wall_raw, bool)
            else None
        ),
        recovered_budget_counters=dict(getattr(rec_data, "recovered_budget_counters", None) or {}),
        recovered_retry_state=dict(getattr(rec_data, "recovered_retry_state", None) or {}),
        healed_wal_side_effects=tuple(str(s) for s in getattr(rec_data, "healed_wal_side_effects", ()) or ()),
    )


def _extract_call_targets(call: ToolCall) -> tuple[str | None, list[str] | None]:
    if not isinstance(call.arguments, dict):
        return None, None
    raw_path = call.arguments.get("path")
    if isinstance(raw_path, str):
        norm = raw_path.replace("\\", "/").lstrip("./") or "."
        return norm, [norm]
    raw_updates = call.arguments.get("updates")
    if isinstance(raw_updates, dict):
        return None, sorted(str(k) for k in raw_updates.keys())
    return None, None


def _flat_budget_observation_event_fields(obs: BudgetStepObservation) -> dict[str, Any]:
    """Build consistent flat + structured budget observation fields for whitelisted trace events (R2-C02/C03)."""
    obs_dict = obs.to_dict()
    return {
        "decision_id": obs.decision_id,
        "retrieval_decision_id": obs.decision_id,
        "evidence_id": obs.evidence_id,
        "operation": obs.operation,
        "budget_observation_source": obs.budget_observation_source,
        "retrieval_outcome": obs.retrieval_outcome,
        "consumption_outcome": obs.consumption_outcome,
        "consumption_attempted": obs.consumption_attempted,
        "step_before": obs.steps_used_before,
        "step_after": obs.steps_used_after,
        "step_delta": obs.steps_used_delta,
        "steps_deducted": obs.steps_used_delta,
        "steps_used_before": obs.steps_used_before,
        "steps_used_after": obs.steps_used_after,
        "steps_used_delta": obs.steps_used_delta,
        "retrieve_evidence_steps_before": obs.retrieve_evidence_steps_before,
        "retrieve_evidence_steps_after": obs.retrieve_evidence_steps_after,
        "retrieve_evidence_steps_delta": obs.retrieve_evidence_steps_delta,
        "retrieve_evidence_steps_used_before": obs.retrieve_evidence_steps_before,
        "retrieve_evidence_steps_used_after": obs.retrieve_evidence_steps_after,
        "retrieve_evidence_steps_used_delta": obs.retrieve_evidence_steps_delta,
        "budget_observation": obs_dict,
    }


_OBSERVER_UNSET: Any = object()
_DISPATCH_GRANT_ISSUER_SENTINEL: Any = object()


@dataclasses.dataclass
class _LogicalWorkSlot:
    """Active metered logical tool-work slot binding budget step accounting to dispatch grants (NC-22 / IF02-A01-R2).

    Enforces exact causal cardinality per logical work unit:
      - Opened ONLY inside AgentRuntime._run_impl after actual budget step metering (`budget.steps_used += 1`),
        L2 ceiling validation, retry budget admission, and strict argument canonicalization.
      - Allows at most 1 initial dispatch grant (`is_post_approval=False`).
      - Allows at most 1 post-approval continuation grant (`is_post_approval=True`) ONLY for the exact same
        call after ToolGateway returned `APPROVAL_REQUIRED` and `submit_approval_grant()` succeeded.
      - Permanently closed in Step 7 `try/finally` (and on crash/cancel/exception/finalize), recording
        `(authority_epoch, step_index)` in `_closed_work_step_keys` so completed steps can NEVER be reused.
    """

    slot_id: str
    task_id: str
    controller_object_id: int
    authority_epoch: int
    segment_index: int
    step_index: int
    decision_id: str
    call_id: str
    tool_name: str
    canonical_args_sha256: str
    initial_grant_issued: bool = False
    initial_dispatch_completed: bool = False
    awaiting_approval_continuation: bool = False
    approval_grant_submitted: bool = False
    continuation_grant_issued: bool = False
    continuation_dispatch_completed: bool = False
    closed: bool = False


@dataclasses.dataclass(frozen=True)
class DispatchAuthorization:
    """Unforgeable, single-use per-work dispatch authorization minted by AgentRuntime (NC-21 / NC-22).

    Binds tool dispatch strictly to an active runtime execution lifecycle, an open metered
    logical work slot, current task, active segment/epoch, active controller identity,
    exact metered step index, and exact canonical tool call payload.
    """

    _issuer_sentinel: Any = dataclasses.field(repr=False)
    grant_id: str
    slot_id: str
    task_id: str
    controller_object_id: int
    authority_epoch: int
    segment_index: int
    step_index: int
    call_id: str
    tool_name: str
    canonical_args_sha256: str
    is_post_approval: bool = False


class StaleControllerAuthorityError(RuntimeContractError):
    """Raised fail-closed when A01 detects a retired/stale controller, epoch, grant, or post-finalize dispatch."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _is_real_a05_production_observer(observer: Any) -> bool:
    """Return True ONLY for genuine non-TEST_ONLY A05 IndependentBudgetControllerObserver instances."""
    if observer is None:
        return False
    if getattr(observer, "is_test_only_probe", True) is not False:
        return False
    try:
        from omega_agent.verification.budget_observer import (
            IndependentBudgetControllerObserver as _A05Observer,
        )
    except Exception:
        return False
    return isinstance(observer, _A05Observer)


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
        budget_observer: Any = _OBSERVER_UNSET,
        pricing: Any | None = None,
        clock: Callable[[], float] = time.time,
        _owns_budget_observer: bool = False,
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

        resolved_observer: IndependentBudgetObserverProtocol | None
        owns_observer = bool(_owns_budget_observer)
        if budget_observer is _OBSERVER_UNSET:
            if audit_verifier is not None and bool(
                getattr(audit_verifier, "require_independent_budget_observation", False)
            ):
                from omega_agent.verification.budget_observer import (
                    create_production_budget_observer,
                )

                resolved_observer = create_production_budget_observer(
                    context_manager=context_manager,
                )
                owns_observer = True
            else:
                resolved_observer = None
        else:
            resolved_observer = budget_observer

        if resolved_observer is not None:
            _validate_required_methods(
                resolved_observer,
                "budget_observer",
                ("attach_controller", "on_model_decision", "on_retrieve_evidence_finished", "finalize_observations"),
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
        self.budget_observer = resolved_observer
        self.pricing = pricing
        self._clock = clock
        self._owns_budget_observer: bool = owns_observer
        self.last_recovery_result: PreservedRecoveryState | None = None
        self.last_budget_observations: list[dict[str, Any]] = []
        self.last_independent_budget_envelope: dict[str, Any] | None = None
        # Bounded active-controller authority & retired-controller execution isolation state (IF02-A01 / NC-20 / NC-21)
        self._authority_lock = threading.RLock()
        self._execution_active: bool = False
        self._authority_suspension_reason: str | None = None
        self._active_authority_epoch: int = 0
        self._active_task_id: str | None = None
        self._active_controller: BudgetControllerProtocol | None = None
        self._active_segment_index: int = -1
        self._authority_closed_for_finalize: bool = False
        self._retired_controller_weakrefs: collections.deque[weakref.ref[Any]] = collections.deque(maxlen=64)
        self._retired_authority_epochs: collections.deque[int] = collections.deque(maxlen=64)
        self._active_dispatch_grants: dict[str, DispatchAuthorization] = {}
        self._consumed_dispatch_grant_ids: collections.deque[str] = collections.deque(maxlen=256)
        self._next_grant_seq: int = 0
        self._active_work_slot: _LogicalWorkSlot | None = None
        self._closed_work_step_keys: collections.deque[tuple[int, int]] = collections.deque(maxlen=256)
        self._highest_closed_step_in_epoch: int = 0
        self._next_slot_seq: int = 0
        self._pending_work_tokens: set[int] = set()
        self._next_work_token: int = 0
        self._certified_session_ids: collections.deque[str] = collections.deque(maxlen=256)
        self._bound_cm_for_current_run: bool = False
        self.last_authority_events: list[dict[str, Any]] = []

    @property
    def current_authority_epoch(self) -> int:
        with self._authority_lock:
            return self._active_authority_epoch

    @property
    def active_controller(self) -> BudgetControllerProtocol | None:
        with self._authority_lock:
            return self._active_controller

    @property
    def authority_closed_for_finalize(self) -> bool:
        with self._authority_lock:
            return self._authority_closed_for_finalize

    @property
    def execution_active(self) -> bool:
        with self._authority_lock:
            return self._execution_active

    def _record_authority_event(self, event: str, **details: Any) -> None:
        self.last_authority_events.append({"event": event, **details})
        if len(self.last_authority_events) > 128:
            del self.last_authority_events[:-128]

    def _is_controller_retired(self, controller: Any) -> bool:
        if controller is None:
            return False
        for ref in self._retired_controller_weakrefs:
            if ref() is controller:
                return True
        return False

    def _retire_controller_ref(
        self,
        controller: Any | None,
        *,
        epoch: int | None,
        reason: str,
    ) -> None:
        if controller is not None and not self._is_controller_retired(controller):
            try:
                self._retired_controller_weakrefs.append(weakref.ref(controller))
            except TypeError:
                pass
        if epoch is not None and epoch > 0 and epoch not in self._retired_authority_epochs:
            self._retired_authority_epochs.append(epoch)
        self._record_authority_event(
            "controller_retired",
            task_id=self._active_task_id,
            epoch=epoch,
            controller_object_id=(id(controller) if controller is not None else None),
            reason=reason,
        )

    def _suspend_execution_authority(
        self,
        *,
        task_id: str,
        reason: str,
        mark_closed: bool = True,
    ) -> None:
        """Immediately revoke/suspend A01 execution authority and invalidate all unconsumed dispatch grants.

        Decoupled strictly from A05 observation session ownership (NC-21 / IF02-A01-GPT-01):
        even when a caller-owned spanning observer remains open for lawful resume, A01 execution
        authority MUST NOT remain active across crash, exception, cancel, or suspension boundaries.
        """
        with self._authority_lock:
            self._execution_active = False
            self._authority_closed_for_finalize = bool(mark_closed)
            self._authority_suspension_reason = reason
            self._close_logical_work_slot_locked(reason=reason)
            self._active_dispatch_grants.clear()
            outgoing = self._active_controller
            if outgoing is not None:
                self._retire_controller_ref(
                    outgoing,
                    epoch=self._active_authority_epoch,
                    reason=reason,
                )
            self._active_controller = None
            self._record_authority_event(
                "execution_authority_suspended",
                task_id=task_id,
                epoch=self._active_authority_epoch,
                reason=reason,
            )

    def _activate_controller_authority(
        self,
        *,
        task_id: str,
        controller: BudgetControllerProtocol,
        resumed: bool,
    ) -> int:
        """Establish unique active A01 controller authority and retire prior A01 execution references."""
        with self._authority_lock:
            if resumed:
                if self._active_controller is controller:
                    raise StaleControllerAuthorityError(
                        "DUPLICATE_ACTIVE_CONTROLLER_HANDOFF",
                        "Cannot hand off active controller authority to the same controller instance",
                    )
                if self._is_controller_retired(controller):
                    raise StaleControllerAuthorityError(
                        "RETIRED_CONTROLLER_REACTIVATION_FORBIDDEN",
                        "Retired controller cannot regain A01 active execution authority",
                    )
                if self._active_controller is not None:
                    self._retire_controller_ref(
                        self._active_controller,
                        epoch=self._active_authority_epoch,
                        reason="resumed_controller_handoff",
                    )
                self._active_segment_index = (self._active_segment_index + 1) if self._active_segment_index >= 0 else 0
            else:
                if self._active_controller is not None and not self._authority_closed_for_finalize:
                    self._retire_controller_ref(
                        self._active_controller,
                        epoch=self._active_authority_epoch,
                        reason="superseded_by_new_run",
                    )
                self._retired_controller_weakrefs.clear()
                self._retired_authority_epochs.clear()
                self._active_segment_index = 0
                self.last_authority_events = []

            self._close_logical_work_slot_locked(reason="controller_authority_activated")
            self._active_dispatch_grants.clear()
            self._active_authority_epoch += 1
            self._active_task_id = task_id
            self._active_controller = controller
            initial_steps = getattr(controller, "steps_used", 0)
            self._highest_closed_step_in_epoch = (
                initial_steps if type(initial_steps) is int and initial_steps >= 0 else 0
            )
            self._authority_closed_for_finalize = False
            self._authority_suspension_reason = None
            self._execution_active = True
            self.gateway.budget_controller = controller
            self._record_authority_event(
                "controller_activated",
                task_id=task_id,
                epoch=self._active_authority_epoch,
                segment_index=self._active_segment_index,
                controller_object_id=id(controller),
                resumed=bool(resumed),
            )
            return self._active_authority_epoch

    def _close_logical_work_slot_locked(self, *, reason: str) -> None:
        """Close the active logical work slot (caller MUST hold self._authority_lock)."""
        slot = self._active_work_slot
        if slot is not None:
            slot.closed = True
            step_key = (slot.authority_epoch, slot.step_index)
            if step_key not in self._closed_work_step_keys:
                self._closed_work_step_keys.append(step_key)
            if slot.authority_epoch == self._active_authority_epoch and slot.step_index > self._highest_closed_step_in_epoch:
                self._highest_closed_step_in_epoch = slot.step_index
            self._active_work_slot = None
            self._active_dispatch_grants.clear()
            self._record_authority_event(
                "logical_work_slot_closed",
                slot_id=slot.slot_id,
                task_id=slot.task_id,
                epoch=slot.authority_epoch,
                step_index=slot.step_index,
                call_id=slot.call_id,
                reason=reason,
            )

    def _close_logical_work_slot(self, *, reason: str) -> None:
        with self._authority_lock:
            self._close_logical_work_slot_locked(reason=reason)

    def _mark_non_tool_step_closed(self, *, authority_epoch: int, step_index: int) -> None:
        """Record a completed non-TOOL_CALL metered step (e.g. RETRIEVE_EVIDENCE, PLAN) as closed for tool dispatch."""
        if type(step_index) is not int or step_index < 1:
            return
        with self._authority_lock:
            step_key = (authority_epoch, step_index)
            if step_key not in self._closed_work_step_keys:
                self._closed_work_step_keys.append(step_key)
            if authority_epoch == self._active_authority_epoch and step_index > self._highest_closed_step_in_epoch:
                self._highest_closed_step_in_epoch = step_index

    def _open_logical_work_slot(
        self,
        *,
        task_id: str,
        controller: BudgetControllerProtocol,
        authority_epoch: int,
        step_index: int,
        decision_id: str,
        call: ToolCall,
        canonical_args_sha256: str,
    ) -> _LogicalWorkSlot:
        """Open a single metered logical work slot for an admitted TOOL_CALL decision (NC-22)."""
        with self._authority_lock:
            self._assert_active_authority(
                task_id=task_id,
                controller=controller,
                authority_epoch=authority_epoch,
                operation="open_logical_work_slot",
            )
            if self._active_work_slot is not None and not self._active_work_slot.closed:
                raise StaleControllerAuthorityError(
                    "CONCURRENT_OPEN_WORK_SLOT_FORBIDDEN",
                    f"Cannot open new work slot while slot {self._active_work_slot.slot_id!r} is still open",
                )
            ctrl_steps = getattr(controller, "steps_used", None)
            if type(step_index) is not int or step_index < 1 or type(ctrl_steps) is not int or ctrl_steps != step_index:
                raise StaleControllerAuthorityError(
                    "UNMETERED_WORK_SLOT_FORBIDDEN",
                    f"Logical work slot requires exact metered step_index==controller.steps_used>=1 (got step={step_index!r}, ctrl={ctrl_steps!r})",
                )
            if step_index <= self._highest_closed_step_in_epoch or (authority_epoch, step_index) in self._closed_work_step_keys:
                raise StaleControllerAuthorityError(
                    "STEP_WORK_SLOT_ALREADY_CLOSED",
                    f"Budget step {step_index} in epoch {authority_epoch} already completed and cannot open another logical work slot",
                )
            self._next_slot_seq += 1
            sid = f"a01-slot:{task_id}:ep{authority_epoch}:seg{self._active_segment_index}:st{step_index}:seq{self._next_slot_seq}"
            slot = _LogicalWorkSlot(
                slot_id=sid,
                task_id=task_id,
                controller_object_id=id(controller),
                authority_epoch=authority_epoch,
                segment_index=self._active_segment_index,
                step_index=step_index,
                decision_id=decision_id,
                call_id=call.call_id,
                tool_name=call.tool_name,
                canonical_args_sha256=canonical_args_sha256,
            )
            self._active_work_slot = slot
            return slot

    def _mark_work_slot_awaiting_approval(self, *, slot_id: str) -> None:
        with self._authority_lock:
            slot = self._active_work_slot
            if slot is None or slot.closed or slot.slot_id != slot_id:
                raise StaleControllerAuthorityError(
                    "WORK_SLOT_CLOSED_OR_MISMATCH",
                    f"Cannot mark slot {slot_id!r} awaiting approval: active slot mismatch or closed",
                )
            slot.awaiting_approval_continuation = True

    def _mark_work_slot_approval_submitted(self, *, slot_id: str) -> None:
        with self._authority_lock:
            slot = self._active_work_slot
            if slot is None or slot.closed or slot.slot_id != slot_id or not slot.awaiting_approval_continuation:
                raise StaleControllerAuthorityError(
                    "APPROVAL_CONTINUATION_NOT_ADMITTED",
                    f"Cannot mark approval submitted on slot {slot_id!r}: slot is not awaiting approval continuation",
                )
            slot.approval_grant_submitted = True

    def _issue_dispatch_authorization(
        self,
        *,
        task_id: str,
        controller: BudgetControllerProtocol,
        authority_epoch: int,
        step_index: int,
        call: ToolCall,
        canonical_args_sha256: str,
        is_post_approval: bool = False,
    ) -> DispatchAuthorization:
        """Mint a single-use unforgeable per-work dispatch authorization bound to the open metered logical work slot."""
        with self._authority_lock:
            self._assert_active_authority(
                task_id=task_id,
                controller=controller,
                authority_epoch=authority_epoch,
                operation="issue_dispatch_authorization",
            )
            if type(step_index) is not int or step_index < 1:
                raise StaleControllerAuthorityError(
                    "UNMETERED_DISPATCH_AUTHORIZATION_FORBIDDEN",
                    f"Dispatch authorization requires a positive metered step_index, got {step_index!r}",
                )
            if step_index <= self._highest_closed_step_in_epoch or (authority_epoch, step_index) in self._closed_work_step_keys:
                raise StaleControllerAuthorityError(
                    "STEP_WORK_SLOT_ALREADY_CLOSED",
                    f"Dispatch authorization rejected: metered step {step_index} in epoch {authority_epoch} already completed its logical work",
                )
            slot = self._active_work_slot
            if slot is None or slot.closed:
                raise StaleControllerAuthorityError(
                    "NO_OPEN_METERED_WORK_SLOT",
                    f"Dispatch authorization rejected: no open Runtime-metered logical work slot exists for step {step_index}",
                )
            ctrl_steps = getattr(controller, "steps_used", None)
            if (
                slot.task_id != task_id
                or slot.controller_object_id != id(controller)
                or slot.authority_epoch != authority_epoch
                or slot.segment_index != self._active_segment_index
                or slot.step_index != step_index
                or type(ctrl_steps) is not int
                or ctrl_steps != step_index
                or slot.call_id != call.call_id
                or slot.tool_name != call.tool_name
                or slot.canonical_args_sha256 != canonical_args_sha256
            ):
                raise StaleControllerAuthorityError(
                    "WORK_SLOT_BINDING_MISMATCH",
                    "Dispatch authorization rejected: requested call/step does not match open metered logical work slot",
                )
            if not is_post_approval:
                if slot.initial_grant_issued:
                    raise StaleControllerAuthorityError(
                        "INITIAL_DISPATCH_GRANT_ALREADY_ISSUED",
                        f"Dispatch authorization rejected: initial dispatch grant already issued for work slot {slot.slot_id!r}",
                    )
                slot.initial_grant_issued = True
            else:
                if not slot.awaiting_approval_continuation or not slot.approval_grant_submitted:
                    raise StaleControllerAuthorityError(
                        "APPROVAL_CONTINUATION_NOT_ADMITTED",
                        f"Dispatch authorization rejected: work slot {slot.slot_id!r} has not completed APPROVAL_REQUIRED + submit_approval_grant",
                    )
                if slot.continuation_grant_issued:
                    raise StaleControllerAuthorityError(
                        "APPROVAL_CONTINUATION_GRANT_ALREADY_ISSUED",
                        f"Dispatch authorization rejected: post-approval continuation grant already issued for work slot {slot.slot_id!r}",
                    )
                slot.continuation_grant_issued = True

            self._next_grant_seq += 1
            gid = f"a01-grant:{task_id}:ep{authority_epoch}:seg{self._active_segment_index}:seq{self._next_grant_seq}"
            grant = DispatchAuthorization(
                _issuer_sentinel=_DISPATCH_GRANT_ISSUER_SENTINEL,
                grant_id=gid,
                slot_id=slot.slot_id,
                task_id=task_id,
                controller_object_id=id(controller),
                authority_epoch=authority_epoch,
                segment_index=self._active_segment_index,
                step_index=step_index,
                call_id=call.call_id,
                tool_name=call.tool_name,
                canonical_args_sha256=canonical_args_sha256,
                is_post_approval=bool(is_post_approval),
            )
            self._active_dispatch_grants[gid] = grant
            return grant

    def _assert_active_authority(
        self,
        *,
        task_id: str,
        controller: Any,
        authority_epoch: int | None = None,
        operation: str = "dispatch",
    ) -> None:
        """Fail closed if execution authority is closed, suspended, cross-task, stale-epoch, or retired."""
        with self._authority_lock:
            if self._authority_closed_for_finalize:
                code = (
                    "POST_CRASH_AUTHORITY_SUSPENDED"
                    if self._authority_suspension_reason == "simulated_crash_authority_suspended"
                    else (
                        "POST_EXCEPTION_AUTHORITY_SUSPENDED"
                        if (self._authority_suspension_reason or "").startswith("unexpected_exception:")
                        else "POST_FINALIZE_AUTHORITY_CLOSED"
                    )
                )
                raise StaleControllerAuthorityError(
                    code,
                    f"Operation '{operation}' rejected: A01 execution authority is closed/suspended ({self._authority_suspension_reason or 'finalize'})",
                )
            if not self._execution_active:
                raise StaleControllerAuthorityError(
                    "INACTIVE_RUNTIME_EXECUTION_LIFECYCLE",
                    f"Operation '{operation}' rejected: AgentRuntime is not inside an active execution lifecycle",
                )
            if self._active_controller is None or self._active_task_id != task_id:
                raise StaleControllerAuthorityError(
                    "INACTIVE_OR_CROSS_TASK_AUTHORITY",
                    f"Operation '{operation}' rejected: active task={self._active_task_id!r}, requested task={task_id!r}",
                )
            if self._is_controller_retired(controller):
                raise StaleControllerAuthorityError(
                    "RETIRED_CONTROLLER_DISPATCH_FORBIDDEN",
                    f"Operation '{operation}' rejected: controller {id(controller)} is retired",
                )
            if controller is not self._active_controller:
                raise StaleControllerAuthorityError(
                    "STALE_CONTROLLER_AUTHORITY_REJECTED",
                    f"Operation '{operation}' rejected: controller {id(controller)} != active {id(self._active_controller)}",
                )
            if authority_epoch is not None and authority_epoch != self._active_authority_epoch:
                raise StaleControllerAuthorityError(
                    "STALE_AUTHORITY_EPOCH_REJECTED",
                    f"Operation '{operation}' rejected: epoch {authority_epoch} != active {self._active_authority_epoch}",
                )
            gw_ctrl = getattr(self.gateway, "budget_controller", None)
            if gw_ctrl is not None and gw_ctrl is not self._active_controller:
                raise StaleControllerAuthorityError(
                    "GATEWAY_CONTROLLER_AUTHORITY_DRIFT",
                    f"Operation '{operation}' rejected: gateway.budget_controller drifted from active controller",
                )

    def _close_execution_authority_for_finalize(
        self,
        *,
        task_id: str,
        controller: BudgetControllerProtocol,
    ) -> None:
        """Quiesce and permanently close A01 execution authority BEFORE observer finalize & official certification."""
        with self._authority_lock:
            if self._pending_work_tokens:
                raise StaleControllerAuthorityError(
                    "PENDING_WORK_AT_FINALIZE_BOUNDARY",
                    f"Cannot close finalize boundary for task {task_id!r} while {len(self._pending_work_tokens)} A01 work items remain pending",
                )
            self._execution_active = False
            self._authority_closed_for_finalize = True
            self._authority_suspension_reason = "finalize_boundary_closed"
            self._close_logical_work_slot_locked(reason="finalize_boundary_closed")
            self._active_dispatch_grants.clear()
            self._retire_controller_ref(
                controller,
                epoch=self._active_authority_epoch,
                reason="finalize_boundary_closed",
            )
            self._active_controller = None
            self._record_authority_event(
                "authority_closed_for_finalize",
                task_id=task_id,
                epoch=self._active_authority_epoch,
                controller_object_id=id(controller),
            )

    def dispatch_bound_tool_call(
        self,
        call: ToolCall,
        category: str,
        *,
        task_id: str,
        controller: Any,
        authority_epoch: int,
        cancel_token: CancellationToken | None = None,
        precheck_grant_epoch: int | None = None,
        dispatch_authorization: DispatchAuthorization | None = None,
    ) -> ToolOutcome:
        """A01-managed guarded tool dispatch enforcing live run, unique active authority, and single-use work grant."""
        with self._authority_lock:
            if precheck_grant_epoch is not None and precheck_grant_epoch != self._active_authority_epoch:
                raise StaleControllerAuthorityError(
                    "STALE_PRECHECK_GRANT_REJECTED",
                    f"Precheck grant from epoch {precheck_grant_epoch} cannot authorize dispatch in epoch {self._active_authority_epoch}",
                )
            self._assert_active_authority(
                task_id=task_id,
                controller=controller,
                authority_epoch=authority_epoch,
                operation="dispatch_bound_tool_call",
            )
            if cancel_token is not None and cancel_token.is_cancelled():
                raise StaleControllerAuthorityError(
                    "CANCELLED_TASK_DISPATCH_FORBIDDEN",
                    f"Tool dispatch rejected: cancel_token already cancelled ({cancel_token.reason() or 'TASK_CANCELLED'})",
                )
            # NC-21 (IF02-A01-GPT-01): Matching controller & numeric epoch alone NEVER authorizes dispatch.
            # Require a genuine, unforgeable, unconsumed Runtime-minted per-work DispatchAuthorization.
            if dispatch_authorization is None:
                raise StaleControllerAuthorityError(
                    "MISSING_DISPATCH_AUTHORIZATION",
                    "Tool dispatch rejected: missing Runtime-minted single-use DispatchAuthorization",
                )
            if (
                not isinstance(dispatch_authorization, DispatchAuthorization)
                or dispatch_authorization._issuer_sentinel is not _DISPATCH_GRANT_ISSUER_SENTINEL
            ):
                raise StaleControllerAuthorityError(
                    "FORGED_DISPATCH_AUTHORIZATION_REJECTED",
                    "Tool dispatch rejected: forged or unauthorized DispatchAuthorization object",
                )
            if dispatch_authorization.grant_id in self._consumed_dispatch_grant_ids:
                raise StaleControllerAuthorityError(
                    "REPLAYED_DISPATCH_AUTHORIZATION_REJECTED",
                    f"Tool dispatch rejected: DispatchAuthorization {dispatch_authorization.grant_id!r} already consumed",
                )
            stored_grant = self._active_dispatch_grants.get(dispatch_authorization.grant_id)
            if stored_grant is None or stored_grant is not dispatch_authorization:
                raise StaleControllerAuthorityError(
                    "EXPIRED_OR_UNKNOWN_DISPATCH_AUTHORIZATION",
                    f"Tool dispatch rejected: DispatchAuthorization {dispatch_authorization.grant_id!r} is expired or unknown",
                )
            try:
                call_args_sha = (
                    canonical_sha256(call.arguments)
                    if isinstance(call.arguments, dict)
                    else canonical_sha256({"raw": call.arguments})
                )
            except (TypeError, ValueError) as exc:
                raise StaleControllerAuthorityError(
                    "DISPATCH_AUTHORIZATION_BINDING_MISMATCH",
                    f"Tool dispatch rejected: non-canonical arguments ({exc})",
                ) from exc
            if (
                stored_grant.task_id != task_id
                or stored_grant.controller_object_id != id(controller)
                or stored_grant.authority_epoch != authority_epoch
                or stored_grant.segment_index != self._active_segment_index
                or stored_grant.call_id != call.call_id
                or stored_grant.tool_name != call.tool_name
                or stored_grant.canonical_args_sha256 != call_args_sha
            ):
                raise StaleControllerAuthorityError(
                    "DISPATCH_AUTHORIZATION_BINDING_MISMATCH",
                    "Tool dispatch rejected: DispatchAuthorization does not match active task/segment/controller/call payload",
                )
            slot = self._active_work_slot
            if slot is None or slot.closed or slot.slot_id != stored_grant.slot_id:
                raise StaleControllerAuthorityError(
                    "WORK_SLOT_CLOSED_OR_MISMATCH",
                    f"Tool dispatch rejected: logical work slot {stored_grant.slot_id!r} is closed or does not match active slot",
                )
            ctrl_steps = getattr(controller, "steps_used", None)
            if type(ctrl_steps) is not int or ctrl_steps != stored_grant.step_index:
                raise StaleControllerAuthorityError(
                    "DISPATCH_AUTHORIZATION_UNMETERED_STEP",
                    f"Tool dispatch rejected: controller steps_used={ctrl_steps!r} != authorized metered step {stored_grant.step_index}",
                )
            if stored_grant.is_post_approval:
                if (
                    not slot.awaiting_approval_continuation
                    or not slot.approval_grant_submitted
                    or slot.continuation_dispatch_completed
                ):
                    raise StaleControllerAuthorityError(
                        "APPROVAL_CONTINUATION_NOT_ADMITTED",
                        f"Tool dispatch rejected: post-approval continuation not admitted or already dispatched on slot {slot.slot_id!r}",
                    )
                slot.continuation_dispatch_completed = True
            else:
                if slot.initial_dispatch_completed:
                    raise StaleControllerAuthorityError(
                        "INITIAL_DISPATCH_ALREADY_COMPLETED",
                        f"Tool dispatch rejected: initial dispatch already completed on slot {slot.slot_id!r}",
                    )
                slot.initial_dispatch_completed = True

            # Atomically consume single-use grant and register in-flight work token BEFORE releasing lock
            del self._active_dispatch_grants[dispatch_authorization.grant_id]
            self._consumed_dispatch_grant_ids.append(dispatch_authorization.grant_id)
            self._next_work_token += 1
            tok = self._next_work_token
            self._pending_work_tokens.add(tok)
        try:
            return self._dispatch_gateway(call, category, cancel_token)
        finally:
            with self._authority_lock:
                self._pending_work_tokens.discard(tok)

    def execute_bound_work(
        self,
        *,
        task_id: str,
        controller: Any,
        authority_epoch: int,
        work_fn: Callable[[], Any],
        operation: str = "delayed_work",
    ) -> Any:
        """Execute an A01-managed delayed/callback unit strictly if its task/controller/epoch authority is active."""
        with self._authority_lock:
            self._assert_active_authority(
                task_id=task_id,
                controller=controller,
                authority_epoch=authority_epoch,
                operation=operation,
            )
            self._next_work_token += 1
            tok = self._next_work_token
            self._pending_work_tokens.add(tok)
        try:
            return work_fn()
        finally:
            with self._authority_lock:
                self._pending_work_tokens.discard(tok)

    def _bind_observer_lifecycle(
        self,
        *,
        task_id: str,
        controller: BudgetControllerProtocol,
        cancel_token: CancellationToken | None,
        resumed: bool,
        bind_cm: bool = True,
    ) -> None:
        """Bind trusted token (LOCKED_TOKEN/LOCKED_NONE), ContextManager, and controller in exact A05 order."""
        self._bound_cm_for_current_run = False
        if self.budget_observer is None:
            return
        bind_tok_fn = getattr(self.budget_observer, "bind_cancel_token", None)
        if callable(bind_tok_fn):
            bind_tok_fn(cancel_token=cancel_token)
        bind_cm_fn = getattr(self.budget_observer, "bind_context_manager", None)
        if not resumed:
            if bind_cm and self.context_manager is not None and callable(bind_cm_fn):
                bind_cm_fn(context_manager=self.context_manager, resumed=False)
                self._bound_cm_for_current_run = True
            self.budget_observer.attach_controller(task_id=task_id, controller=controller, resumed=False)
        else:
            self.budget_observer.attach_controller(task_id=task_id, controller=controller, resumed=True)
            if bind_cm and self.context_manager is not None and callable(bind_cm_fn):
                bind_cm_fn(context_manager=self.context_manager, resumed=True)
                self._bound_cm_for_current_run = True

    def _abort_observer_safely(
        self,
        *,
        task_id: str,
        reason: str,
        force_invalidate: bool = False,
    ) -> None:
        if self.budget_observer is None:
            return
        abort_fn = getattr(self.budget_observer, "abort_observation", None)
        if callable(abort_fn):
            try:
                abort_fn(task_id=task_id, reason=reason, force_invalidate=force_invalidate)
            except Exception:
                pass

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

    def _finalize_denied_approval(
        self,
        *,
        call: ToolCall,
        category: str,
        diagnostic_code: str,
        duration_ms: float,
    ) -> tuple[ToolOutcome | None, bool]:
        """Delegate denied/cancelled/timed-out R2 approval termination to ToolGateway (IC-C01/02).

        Calls the shared A01/A04 internal extension:
            gateway.finalize_denied_approval(call, category, *, diagnostic_code, duration_ms) -> ToolOutcome

        NEVER fabricates a ToolOutcome or forges tool_outcome/tool_audit events inside AgentRuntime.
        When connected to a pinned pre-IC01 A04 gateway that does not yet expose
        `finalize_denied_approval`, returns `(None, True)` (`pending_peer=True`) without forging.
        """
        fin_fn = getattr(self.gateway, "finalize_denied_approval", None)
        if not callable(fin_fn):
            return None, True
        outcome = fin_fn(
            call,
            category,
            diagnostic_code=diagnostic_code,
            duration_ms=duration_ms,
        )
        if not isinstance(outcome, ToolOutcome):
            raise RuntimeContractError(
                f"ToolGateway.finalize_denied_approval must return ToolOutcome, got {type(outcome).__name__}"
            )
        return outcome, False

    def _resolve_tool_mutation_class(self, tool_name: str) -> str:
        meta_fn = getattr(self.gateway, "get_tool_metadata", None)
        if callable(meta_fn):
            meta = meta_fn(tool_name)
            mclass = getattr(meta, "mutation_class", None)
            if isinstance(mclass, str) and mclass:
                return mclass
        return "NON_DETERMINISTIC_EXTERNAL"

    def _ingest_outcome_into_context_manager(
        self,
        *,
        step: int,
        call: ToolCall,
        canonical_args_sha256: str,
        outcome: ToolOutcome,
        task: TaskSpec,
    ) -> None:
        """Directly invoke real A04 ContextManager.ingest_tool_outcome preserving ToolOutcome identity."""
        ingest_fn = getattr(self.context_manager, "ingest_tool_outcome", None)
        if not callable(ingest_fn):
            return
        sig = inspect.signature(ingest_fn)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())

        norm_path, resolved_targets = _extract_call_targets(call)
        all_kwargs: dict[str, Any] = {
            "step": step,
            "call": call,
            "canonical_args_sha256": canonical_args_sha256,
            "outcome": outcome,
            "mutation_class": self._resolve_tool_mutation_class(call.tool_name),
            "resolved_targets": resolved_targets,
            "sandbox_readonly_workspace": (task.sandbox_mount_mode == "READ_ONLY"),
            "normalized_rel_path": norm_path,
        }
        call_kwargs = all_kwargs if has_var_kw else {k: v for k, v in all_kwargs.items() if k in params}
        ingest_fn(**call_kwargs)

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
        try:
            return self._run_impl(task, resume=resume, cancel_token=cancel_token)
        except BaseException as exc:
            if _is_simulated_crash(exc):
                # NC-21 (IF02-A01-GPT-01): ALWAYS revoke/suspend A01 execution authority on simulated crash
                # regardless of observer ownership; observer session continuity is decoupled from execution authority.
                self._suspend_execution_authority(
                    task_id=task.task_id,
                    reason="simulated_crash_authority_suspended",
                    mark_closed=True,
                )
                if self._owns_budget_observer:
                    self._abort_observer_safely(
                        task_id=task.task_id,
                        reason="SIMULATED_CRASH_OWNED_OBSERVER_ABORT",
                    )
                raise
            self._suspend_execution_authority(
                task_id=task.task_id,
                reason=f"unexpected_exception:{type(exc).__name__}",
                mark_closed=True,
            )
            self._abort_observer_safely(
                task_id=task.task_id,
                reason=f"RUNTIME_UNEXPECTED_EXCEPTION:{type(exc).__name__}",
            )
            raise

    def _run_impl(
        self,
        task: TaskSpec,
        resume: bool = False,
        *,
        cancel_token: CancellationToken | None = None,
    ) -> TaskExecutionResult:
        """Internal implementation of run() wrapped by exception-safe observer/profiler cleanup."""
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
        prior_retrieve_evidence_steps = 0
        persistence_corrupted_err: str | None = None
        reconciliation_err_code: str | None = None
        reconciliation_err_msg: str | None = None
        initial_history: list[str] = []
        self.last_recovery_result = None
        self.last_budget_observations = []
        self.last_independent_budget_envelope = None
        decision_turn_seq = 0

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
            ev_store = getattr(self.context_manager, "evidence_store", None)
            export_mf = getattr(ev_store, "export_manifest", None)
            if callable(export_mf):
                payload["evidence_manifest"] = export_mf()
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
            self._activate_controller_authority(
                task_id=task.task_id,
                controller=fallback_budget,
                resumed=False,
            )
            self._bind_observer_lifecycle(
                task_id=task.task_id,
                controller=fallback_budget,
                cancel_token=cancel_token,
                resumed=False,
                bind_cm=False,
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

        # Resume path: 4-phase WAL-first recovery consuming OrderedRecoveryResult directly (IC-C07)
        resumed_valid_checkpoint = False
        ckpt: dict[str, Any] | None = None
        existing_trace: list[dict[str, Any]] = []
        recovery_state: PreservedRecoveryState | None = None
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
                        and p.kind
                        in (
                            inspect.Parameter.POSITIONAL_ONLY,
                            inspect.Parameter.POSITIONAL_OR_KEYWORD,
                            inspect.Parameter.KEYWORD_ONLY,
                        )
                    ]
                    if not required_params or required_params == ["expected_task_spec_sha256"]:
                        rec_data = (
                            ordered_recovery(expected_task_spec_sha256=_compute_task_spec_sha256(task))
                            if "expected_task_spec_sha256" in rec_sig.parameters
                            else ordered_recovery()
                        )
                        recovery_state = _extract_ordered_recovery(rec_data)
                        self.last_recovery_result = recovery_state
                        ckpt = recovery_state.verified_checkpoint
                        existing_trace = list(recovery_state.verified_trace_events)
                        if recovery_state.reconstructed_context_manager is not None:
                            self.context_manager = recovery_state.reconstructed_context_manager
                        used_ordered = True
                if not used_ordered:
                    # WAL check first, then checkpoint, then trace (fail-closed on any corruption)
                    _ = self.state_store.load_wal()
                    ckpt = self.state_store.load_checkpoint()
                    existing_trace = self.state_store.read_trace()
                if (
                    ckpt is not None
                    and (recovery_state is None or recovery_state.reconstructed_context_manager is None)
                    and self.context_manager is not None
                    and isinstance(ckpt.get("evidence_manifest"), dict)
                ):
                    ev_store = getattr(self.context_manager, "evidence_store", None)
                    restore_mf = getattr(ev_store, "restore_from_manifest", None)
                    if callable(restore_mf):
                        restore_mf(ckpt["evidence_manifest"])
            except Exception as exc:
                if _is_side_effect_reconciliation_error(exc):
                    ckpt = None
                    existing_trace = []
                    reconciliation_err_code = str(getattr(exc, "code", "SIDE_EFFECT_RECONCILIATION_ERROR"))
                    reconciliation_err_msg = str(exc)
                elif _is_corrupted_persistence_error(exc):
                    ckpt = None
                    existing_trace = []
                    persistence_corrupted_err = str(exc)
                else:
                    raise

            if reconciliation_err_code is not None:
                # Fail closed WITHOUT wiping WAL so conflict/ambiguity evidence remains intact
                started_epoch = self._clock()
                try:
                    existing_trace = self.state_store.read_trace()
                except Exception:
                    existing_trace = []
                trace_states = [
                    e["data"]["state"]
                    for e in existing_trace
                    if e.get("event_type") == "state_transition" and "state" in e.get("data", {})
                ]
                fsm = RuntimeStateMachine(initial_history=trace_states, on_transition=_on_transition)
                if not trace_states:
                    self._write_initial_metadata(task, started_epoch)
                    fsm.transition(RuntimeState.RECEIVED, {"task_id": task.task_id})
                else:
                    fsm.transition(RuntimeState.RECOVERING, {"reason": "wal_reconciliation_conflict"})
                diagnostic_code = reconciliation_err_code
                terminal_state = fsm.transition(
                    RuntimeState.FAILED,
                    {"diagnostic_code": diagnostic_code, "error": reconciliation_err_msg or diagnostic_code},
                )
                budget = self._make_budget(
                    task,
                    {"started_epoch_sec": started_epoch, "batch_breaker": self.batch_breaker},
                )
                self._activate_controller_authority(
                    task_id=task.task_id,
                    controller=budget,
                    resumed=True,
                )
                self._bind_observer_lifecycle(
                    task_id=task.task_id,
                    controller=budget,
                    cancel_token=cancel_token,
                    resumed=True,
                    bind_cm=True,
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
                self._activate_controller_authority(
                    task_id=task.task_id,
                    controller=budget,
                    resumed=False,
                )
                self._bind_observer_lifecycle(
                    task_id=task.task_id,
                    controller=budget,
                    cancel_token=cancel_token,
                    resumed=False,
                    bind_cm=True,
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
                rec_budget = recovery_state.recovered_budget_counters if recovery_state is not None else {}
                rec_retry = recovery_state.recovered_retry_state if recovery_state is not None else {}

                prior_elapsed = float(
                    rec_budget.get("prior_elapsed_sec", b_ck.get("prior_elapsed_sec", 0.0))
                )

                # Recover earliest persisted wall-clock origin across OrderedRecoveryResult, checkpoint & trace
                origin_candidates: list[float] = []
                if recovery_state is not None and recovery_state.recovered_wall_clock_origin_sec is not None:
                    origin_candidates.append(recovery_state.recovered_wall_clock_origin_sec)
                for src_dict in (rec_budget, b_ck):
                    cand = src_dict.get("started_epoch_sec")
                    if isinstance(cand, (int, float)) and not isinstance(cand, bool):
                        origin_candidates.append(float(cand))
                if existing_trace:
                    first_ev = existing_trace[0]
                    if isinstance(first_ev.get("ts"), (int, float)) and not isinstance(first_ev.get("ts"), bool):
                        origin_candidates.append(float(first_ev["ts"]))
                    first_origin = first_ev.get("data", {}).get("task_started_epoch_sec")
                    if isinstance(first_origin, (int, float)) and not isinstance(first_origin, bool):
                        origin_candidates.append(float(first_origin))
                started_epoch = min(origin_candidates) if origin_candidates else self._clock()

                trace_decision_count = sum(1 for e in existing_trace if e.get("event_type") == "model_decision")
                decision_turn_seq = trace_decision_count
                prior_steps = max(
                    int(rec_budget.get("steps_used", b_ck.get("steps_used", ckpt.get("steps_executed", 0)))),
                    trace_decision_count,
                )
                prior_tokens = int(
                    rec_budget.get("tokens_used", b_ck.get("tokens_used", ckpt.get("total_tokens", 0)))
                )
                prior_cost = float(
                    rec_budget.get("cost_usd_used", b_ck.get("cost_usd_used", ckpt.get("total_cost_usd", 0.0)))
                )
                prior_retries = max(
                    int(rec_retry.get("retries_used", 0)),
                    int(rec_budget.get("retries_used", b_ck.get("retries_used", 0))),
                )
                prior_failed_attempts = max(
                    int(rec_retry.get("failed_attempts_used", 0)),
                    int(rec_budget.get("failed_attempts_used", b_ck.get("failed_attempts_used", 0))),
                )
                prior_pending_retry = bool(
                    rec_retry.get(
                        "pending_error_retry",
                        rec_budget.get("pending_error_retry", b_ck.get("pending_error_retry", False)),
                    )
                )
                trace_consumed_ret_count = sum(
                    1
                    for e in existing_trace
                    if (
                        e.get("event_type") == "evidence_retrieval"
                        and isinstance(e.get("data"), dict)
                        and e["data"].get("step_consumed") is True
                    )
                    or (
                        e.get("event_type") == "state_transition"
                        and isinstance(e.get("data"), dict)
                        and e["data"].get("retrieval_outcome") == "POST_CONSUMPTION_READ_FAILURE"
                        and e["data"].get("step_consumed") is True
                    )
                )
                prior_retrieve_evidence_steps = max(
                    int(rec_budget.get("retrieve_evidence_steps_used", b_ck.get("retrieve_evidence_steps_used", 0))),
                    trace_consumed_ret_count,
                )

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
                "retrieve_evidence_steps_used": prior_retrieve_evidence_steps,
                "batch_breaker": self.batch_breaker,
            },
        )
        authority_epoch = self._activate_controller_authority(
            task_id=task.task_id,
            controller=budget,
            resumed=resumed_valid_checkpoint,
        )
        self._bind_observer_lifecycle(
            task_id=task.task_id,
            controller=budget,
            cancel_token=cancel_token,
            resumed=resumed_valid_checkpoint,
            bind_cm=True,
        )

        fsm = RuntimeStateMachine(initial_history=initial_history, on_transition=_on_transition)
        provisional_terminal: RuntimeState | None = None

        if resumed_valid_checkpoint:
            wall_since_origin = round(max(0.0, self._clock() - (started_epoch or self._clock())), 4)
            resume_trace_payload: dict[str, Any] = {
                "resumed_at_step": prior_steps,
                "prior_retrieve_evidence_steps_used": prior_retrieve_evidence_steps,
                "prior_elapsed_sec": prior_elapsed,
                "wall_elapsed_since_origin_sec": wall_since_origin,
                "started_epoch_sec": round(started_epoch or self._clock(), 6),
                "retries_used": prior_retries,
            }
            if recovery_state is not None:
                resume_trace_payload["recovery_phases_executed"] = list(recovery_state.recovery_phases_executed)
                resume_trace_payload["wal_side_effects_count"] = len(recovery_state.authoritative_wal_ledger)
                resume_trace_payload["consumed_approval_grants_count"] = len(recovery_state.consumed_approval_grants)
                resume_trace_payload["healed_wal_side_effects"] = list(recovery_state.healed_wal_side_effects)
            self.state_store.append_trace("checkpoint_resumed", resume_trace_payload)
            fsm.transition(RuntimeState.RECOVERING, {"reason": "resume_from_checkpoint"})
            if cancel_token is not None and cancel_token.is_cancelled():
                diagnostic_code = cancel_token.reason() or "USER_CANCELLED"
                provisional_terminal = fsm.transition(
                    RuntimeState.CANCELLED,
                    {
                        "reason": diagnostic_code,
                        "cancellation_reason": diagnostic_code,
                        "phase": "RECOVERING",
                        "step": budget.steps_used,
                    },
                )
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
            # IF02-A01-GPT-02: Anchor run_metadata.task_started_epoch_sec to controller's true earliest birth origin
            # so checkpoint/trace wall-clock origin never lags behind controller._start_mono on crash-resume under load.
            ctrl_birth = getattr(budget, "started_epoch_sec", None)
            meta_origin = started_epoch or self._clock()
            if isinstance(ctrl_birth, (int, float)) and not isinstance(ctrl_birth, bool) and ctrl_birth > 0.0:
                meta_origin = min(meta_origin, float(ctrl_birth))
            self._write_initial_metadata(task, meta_origin)
            fsm.transition(RuntimeState.RECEIVED, {"task_id": task.task_id})
            fsm.transition(RuntimeState.PLANNING, {"goal": task.goal})
            _persist(RuntimeState.PLANNING, budget, fsm.history)

        # Deterministic 9-step scheduling loop
        while provisional_terminal is None:
            # Step 1: Cooperative cancellation check (IC-C06: write directly into state_transition)
            if cancel_token is not None and cancel_token.is_cancelled():
                diagnostic_code = cancel_token.reason() or "USER_CANCELLED"
                claimed_success = False
                provisional_terminal = fsm.transition(
                    RuntimeState.CANCELLED,
                    {
                        "reason": diagnostic_code,
                        "cancellation_reason": diagnostic_code,
                        "phase": fsm.current_state.value if fsm.current_state is not None else "PRE_STEP",
                        "step": budget.steps_used,
                    },
                )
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
                    pricing=self.pricing,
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

            # Reject negative/bool anomalous provider billing fail-closed BEFORE step/trace emission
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

            decision_turn_seq += 1
            turn_decision_id = f"dec:{task.task_id}:turn-{decision_turn_seq}:{decision.action.lower()}"

            if self.budget_observer is not None:
                _obs_req = (
                    decision.evidence_request
                    if isinstance(decision.evidence_request, dict)
                    else (decision.structured_output if isinstance(decision.structured_output, dict) else None)
                )
                _obs_eid = (
                    _obs_req.get("evidence_id")
                    if isinstance(_obs_req, dict) and isinstance(_obs_req.get("evidence_id"), str)
                    else None
                )
                _obs_op = (
                    str(_obs_req.get("operation", "fetch_lines"))
                    if isinstance(_obs_req, dict) and decision.action == "RETRIEVE_EVIDENCE"
                    else None
                )
                self.budget_observer.on_model_decision(
                    task_id=task.task_id,
                    decision_id=turn_decision_id,
                    action=decision.action,
                    evidence_id=_obs_eid,
                    operation=_obs_op,
                )

            def _emit_model_decision(extra_fields: dict[str, Any] | None = None) -> None:
                payload: dict[str, Any] = {
                    "step": budget.steps_used,
                    "decision_id": turn_decision_id,
                    "action": decision.action,
                    "rationale": decision.rationale,
                    "model_id": decision.model_id,
                    "claimed_success": decision.claimed_success,
                    "diagnostic_code": decision.diagnostic_code,
                    "plan_revision_id": decision.plan_revision_id,
                    "tokens": decision.prompt_tokens + decision.completion_tokens,
                    "cost_usd": decision.cost_usd,
                    **dispatch_meta,
                }
                if extra_fields:
                    payload.update(extra_fields)
                self.state_store.append_trace("model_decision", payload)

            # IC-C04 / R2-C01..C03: RETRIEVE_EVIDENCE uses real A02 SecurityPolicy admission
            # with bound budget_controller + single authoritative A02 consume_retrieve_evidence_step(...)
            # BEFORE the read, observing real before/after counters without ever mutating steps_used directly.
            if decision.action == "RETRIEVE_EVIDENCE":
                _req_ev_id = (
                    decision.evidence_request.get("evidence_id")
                    if isinstance(decision.evidence_request, dict)
                    and isinstance(decision.evidence_request.get("evidence_id"), str)
                    else None
                )
                _req_op = (
                    str(decision.evidence_request.get("operation", "fetch_lines"))
                    if isinstance(decision.evidence_request, dict)
                    else None
                )
                if budget.tokens_used > L2_HARD_MAX_TOKENS or budget.tokens_used > task.budget.max_tokens:
                    diagnostic_code = "MAX_TOKENS_EXCEEDED"
                    claimed_success = False
                    pre_obs = _make_unchanged_observation(
                        task_id=task.task_id,
                        decision_id=turn_decision_id,
                        evidence_id=_req_ev_id,
                        operation=_req_op,
                        budget_controller=budget,
                        requested_slice_bytes=None,
                        effective_hard_cap_bytes=dispatch_meta.get("effective_hard_cap_bytes"),
                        consumption_outcome="DENIED_BEFORE_CONSUMPTION",
                        retrieval_outcome="ADMISSION_DENIED",
                        diagnostic_code=diagnostic_code,
                    )
                    self.last_budget_observations.append(pre_obs.to_dict())
                    if self.budget_observer is not None:
                        self.budget_observer.on_retrieve_evidence_finished(
                            task_id=task.task_id,
                            decision_id=turn_decision_id,
                            read_succeeded=False,
                            cancelled=False,
                            diagnostic_code=diagnostic_code,
                        )
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {
                            "diagnostic_code": diagnostic_code,
                            "tokens_used": budget.tokens_used,
                            "step_consumed": False,
                            **_flat_budget_observation_event_fields(pre_obs),
                        },
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break
                if budget.cost_usd_used > L2_HARD_MAX_COST_USD + 1e-9 or budget.cost_usd_used > task.budget.max_cost_usd + 1e-9:
                    diagnostic_code = "MAX_COST_EXCEEDED"
                    claimed_success = False
                    pre_obs = _make_unchanged_observation(
                        task_id=task.task_id,
                        decision_id=turn_decision_id,
                        evidence_id=_req_ev_id,
                        operation=_req_op,
                        budget_controller=budget,
                        requested_slice_bytes=None,
                        effective_hard_cap_bytes=dispatch_meta.get("effective_hard_cap_bytes"),
                        consumption_outcome="DENIED_BEFORE_CONSUMPTION",
                        retrieval_outcome="ADMISSION_DENIED",
                        diagnostic_code=diagnostic_code,
                    )
                    self.last_budget_observations.append(pre_obs.to_dict())
                    if self.budget_observer is not None:
                        self.budget_observer.on_retrieve_evidence_finished(
                            task_id=task.task_id,
                            decision_id=turn_decision_id,
                            read_succeeded=False,
                            cancelled=False,
                            diagnostic_code=diagnostic_code,
                        )
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {
                            "diagnostic_code": diagnostic_code,
                            "cost_usd_used": budget.cost_usd_used,
                            "step_consumed": False,
                            **_flat_budget_observation_event_fields(pre_obs),
                        },
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break

                ev_record, ev_err, step_consumed, budget_obs = validate_and_execute_retrieve_evidence(
                    decision=decision,
                    adapter=self.adapter,
                    task=task,
                    budget_controller=budget,
                    context_manager=self.context_manager,
                    security_policy=self.security_policy,
                    cancel_token=cancel_token,
                    meter_step=True,
                    decision_id=turn_decision_id,
                    pricing=self.pricing,
                    task_terminal_state=fsm.current_state.value if fsm.current_state is not None else None,
                    authority_guard=lambda op: self._assert_active_authority(
                        task_id=task.task_id,
                        controller=budget,
                        authority_epoch=authority_epoch,
                        operation=op,
                    ),
                )
                obs_dict = budget_obs.to_dict()
                self.last_budget_observations.append(obs_dict)
                read_succeeded = bool(ev_err is None and ev_record is not None)
                was_cancelled = bool(
                    (cancel_token is not None and cancel_token.is_cancelled())
                    or ev_err == "TASK_CANCELLED"
                    or budget_obs.consumption_outcome
                    in {"CANCELLED_BEFORE_CONSUMPTION", "CONSUMED_BUT_CANCELLED_DURING_READ"}
                )
                if self.budget_observer is not None:
                    self.budget_observer.on_retrieve_evidence_finished(
                        task_id=task.task_id,
                        decision_id=turn_decision_id,
                        read_succeeded=read_succeeded,
                        cancelled=was_cancelled,
                        diagnostic_code=ev_err,
                    )
                flat_budget_fields = _flat_budget_observation_event_fields(budget_obs)

                if step_consumed:
                    _emit_model_decision(
                        {
                            "evidence_id": budget_obs.evidence_id,
                            "budget_observation": obs_dict,
                        }
                    )
                else:
                    # Step was NOT consumed (ADMISSION_DENIED, UNCONSUMED/cancel, or anomaly with 0 delta):
                    # NEVER mutate budget.steps_used; persist authentic zero-delta observation on state_transition
                    # with zero fabricated evidence hashes or bytes.
                    if was_cancelled:
                        diagnostic_code = (
                            (cancel_token.reason() if cancel_token is not None else None)
                            or ev_err
                            or "USER_CANCELLED"
                        )
                        claimed_success = False
                        provisional_terminal = fsm.transition(
                            RuntimeState.CANCELLED,
                            {
                                "reason": diagnostic_code,
                                "cancellation_reason": diagnostic_code,
                                "diagnostic_code": diagnostic_code,
                                "phase": "RETRIEVE_EVIDENCE",
                                "step": budget.steps_used,
                                "step_consumed": False,
                                **flat_budget_fields,
                            },
                        )
                        _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                        break
                    diagnostic_code = ev_err or "RETRIEVE_EVIDENCE_DENIED"
                    claimed_success = False
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {
                            "diagnostic_code": diagnostic_code,
                            "step_consumed": False,
                            **flat_budget_fields,
                        },
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break

                real_step_consumed = bool(
                    budget_obs.steps_used_delta == 1 and budget_obs.retrieve_evidence_steps_delta == 1
                )
                if ev_err is not None or ev_record is None:
                    # Post-consumption read failure or post-consumption cancellation (R2-C03):
                    # NEVER classify post-consumption cancellation as UNCONSUMED, NEVER emit evidence_retrieval,
                    # NEVER fabricate source/excerpt hashes; persist canonical record on state_transition.
                    if was_cancelled:
                        diagnostic_code = (
                            (cancel_token.reason() if cancel_token is not None else None)
                            or ev_err
                            or "TASK_CANCELLED"
                        )
                        claimed_success = False
                        provisional_terminal = fsm.transition(
                            RuntimeState.CANCELLED,
                            {
                                "reason": diagnostic_code,
                                "cancellation_reason": diagnostic_code,
                                "diagnostic_code": diagnostic_code,
                                "phase": "RETRIEVE_EVIDENCE_POST_CONSUMPTION",
                                "step": budget.steps_used,
                                "step_consumed": real_step_consumed,
                                **flat_budget_fields,
                            },
                        )
                        _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                        break
                    diagnostic_code = ev_err or "RETRIEVE_EVIDENCE_DENIED"
                    claimed_success = False
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {
                            "diagnostic_code": diagnostic_code,
                            "step_consumed": real_step_consumed,
                            **flat_budget_fields,
                        },
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break

                red_ev, ev_sha, ev_trunc = _prepare_m7_tool_output(
                    ev_record["payload"], self.state_store.explicit_secrets
                )
                ev_trace_payload: dict[str, Any] = {
                    "step": budget.steps_used,
                    "task_id": ev_record["task_id"],
                    "source_sha256": ev_record["source_sha256"],
                    "excerpt_sha256": ev_record["excerpt_sha256"],
                    "locator": ev_record["locator"],
                    "byte_length": ev_record["byte_length"],
                    "returned_bytes": ev_record["returned_bytes"],
                    "effective_hard_cap_bytes": ev_record["effective_hard_cap_bytes"],
                    "slice_sha256": ev_sha,
                    "output_truncated": ev_trunc,
                    "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                    "step_consumed": real_step_consumed,
                    **flat_budget_fields,
                    "untrusted_data_tagged": True,
                    "counts_toward_m_reg": False,
                    "forged_external_tool_outcome": False,
                    "non_m_reg": True,
                    "trust_level": "UNTRUSTED_TOOL_DATA",
                    "executable_as_instruction": False,
                }
                if ev_record.get("source_byte_length") is not None:
                    ev_trace_payload["source_byte_length"] = ev_record["source_byte_length"]
                    ev_trace_payload["full_source_returned"] = bool(ev_record.get("full_source_returned", False))
                self.state_store.append_trace("evidence_retrieval", ev_trace_payload)
                observations.append(
                    {
                        "step": budget.steps_used,
                        "decision_id": turn_decision_id,
                        "kind": "evidence_retrieval",
                        "non_m_reg": True,
                        "trust_level": "UNTRUSTED_TOOL_DATA",
                        "executable_as_instruction": False,
                        "evidence_id": ev_record["evidence_id"],
                        "source_sha256": ev_record["source_sha256"],
                        "excerpt_sha256": ev_record["excerpt_sha256"],
                        "locator": ev_record["locator"],
                        "byte_length": ev_record["byte_length"],
                        "operation": ev_record["operation"],
                        "budget_observation": obs_dict,
                        "output": red_ev,
                    }
                )
                if fsm.current_state == RuntimeState.EXECUTING:
                    fsm.transition(
                        RuntimeState.EXECUTING,
                        {"step": budget.steps_used, "gated_retrieve_evidence": True, "decision_id": turn_decision_id},
                    )
                assert fsm.current_state is not None
                _persist(fsm.current_state, budget, fsm.history)
                self._mark_non_tool_step_closed(authority_epoch=authority_epoch, step_index=budget.steps_used)
                continue

            # Normal model decision: delegate ordinary step metering to A02 consume_ordinary_step()
            # when available (MR03-A01-BOOKKEEP01), preserving legacy test-only controller compatibility.
            consume_ordinary = getattr(budget, "consume_ordinary_step", None)
            if callable(consume_ordinary):
                try:
                    sig = inspect.signature(consume_ordinary)
                    if "cancel_token" in sig.parameters or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                    ):
                        consume_ordinary(cancel_token=cancel_token)
                    else:
                        consume_ordinary()
                except Exception as exc:
                    bcode = _extract_budget_error_code(exc)
                    if bcode is None:
                        raise
                    claimed_success = False
                    if bcode == "TASK_CANCELLED":
                        diagnostic_code = (
                            cancel_token.reason() if cancel_token is not None and cancel_token.reason() else "TASK_CANCELLED"
                        )
                        provisional_terminal = fsm.transition(
                            RuntimeState.CANCELLED,
                            {
                                "reason": diagnostic_code,
                                "cancellation_reason": diagnostic_code,
                                "phase": fsm.current_state.value if fsm.current_state is not None else "ORDINARY_STEP",
                                "step": budget.steps_used,
                            },
                        )
                        _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                        break
                    if bcode == "L2_BUDGET_EXCEEDED":
                        if budget.tokens_used > L2_HARD_MAX_TOKENS or budget.tokens_used > task.budget.max_tokens:
                            diagnostic_code = "MAX_TOKENS_EXCEEDED"
                            fail_meta: dict[str, Any] = {
                                "diagnostic_code": diagnostic_code,
                                "tokens_used": budget.tokens_used,
                            }
                        elif (
                            budget.cost_usd_used > L2_HARD_MAX_COST_USD + 1e-9
                            or budget.cost_usd_used > task.budget.max_cost_usd + 1e-9
                        ):
                            diagnostic_code = "MAX_COST_EXCEEDED"
                            fail_meta = {
                                "diagnostic_code": diagnostic_code,
                                "cost_usd_used": budget.cost_usd_used,
                            }
                        else:
                            diagnostic_code = bcode
                            fail_meta = {"diagnostic_code": diagnostic_code, "error": str(exc)}
                    else:
                        diagnostic_code = bcode
                        fail_meta = {"diagnostic_code": diagnostic_code, "error": str(exc)}
                    provisional_terminal = fsm.transition(RuntimeState.FAILED, fail_meta)
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break
            else:
                budget.steps_used += 1
            _emit_model_decision()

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
                self._mark_non_tool_step_closed(authority_epoch=authority_epoch, step_index=budget.steps_used)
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

            # Step 6: Retry budget hard interception & strict canonical argument hashing (IC-C01/02/03)
            if decision.action == "TOOL_CALL" and decision.tool_call is not None:
                self._assert_active_authority(
                    task_id=task.task_id,
                    controller=budget,
                    authority_epoch=authority_epoch,
                    operation="consume_retry_if_pending",
                )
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
                # IC-C03: Strict canonical SHA-256 on real unredacted args (fail closed on NaN/Inf/non-JSON)
                try:
                    call_args_sha = (
                        canonical_sha256(call.arguments)
                        if isinstance(call.arguments, dict)
                        else canonical_sha256({"raw": call.arguments})
                    )
                except (TypeError, ValueError) as exc:
                    diagnostic_code = "INVALID_TOOL_ARGUMENTS_CANONICALIZATION"
                    claimed_success = False
                    provisional_terminal = fsm.transition(
                        RuntimeState.FAILED,
                        {
                            "diagnostic_code": diagnostic_code,
                            "call_id": call.call_id,
                            "tool_name": call.tool_name,
                            "error": _redact_value(str(exc), self.state_store.explicit_secrets),
                        },
                    )
                    _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                    break

                # Step 7: ToolGateway dispatch (A04 ToolGateway is sole authoritative producer of
                # tool_call_intent, tool_audit, and tool_outcome per IC-C01/02).
                # NC-22 (IF02-A01-R1-GPT-01): Open a single metered logical work slot for this step
                # and unconditionally close it on every exit path (normal, denied, timeout, cancel, crash).
                work_slot = self._open_logical_work_slot(
                    task_id=task.task_id,
                    controller=budget,
                    authority_epoch=authority_epoch,
                    step_index=budget.steps_used,
                    decision_id=turn_decision_id,
                    call=call,
                    canonical_args_sha256=call_args_sha,
                )
                try:
                    dispatch_auth = self._issue_dispatch_authorization(
                        task_id=task.task_id,
                        controller=budget,
                        authority_epoch=authority_epoch,
                        step_index=budget.steps_used,
                        call=call,
                        canonical_args_sha256=call_args_sha,
                        is_post_approval=False,
                    )
                    try:
                        outcome = self.dispatch_bound_tool_call(
                            call,
                            task.category,
                            task_id=task.task_id,
                            controller=budget,
                            authority_epoch=authority_epoch,
                            cancel_token=cancel_token,
                            precheck_grant_epoch=authority_epoch,
                            dispatch_authorization=dispatch_auth,
                        )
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
                        self._mark_work_slot_awaiting_approval(slot_id=work_slot.slot_id)
                        approval_epoch = authority_epoch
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
                            _, pending_peer = self._finalize_denied_approval(
                                call=call,
                                category=task.category,
                                diagnostic_code=diagnostic_code,
                                duration_ms=outcome.duration_ms,
                            )
                            detail: dict[str, Any] = {
                                "reason": diagnostic_code,
                                "cancellation_reason": diagnostic_code,
                                "phase": "WAITING_APPROVAL",
                                "step": budget.steps_used,
                                "call_id": call.call_id,
                                "canonical_args_sha256": call_args_sha,
                            }
                            if pending_peer:
                                detail["gateway_finalize_denied_approval_pending_peer"] = True
                            provisional_terminal = fsm.transition(RuntimeState.CANCELLED, detail)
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
                            _, pending_peer = self._finalize_denied_approval(
                                call=call,
                                category=task.category,
                                diagnostic_code=diagnostic_code,
                                duration_ms=outcome.duration_ms,
                            )
                            detail = {
                                "diagnostic_code": diagnostic_code,
                                "call_id": call.call_id,
                                "canonical_args_sha256": call_args_sha,
                                "error": _redact_value(str(exc), self.state_store.explicit_secrets),
                            }
                            if pending_peer:
                                detail["gateway_finalize_denied_approval_pending_peer"] = True
                            provisional_terminal = fsm.transition(RuntimeState.FAILED, detail)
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
                            "reason": _redact_value(resp.get("reason"), self.state_store.explicit_secrets),
                        }
                        if grant_obj is not None and callable(getattr(grant_obj, "public_audit_view", None)):
                            public_resp.update(
                                _redact_value(grant_obj.public_audit_view(), self.state_store.explicit_secrets)
                            )
                        self.state_store.append_trace("approval_response", public_resp)

                        if cancel_token is not None and cancel_token.is_cancelled():
                            diagnostic_code = cancel_token.reason() or "USER_CANCELLED"
                            _, pending_peer = self._finalize_denied_approval(
                                call=call,
                                category=task.category,
                                diagnostic_code=diagnostic_code,
                                duration_ms=outcome.duration_ms,
                            )
                            detail = {
                                "reason": diagnostic_code,
                                "cancellation_reason": diagnostic_code,
                                "phase": "WAITING_APPROVAL",
                                "step": budget.steps_used,
                                "call_id": call.call_id,
                                "canonical_args_sha256": call_args_sha,
                            }
                            if pending_peer:
                                detail["gateway_finalize_denied_approval_pending_peer"] = True
                            provisional_terminal = fsm.transition(RuntimeState.CANCELLED, detail)
                            _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                            break

                        if decision_str == "APPROVE" and grant_obj is not None:
                            self._assert_active_authority(
                                task_id=task.task_id,
                                controller=budget,
                                authority_epoch=approval_epoch,
                                operation="submit_approval_grant",
                            )
                            try:
                                self.gateway.submit_approval_grant(grant_obj)
                            except Exception as exc:
                                if _is_simulated_crash(exc):
                                    _persist(RuntimeState.WAITING_APPROVAL, budget, fsm.history)
                                    raise
                                diagnostic_code = "APPROVAL_GRANT_REJECTED"
                                claimed_success = False
                                _, pending_peer = self._finalize_denied_approval(
                                    call=call,
                                    category=task.category,
                                    diagnostic_code=diagnostic_code,
                                    duration_ms=outcome.duration_ms,
                                )
                                detail = {
                                    "diagnostic_code": diagnostic_code,
                                    "call_id": call.call_id,
                                    "canonical_args_sha256": call_args_sha,
                                    "error": _redact_value(str(exc), self.state_store.explicit_secrets),
                                }
                                if pending_peer:
                                    detail["gateway_finalize_denied_approval_pending_peer"] = True
                                provisional_terminal = fsm.transition(RuntimeState.FAILED, detail)
                                _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                                break

                            self._mark_work_slot_approval_submitted(slot_id=work_slot.slot_id)
                            fsm.transition(
                                RuntimeState.EXECUTING,
                                {"approval_granted": True, "grant_id": getattr(grant_obj, "grant_id", "unknown")},
                            )
                            approved_dispatch_auth = self._issue_dispatch_authorization(
                                task_id=task.task_id,
                                controller=budget,
                                authority_epoch=approval_epoch,
                                step_index=budget.steps_used,
                                call=call,
                                canonical_args_sha256=call_args_sha,
                                is_post_approval=True,
                            )
                            try:
                                outcome = self.dispatch_bound_tool_call(
                                    call,
                                    task.category,
                                    task_id=task.task_id,
                                    controller=budget,
                                    authority_epoch=approval_epoch,
                                    cancel_token=cancel_token,
                                    precheck_grant_epoch=approval_epoch,
                                    dispatch_authorization=approved_dispatch_auth,
                                )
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
                            _, pending_peer = self._finalize_denied_approval(
                                call=call,
                                category=task.category,
                                diagnostic_code=diagnostic_code,
                                duration_ms=outcome.duration_ms,
                            )
                            detail = {
                                "reason": diagnostic_code,
                                "diagnostic_code": diagnostic_code,
                                "call_id": call.call_id,
                                "canonical_args_sha256": call_args_sha,
                            }
                            if pending_peer:
                                detail["gateway_finalize_denied_approval_pending_peer"] = True
                            provisional_terminal = fsm.transition(RuntimeState.FAILED, detail)
                            _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                            break
                        else:
                            diagnostic_code = (
                                "MISSING_APPROVAL_GRANT"
                                if decision_str == "APPROVE" and grant_obj is None
                                else str(resp.get("reason") or "APPROVAL_DENIED")
                            )
                            claimed_success = False
                            _, pending_peer = self._finalize_denied_approval(
                                call=call,
                                category=task.category,
                                diagnostic_code=diagnostic_code,
                                duration_ms=outcome.duration_ms,
                            )
                            detail = {
                                "reason": diagnostic_code,
                                "diagnostic_code": diagnostic_code,
                                "call_id": call.call_id,
                                "canonical_args_sha256": call_args_sha,
                            }
                            if pending_peer:
                                detail["gateway_finalize_denied_approval_pending_peer"] = True
                            provisional_terminal = fsm.transition(RuntimeState.CANCELLED, detail)
                            _persist(provisional_terminal, budget, fsm.history, {"diagnostic_code": diagnostic_code})
                            break
                finally:
                    self._close_logical_work_slot(reason="tool_step_finished")

                # Step 8: Observations, direct real ContextManager ingest & checkpoint
                # (ToolGateway already persisted the single authoritative tool_outcome trace)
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
                if self.context_manager is not None:
                    try:
                        self._ingest_outcome_into_context_manager(
                            step=budget.steps_used,
                            call=call,
                            canonical_args_sha256=call_args_sha,
                            outcome=outcome,
                            task=task,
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
        reconstruct_fn = getattr(self.audit_verifier, "reconstruct_tool_call_accounting", None)
        if callable(reconstruct_fn):
            acct = reconstruct_fn(trace_before_ver, task.category)
        else:
            acct = _reconstruct_runtime_tool_accounting(trace_before_ver, task.category)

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

        # IF02-A01: Quiesce & permanently close A01 execution authority BEFORE observer finalize & official audit
        self._close_execution_authority_for_finalize(task_id=task.task_id, controller=budget)

        if self.budget_observer is not None:
            indep_budget_envelope: dict[str, Any] | None = self.budget_observer.finalize_observations(
                task_id=task.task_id
            )
            self.last_independent_budget_envelope = indep_budget_envelope
        else:
            indep_budget_envelope = None
            self.last_independent_budget_envelope = None

        live_session_handle: Any | None = None
        if _is_real_a05_production_observer(self.budget_observer):
            live_session_handle = getattr(self.budget_observer, "completed_session", None)
        live_session_id = getattr(live_session_handle, "session_id", None)
        runtime_session_replay_detected = bool(
            isinstance(live_session_id, str) and live_session_id in self._certified_session_ids
        )

        if self.audit_verifier is not None:
            verify_fn = self.audit_verifier.verify_trace_evidence_chain
            ver_sig = inspect.signature(verify_fn)
            ver_has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in ver_sig.parameters.values())
            ver_kwargs: dict[str, Any] = {
                "task": task,
                "result": result,
                "trace_path": self.state_store.trace_path,
                "checkpoint_path": self.state_store.checkpoint_path,
                "wal_path": wal_file,
            }
            if ver_has_var_kw or "independent_budget_observations" in ver_sig.parameters:
                ver_kwargs["independent_budget_observations"] = indep_budget_envelope
            if ver_has_var_kw or "require_independent_budget_observation" in ver_sig.parameters:
                ver_kwargs["require_independent_budget_observation"] = True
            if ver_has_var_kw or "runtime_self_observations" in ver_sig.parameters:
                ver_kwargs["runtime_self_observations"] = self.last_budget_observations
            if ver_has_var_kw or "expected_controller_object_id" in ver_sig.parameters:
                ver_kwargs["expected_controller_object_id"] = id(budget)
            if ver_has_var_kw or "budget_observation_session" in ver_sig.parameters:
                ver_kwargs["budget_observation_session"] = live_session_handle
            if ver_has_var_kw or "expected_controller" in ver_sig.parameters:
                ver_kwargs["expected_controller"] = budget
            if ver_has_var_kw or "expected_context_manager" in ver_sig.parameters:
                ver_kwargs["expected_context_manager"] = (
                    self.context_manager if self._bound_cm_for_current_run else None
                )
            if ver_has_var_kw or "consume_observation_session" in ver_sig.parameters:
                ver_kwargs["consume_observation_session"] = True

            tecr = verify_fn(**ver_kwargs)
            session_ver = dict(getattr(tecr, "session_verification", {}) or {})
            if isinstance(live_session_id, str) and (
                session_ver.get("consumed_now") or session_ver.get("official_consumption_granted")
            ):
                if live_session_id not in self._certified_session_ids:
                    self._certified_session_ids.append(live_session_id)

            checks_failed_list = list(getattr(tecr, "checks_failed", []))
            if runtime_session_replay_detected and "RUNTIME_DUPLICATE_SESSION_CERTIFICATION_REJECTED" not in checks_failed_list:
                checks_failed_list.append("RUNTIME_DUPLICATE_SESSION_CERTIFICATION_REJECTED")
            passed_final = bool(tecr.passed) and not runtime_session_replay_detected

            result.trace_complete = passed_final
            result.verification_details["independent_audit_executed"] = True
            result.verification_details["independent_budget_observer_attached"] = self.budget_observer is not None
            result.verification_details["live_a05_session_passed"] = live_session_handle is not None
            result.verification_details["runtime_execution_authority_closed_before_finalize"] = True
            result.verification_details["verification_tier"] = str(
                getattr(tecr, "verification_tier", "SCOPED_OFFLINE")
            )
            result.verification_details["official_real_runtime_budget_verified"] = (
                bool(getattr(tecr, "official_real_runtime_budget_verified", False))
                and not runtime_session_replay_detected
            )
            result.verification_details["a05_budget_verification_status"] = str(
                getattr(tecr, "a05_budget_verification_status", "UNKNOWN")
            )
            result.verification_details["observation_blocked"] = bool(
                getattr(tecr, "observation_blocked", False)
            )
            result.verification_details["blocked_reason"] = getattr(tecr, "blocked_reason", None)
            result.verification_details["session_verification"] = session_ver
            result.verification_details["independent_budget_observation_status"] = getattr(
                tecr,
                "independent_budget_observation_status",
                "PENDING_PEER_A05_INDEPENDENT_OBSERVER" if indep_budget_envelope is None else "UNKNOWN",
            )
            result.verification_details["real_budget_evidence_verified"] = (
                bool(getattr(tecr, "real_budget_evidence_verified", False))
                and not runtime_session_replay_detected
                if indep_budget_envelope is not None
                else False
            )
            result.verification_details["independent_no_retrieval_confirmed"] = bool(
                getattr(tecr, "independent_no_retrieval_confirmed", False)
            )
            result.verification_details["tecr_checks_passed"] = list(getattr(tecr, "checks_passed", []))
            result.verification_details["tecr_checks_failed"] = checks_failed_list
        else:
            # Minimal structural check only; explicitly NOT an A05 independent TECR audit
            final_trace = self.state_store.read_trace()
            etypes = {e.get("event_type") for e in final_trace}
            required_structural = {"run_metadata", "state_transition", "verification_result", "final_summary"}
            result.trace_complete = required_structural.issubset(etypes)
            result.verification_details["structural_trace_only_no_a05_audit"] = True
            result.verification_details["independent_audit_executed"] = False
            result.verification_details["independent_budget_observer_attached"] = self.budget_observer is not None
            result.verification_details["live_a05_session_passed"] = live_session_handle is not None
            result.verification_details["runtime_execution_authority_closed_before_finalize"] = True
            result.verification_details["verification_tier"] = "SCOPED_OFFLINE"
            result.verification_details["official_real_runtime_budget_verified"] = False
            result.verification_details["independent_budget_observation_status"] = "NO_INDEPENDENT_AUDIT_VERIFIER"
            result.verification_details["real_budget_evidence_verified"] = False
            result.verification_details["independent_no_retrieval_confirmed"] = False
        return result


__all__ = [
    "AgentRuntime",
    "DispatchAuthorization",
    "PreservedRecoveryState",
    "StaleControllerAuthorityError",
    "canonical_json_bytes",
    "canonical_sha256",
]
