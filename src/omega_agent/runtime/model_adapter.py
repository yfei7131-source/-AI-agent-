"""Pluggable ModelAdapter boundary with R4 4-arg compatibility and gated context_packet/RETRIEVE_EVIDENCE.

Implements A01.ModelAdapterBoundary per design/P04-PRE-A01/CONTRACT.json, P05-IC01-A01,
and P05-IC01-R1-A01 (IC01-GPT-01, IC01-GPT-02, IC01-GPT-05):
  - Preserves R4 4-argument decide(task, observations, step_index, budget_controller=budget)
    whenever supports_context_packet is False or no ContextManager is attached.
  - Passes keyword-only context_packet ONLY when supports_context_packet is True AND a real
    ContextManager is attached, calling real A04 ContextManager.build_context_packet(budget_max_input_bytes=...).
  - IC01-GPT-01: Preserves raw canonical `ev:<task_id>:<seq>` evidence IDs end-to-end with
    ZERO legacy ID rewriting; trusted `active_task_id` comes strictly from Runtime `TaskSpec`.
  - IC01-GPT-02: Passes the real bound `budget_controller`, real `context_manager`, `pricing`,
    `max_input_bytes`, `cancel_token`, and `task_terminal_state` directly to fixed A02
    `SecurityPolicy.evaluate_retrieve_evidence_admission(...)`, and strictly consumes via
    authoritative A02 `budget_controller.consume_retrieve_evidence_step(...)` with ZERO
    counter-mutation fallback and fail-closed `SECURITY_DEPENDENCY_MISSING` on missing or
    malformed security/budget bindings.
  - IC01-GPT-05: Observes real `budget_controller.steps_used` and
    `budget_controller.retrieve_evidence_steps_used` directly BEFORE and AFTER the
    authoritative A02 consumption call, computing real deltas strictly by subtraction
    (never hardcoded `1`, never model-inferred, never backfilled), correlated with trusted
    `task_id`, `decision_id`, and `evidence_id`.
  - Strictly prohibits live external model HTTP calls and paid experiments;
    Layer 2 and P03 PROJECT Omega/Omega-H remain fail-closed BLOCKED.
"""

from __future__ import annotations

import abc
import dataclasses
import hashlib
import inspect
import json
import re
from typing import Any

from omega_agent.contracts import (
    R4_DEFAULT_MAX_INPUT_BYTES,
    ModelDecision,
    TaskSpec,
    compute_effective_hard_cap_bytes,
)
from omega_agent.runtime.cancellation import CancellationToken
from omega_agent.runtime.exceptions import (
    BudgetExceededError,
    ExternalModelBlockedError,
    RuntimeContractError,
    SimulatedCrashInterrupt,
)
from omega_agent.runtime.protocols import (
    BudgetControllerProtocol,
    ContextManagerProtocol,
    SecurityPolicyProtocol,
)

ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS: frozenset[str] = frozenset(
    {"fetch_lines", "search", "fetch_slice", "query_json", "query_csv_row"}
)
BLOCKED_ADAPTER_LAYERS: frozenset[str] = frozenset(
    {
        "LAYER_2_EXTERNAL_HTTP_MODEL",
        "TARGET_OMEGA_ENGINE_GATED_BY_P03",
    }
)
_SAFE_LEGACY_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CANONICAL_EVIDENCE_SEQ_RE = re.compile(r"^[0-9]{4,10}$", re.ASCII)


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.fullmatch(value))


def _canonical_json_bytes_strict(payload: Any) -> bytes:
    """Strict compact UTF-8 canonical JSON matching A02/A04/A05 (IC-C03)."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


@dataclasses.dataclass(frozen=True)
class BudgetStepObservation:
    """Authentic before/after budget counter observation captured at the real A02 consume point (IC01-GPT-05).

    Deltas are strictly computed by subtraction of real controller counters (`after - before`),
    NEVER defaulted to constant 1, NEVER inferred from model output, and NEVER backfilled.
    """

    task_id: str
    decision_id: str
    evidence_id: str | None
    operation: str | None
    controller_class: str
    steps_used_before: int | None
    steps_used_after: int | None
    steps_used_delta: int | None
    retrieve_evidence_steps_before: int | None
    retrieve_evidence_steps_after: int | None
    retrieve_evidence_steps_delta: int | None
    requested_slice_bytes: int | None
    effective_hard_cap_bytes: int | None
    consumption_attempted: bool
    consumption_outcome: str
    diagnostic_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "decision_id": self.decision_id,
            "evidence_id": self.evidence_id,
            "operation": self.operation,
            "controller_class": self.controller_class,
            "steps_used_before": self.steps_used_before,
            "steps_used_after": self.steps_used_after,
            "steps_used_delta": self.steps_used_delta,
            "retrieve_evidence_steps_before": self.retrieve_evidence_steps_before,
            "retrieve_evidence_steps_after": self.retrieve_evidence_steps_after,
            "retrieve_evidence_steps_delta": self.retrieve_evidence_steps_delta,
            "requested_slice_bytes": self.requested_slice_bytes,
            "effective_hard_cap_bytes": self.effective_hard_cap_bytes,
            "consumption_attempted": self.consumption_attempted,
            "consumption_outcome": self.consumption_outcome,
            "diagnostic_code": self.diagnostic_code,
        }


def _read_real_budget_counters(budget_controller: Any) -> tuple[int | None, int | None]:
    if budget_controller is None:
        return None, None
    su = getattr(budget_controller, "steps_used", None)
    re_su = getattr(budget_controller, "retrieve_evidence_steps_used", None)
    return (su if _is_strict_int(su) else None), (re_su if _is_strict_int(re_su) else None)


def _controller_qualname(budget_controller: Any) -> str:
    if budget_controller is None:
        return "NONE"
    return f"{type(budget_controller).__module__}.{type(budget_controller).__name__}"


def _make_unchanged_observation(
    *,
    task_id: str,
    decision_id: str,
    evidence_id: str | None,
    operation: str | None,
    budget_controller: Any,
    requested_slice_bytes: int | None,
    effective_hard_cap_bytes: int | None,
    consumption_outcome: str,
    diagnostic_code: str | None,
) -> BudgetStepObservation:
    sb, rb = _read_real_budget_counters(budget_controller)
    return BudgetStepObservation(
        task_id=task_id,
        decision_id=decision_id,
        evidence_id=evidence_id,
        operation=operation,
        controller_class=_controller_qualname(budget_controller),
        steps_used_before=sb,
        steps_used_after=sb,
        steps_used_delta=(0 if sb is not None else None),
        retrieve_evidence_steps_before=rb,
        retrieve_evidence_steps_after=rb,
        retrieve_evidence_steps_delta=(0 if rb is not None else None),
        requested_slice_bytes=requested_slice_bytes,
        effective_hard_cap_bytes=effective_hard_cap_bytes,
        consumption_attempted=False,
        consumption_outcome=consumption_outcome,
        diagnostic_code=diagnostic_code,
    )


def _validate_real_budget_controller_binding(budget_controller: Any) -> tuple[bool, str | None]:
    """Fail-closed check ensuring budget_controller exposes authentic A02 BudgetControllerContract members."""
    if budget_controller is None:
        return False, "SECURITY_DEPENDENCY_MISSING"
    if not callable(getattr(budget_controller, "consume_retrieve_evidence_step", None)):
        return False, "SECURITY_DEPENDENCY_MISSING"
    if not callable(getattr(budget_controller, "remaining_sec", None)):
        return False, "SECURITY_DEPENDENCY_MISSING"
    for int_attr in ("steps_used", "max_steps", "tokens_used", "max_tokens", "retrieve_evidence_steps_used"):
        val = getattr(budget_controller, int_attr, None)
        if not _is_strict_int(val):
            return False, "SECURITY_DEPENDENCY_MISSING"
    for num_attr in ("cost_usd_used", "max_cost_usd"):
        val = getattr(budget_controller, num_attr, None)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return False, "SECURITY_DEPENDENCY_MISSING"
    return True, None


class ModelAdapter(abc.ABC):
    """Minimal pluggable decision boundary decoupling AgentRuntime from model backends."""

    adapter_layer: str
    model_id: str
    supports_context_packet: bool = False

    @abc.abstractmethod
    def decide(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        budget_controller: Any | None = None,
    ) -> ModelDecision:
        """Return next structured ModelDecision from task spec and sanitized tool observations."""


class BlockedExternalModelAdapter(ModelAdapter):
    """Fail-closed Layer 2 placeholder guaranteeing zero external API calls and zero spend."""

    adapter_layer: str = "LAYER_2_EXTERNAL_HTTP_MODEL"
    supports_context_packet: bool = False

    def __init__(self, model_id: str = "layer2-blocked-external-model") -> None:
        self.model_id = model_id

    def decide(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        budget_controller: Any | None = None,
    ) -> ModelDecision:
        raise ExternalModelBlockedError(
            "Layer 2 external real model calls are strictly BLOCKED in P05 (cost_usd=0.0)",
            {
                "status": "BLOCKED",
                "adapter_layer": self.adapter_layer,
                "model_id": self.model_id,
                "task_id": task.task_id,
                "external_model_calls": 0,
                "total_cost_usd": 0.0,
                "reason": "REAL_MODEL_API_AND_PAID_EXPERIMENTS_PROHIBITED",
            },
        )


class BlockedUpstreamOmegaAdapter(ModelAdapter):
    """Fail-closed P03 upstream placeholder preserving D012 dual-upstream gate."""

    adapter_layer: str = "TARGET_OMEGA_ENGINE_GATED_BY_P03"
    supports_context_packet: bool = False

    def __init__(self, model_id: str = "project-omega-upstream-unknown") -> None:
        self.model_id = model_id

    def decide(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        budget_controller: Any | None = None,
    ) -> ModelDecision:
        raise ExternalModelBlockedError(
            "PROJECT Omega / PROJECT Omega-H engine adapter is BLOCKED / GATED BY P03 (D012)",
            {
                "status": "BLOCKED",
                "adapter_layer": self.adapter_layer,
                "model_id": self.model_id,
                "task_id": task.task_id,
                "upstream_omega_commit": "UNKNOWN",
                "upstream_omega_h_commit": "UNKNOWN",
                "adr_gate": "D012",
            },
        )


def resolve_effective_hard_cap_bytes(
    budget_controller: Any | None,
    *,
    pricing: Any | None = None,
) -> int:
    """Resolve effective_hard_cap_bytes = min(32768, budget.max_input_bytes, pricing.max_input_bytes).

    Queries A02 TaskBudgetController.effective_input_byte_cap(pricing=...) or max_input_bytes
    if provided, defaulting to R4 ModelPricing.max_input_bytes (32,000 bytes).
    """
    candidates: list[int] = []
    if budget_controller is not None:
        cap_fn = getattr(budget_controller, "effective_input_byte_cap", None)
        if callable(cap_fn):
            sig = inspect.signature(cap_fn)
            raw_cap = cap_fn(pricing=pricing) if (pricing is not None and "pricing" in sig.parameters) else cap_fn()
            if _is_strict_int(raw_cap) and raw_cap > 0:
                candidates.append(raw_cap)
        raw_attr = getattr(budget_controller, "max_input_bytes", None)
        if _is_strict_int(raw_attr) and raw_attr > 0:
            candidates.append(raw_attr)
    if pricing is not None:
        p_cap = getattr(pricing, "max_input_bytes", None)
        if _is_strict_int(p_cap) and p_cap > 0:
            candidates.append(p_cap)
    if not candidates:
        candidates.append(R4_DEFAULT_MAX_INPUT_BYTES)
    return compute_effective_hard_cap_bytes(min(candidates))


def _utf8_json_byte_len(payload: Any) -> int:
    return len(_canonical_json_bytes_strict(payload))


def _adapter_accepts_context_packet(adapter: ModelAdapter) -> bool:
    sig = inspect.signature(adapter.decide)
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == "context_packet" and param.kind in (
            inspect.Parameter.KEYWORD_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            return True
    return False


def _build_bounded_context_packet(
    *,
    context_manager: ContextManagerProtocol,
    task: TaskSpec,
    observations: list[dict[str, Any]],
    step_index: int,
    effective_hard_cap_bytes: int,
) -> dict[str, Any]:
    """Call real A04 ContextManager.build_context_packet(budget_max_input_bytes=...) and enforce byte cap."""
    build_fn = context_manager.build_context_packet
    sig = inspect.signature(build_fn)
    params = sig.parameters
    if "budget_max_input_bytes" in params:
        packet = build_fn(budget_max_input_bytes=effective_hard_cap_bytes)
    elif "hard_cap_bytes" in params:
        packet = build_fn(
            task=task,
            observations=observations,
            step_index=step_index,
            hard_cap_bytes=effective_hard_cap_bytes,
        )
    else:
        packet = build_fn(effective_hard_cap_bytes)

    if not isinstance(packet, dict):
        raise RuntimeContractError(
            f"ContextManager.build_context_packet must return dict, got {type(packet).__name__}"
        )
    serialized_bytes = _utf8_json_byte_len(packet)
    if serialized_bytes > effective_hard_cap_bytes:
        raise BudgetExceededError(
            "CONTEXT_PACKET_HARD_CAP_EXCEEDED",
            f"Serialized context_packet ({serialized_bytes} bytes) exceeds "
            f"effective_hard_cap_bytes ({effective_hard_cap_bytes} bytes)",
        )
    return packet


def invoke_model_adapter(
    *,
    adapter: ModelAdapter,
    task: TaskSpec,
    observations: list[dict[str, Any]],
    step_index: int,
    budget_controller: BudgetControllerProtocol,
    context_manager: ContextManagerProtocol | None = None,
    pricing: Any | None = None,
) -> tuple[ModelDecision, dict[str, Any]]:
    """Invoke ModelAdapter respecting R4 4-arg compatibility and gated context_packet delivery.

    Returns (decision, dispatch_metadata).
    """
    layer = str(getattr(adapter, "adapter_layer", "UNKNOWN"))
    if layer in BLOCKED_ADAPTER_LAYERS:
        raise ExternalModelBlockedError(
            f"Adapter layer {layer!r} is strictly BLOCKED in P05 (no live external/upstream calls)",
            {
                "status": "BLOCKED",
                "adapter_layer": layer,
                "model_id": str(getattr(adapter, "model_id", "unknown")),
                "task_id": task.task_id,
                "external_model_calls": 0,
                "total_cost_usd": 0.0,
            },
        )

    eff_pricing = pricing if pricing is not None else getattr(adapter, "pricing", None)
    effective_cap = resolve_effective_hard_cap_bytes(budget_controller, pricing=eff_pricing)
    wants_packet = bool(getattr(adapter, "supports_context_packet", False))

    if wants_packet and context_manager is not None:
        if not _adapter_accepts_context_packet(adapter):
            raise RuntimeContractError(
                "ADAPTER_MISSING_CONTEXT_PACKET_PARAM: adapter declares supports_context_packet=True "
                "but decide() does not accept keyword parameter 'context_packet'"
            )
        packet = _build_bounded_context_packet(
            context_manager=context_manager,
            task=task,
            observations=observations,
            step_index=step_index,
            effective_hard_cap_bytes=effective_cap,
        )
        decision = adapter.decide(
            task,
            observations,
            step_index,
            budget_controller=budget_controller,
            context_packet=packet,
        )
        meta = {
            "dispatch_mode": "CONTEXT_PACKET_KEYWORD_ONLY",
            "context_packet_used": True,
            "effective_hard_cap_bytes": effective_cap,
            "context_packet_bytes": _utf8_json_byte_len(packet),
        }
    else:
        decision = adapter.decide(
            task,
            observations,
            step_index,
            budget_controller=budget_controller,
        )
        meta = {
            "dispatch_mode": "LEGACY_4_ARG_OBSERVATIONS",
            "context_packet_used": False,
            "effective_hard_cap_bytes": effective_cap,
        }

    if not isinstance(decision, ModelDecision):
        raise RuntimeContractError(
            f"ModelAdapter.decide must return ModelDecision, got {type(decision).__name__}"
        )
    return decision, meta


def validate_evidence_id(evidence_id: Any, *, active_task_id: str) -> tuple[bool, str | None]:
    """Validate IC-C05 / IC01-GPT-01 evidence_id against trusted active_task_id without rewriting.

    Rules:
      - Real A04 evidence IDs preserve canonical `ev:<active_task_id>:<seq:04d+>` format
        (aligned strictly with A02 `parse_evidence_id`).
      - Cross-task `ev:<other_task_id>:<seq>` is rejected with RETRIEVE_EVIDENCE_CROSS_TASK_DENIED.
      - Path traversal (`..`), filesystem separators (`/`, `\\`), NUL/control chars, whitespace,
        non-canonical zero padding, or malformed colon formats are rejected with
        RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID.
      - Legacy non-colon local unit-test identifiers (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
        remain accepted only at the local format check; real A02 SecurityPolicy still enforces
        canonical `ev:<task_id>:<seq:04d+>` on all real runs.
    """
    if not isinstance(evidence_id, str) or not evidence_id or evidence_id != evidence_id.strip():
        return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"
    if len(evidence_id) > 128:
        return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"
    if (
        ".." in evidence_id
        or "/" in evidence_id
        or "\\" in evidence_id
        or "\x00" in evidence_id
        or any(ord(ch) < 32 or ord(ch) == 0x7F or ch.isspace() for ch in evidence_id)
    ):
        return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"

    if evidence_id.startswith("ev:"):
        if len(evidence_id) > 78:
            return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"
        parts = evidence_id.split(":")
        if len(parts) != 3:
            return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"
        _, embedded_task_id, seq_part = parts
        if not embedded_task_id or not _CANONICAL_EVIDENCE_SEQ_RE.fullmatch(seq_part):
            return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"
        seq_val = int(seq_part)
        if seq_val < 1 or seq_part != f"{seq_val:04d}":
            return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"
        if embedded_task_id != active_task_id:
            return False, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED"
        return True, None

    if ":" in evidence_id:
        return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"
    if not _SAFE_LEGACY_EVIDENCE_ID_RE.fullmatch(evidence_id):
        return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"
    return True, None


def _is_safe_evidence_id(evidence_id: Any, *, active_task_id: str | None = None) -> bool:
    if active_task_id is not None:
        ok, _ = validate_evidence_id(evidence_id, active_task_id=active_task_id)
        return ok
    if not isinstance(evidence_id, str) or not evidence_id or evidence_id != evidence_id.strip():
        return False
    if len(evidence_id) > 128:
        return False
    if (
        ".." in evidence_id
        or "/" in evidence_id
        or "\\" in evidence_id
        or "\x00" in evidence_id
        or any(ord(ch) < 32 or ord(ch) == 0x7F or ch.isspace() for ch in evidence_id)
    ):
        return False
    return True


def _is_evidence_slice_like(obj: Any) -> bool:
    return (
        not isinstance(obj, dict)
        and hasattr(obj, "evidence_id")
        and hasattr(obj, "source_sha256")
        and hasattr(obj, "excerpt_sha256")
        and hasattr(obj, "locator")
        and hasattr(obj, "content")
        and hasattr(obj, "byte_count")
    )


def _extract_budget_code_local(exc: BaseException) -> str:
    code = getattr(exc, "code", None) or getattr(exc, "error_code", None)
    if isinstance(code, str) and code:
        return code
    return type(exc).__name__.upper()


def _consume_single_retrieve_evidence_step_observed(
    *,
    task_id: str,
    decision_id: str,
    evidence_id: str,
    operation: str,
    budget_controller: BudgetControllerProtocol,
    requested_slice_bytes: int,
    effective_cap: int,
    pricing: Any | None,
    cancel_token: CancellationToken | None,
) -> tuple[bool, str | None, bool, BudgetStepObservation]:
    """Invoke authoritative A02 consume_retrieve_evidence_step(...) and observe authentic before/after deltas.

    IC01-GPT-02 & IC01-GPT-05 invariants:
      - NEVER uses a direct counter-mutation fallback (`steps_used += 1`); fails closed with
        `SECURITY_DEPENDENCY_MISSING` if `consume_retrieve_evidence_step` is missing.
      - Reads real `budget_controller.steps_used` and `budget_controller.retrieve_evidence_steps_used`
        strictly BEFORE and AFTER the authoritative call and computes deltas by subtraction.
      - Rejects anomalous consumption (e.g., returned without error yet delta != 1) fail-closed.
    """
    valid_bc, bc_err = _validate_real_budget_controller_binding(budget_controller)
    if not valid_bc:
        obs = _make_unchanged_observation(
            task_id=task_id,
            decision_id=decision_id,
            evidence_id=evidence_id,
            operation=operation,
            budget_controller=budget_controller,
            requested_slice_bytes=requested_slice_bytes,
            effective_hard_cap_bytes=effective_cap,
            consumption_outcome="DENIED_BEFORE_CONSUMPTION",
            diagnostic_code=bc_err,
        )
        return False, bc_err or "SECURITY_DEPENDENCY_MISSING", False, obs

    if cancel_token is not None and cancel_token.is_cancelled():
        reason = cancel_token.reason() or "TASK_CANCELLED"
        obs = _make_unchanged_observation(
            task_id=task_id,
            decision_id=decision_id,
            evidence_id=evidence_id,
            operation=operation,
            budget_controller=budget_controller,
            requested_slice_bytes=requested_slice_bytes,
            effective_hard_cap_bytes=effective_cap,
            consumption_outcome="CANCELLED_BEFORE_CONSUMPTION",
            diagnostic_code=reason,
        )
        return False, reason, False, obs

    consume_fn = budget_controller.consume_retrieve_evidence_step
    sig = inspect.signature(consume_fn)
    candidate_kwargs: dict[str, Any] = {
        "requested_slice_bytes": requested_slice_bytes,
        "pricing": pricing,
        "max_input_bytes": effective_cap,
        "cancel_token": cancel_token,
    }
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    call_kwargs = (
        candidate_kwargs
        if has_var_kw
        else {k: v for k, v in candidate_kwargs.items() if k in sig.parameters}
    )

    steps_before, rev_before = _read_real_budget_counters(budget_controller)
    assert steps_before is not None and rev_before is not None

    raised_exc: BaseException | None = None
    try:
        consume_fn(**call_kwargs)
    except Exception as exc:
        if isinstance(exc, SimulatedCrashInterrupt) or type(exc).__name__ == "SimulatedCrashInterrupt":
            raise
        raised_exc = exc

    steps_after, rev_after = _read_real_budget_counters(budget_controller)
    steps_delta = (steps_after - steps_before) if steps_after is not None else None
    rev_delta = (rev_after - rev_before) if rev_after is not None else None

    if raised_exc is not None:
        code = _extract_budget_code_local(raised_exc)
        was_consumed = bool((steps_delta or 0) > 0 or (rev_delta or 0) > 0)
        obs = BudgetStepObservation(
            task_id=task_id,
            decision_id=decision_id,
            evidence_id=evidence_id,
            operation=operation,
            controller_class=_controller_qualname(budget_controller),
            steps_used_before=steps_before,
            steps_used_after=steps_after,
            steps_used_delta=steps_delta,
            retrieve_evidence_steps_before=rev_before,
            retrieve_evidence_steps_after=rev_after,
            retrieve_evidence_steps_delta=rev_delta,
            requested_slice_bytes=requested_slice_bytes,
            effective_hard_cap_bytes=effective_cap,
            consumption_attempted=True,
            consumption_outcome=(
                "CANCELLED_BEFORE_CONSUMPTION" if code == "TASK_CANCELLED" and not was_consumed else "REJECTED_AT_CONSUMPTION"
            ),
            diagnostic_code=code,
        )
        return False, code, was_consumed, obs

    # Authoritative call succeeded: verify authentic delta == 1 on BOTH real counters (no no-op / no double-charge)
    if steps_delta != 1 or rev_delta != 1:
        obs = BudgetStepObservation(
            task_id=task_id,
            decision_id=decision_id,
            evidence_id=evidence_id,
            operation=operation,
            controller_class=_controller_qualname(budget_controller),
            steps_used_before=steps_before,
            steps_used_after=steps_after,
            steps_used_delta=steps_delta,
            retrieve_evidence_steps_before=rev_before,
            retrieve_evidence_steps_after=rev_after,
            retrieve_evidence_steps_delta=rev_delta,
            requested_slice_bytes=requested_slice_bytes,
            effective_hard_cap_bytes=effective_cap,
            consumption_attempted=True,
            consumption_outcome="ANOMALOUS_CONSUMPTION",
            diagnostic_code="RETRIEVE_EVIDENCE_BUDGET_CONSUMPTION_ANOMALY",
        )
        return False, "RETRIEVE_EVIDENCE_BUDGET_CONSUMPTION_ANOMALY", bool((steps_delta or 0) > 0), obs

    obs = BudgetStepObservation(
        task_id=task_id,
        decision_id=decision_id,
        evidence_id=evidence_id,
        operation=operation,
        controller_class=_controller_qualname(budget_controller),
        steps_used_before=steps_before,
        steps_used_after=steps_after,
        steps_used_delta=steps_delta,
        retrieve_evidence_steps_before=rev_before,
        retrieve_evidence_steps_after=rev_after,
        retrieve_evidence_steps_delta=rev_delta,
        requested_slice_bytes=requested_slice_bytes,
        effective_hard_cap_bytes=effective_cap,
        consumption_attempted=True,
        consumption_outcome="CONSUMED_PENDING_READ",
        diagnostic_code=None,
    )
    return True, None, True, obs


def _normalize_retrieved_evidence_result(
    *,
    raw_res: Any,
    task_id: str,
    evidence_id: str,
    operation: str,
    requested_max_bytes: int,
    effective_cap: int,
    context_manager: Any,
) -> tuple[dict[str, Any] | None, str | None]:
    """Normalize EvidenceSlice / list[EvidenceSlice] / dict while preserving authentic source_sha256.

    NEVER substitutes slice_sha256 for a missing or invalid source_sha256.
    """
    if _is_evidence_slice_like(raw_res) or isinstance(raw_res, list):
        slices = [raw_res] if _is_evidence_slice_like(raw_res) else list(raw_res)
        if not all(_is_evidence_slice_like(s) for s in slices):
            return None, "RETRIEVE_EVIDENCE_INVALID_RESPONSE"

        items: list[dict[str, Any]] = []
        total_byte_count = 0
        locators: list[str] = []
        excerpt_hashes: list[str] = []
        source_sha256: str | None = None

        for sl in slices:
            sl_eid = str(getattr(sl, "evidence_id", ""))
            if sl_eid != evidence_id:
                return None, "RETRIEVE_EVIDENCE_ID_MISMATCH"
            if getattr(sl, "trust_level", "UNTRUSTED_TOOL_DATA") != "UNTRUSTED_TOOL_DATA":
                return None, "RETRIEVE_EVIDENCE_UNTRUSTED_TAG_VIOLATION"
            if getattr(sl, "executable_as_instruction", False) is not False:
                return None, "RETRIEVE_EVIDENCE_UNTRUSTED_TAG_VIOLATION"

            sl_src_sha = getattr(sl, "source_sha256", None)
            if not _is_valid_sha256_hex(sl_src_sha):
                return None, "RETRIEVE_EVIDENCE_MISSING_SOURCE_SHA256"
            if source_sha256 is None:
                source_sha256 = sl_src_sha
            elif source_sha256 != sl_src_sha:
                return None, "RETRIEVE_EVIDENCE_SOURCE_SHA256_MISMATCH"

            sl_excerpt_sha = getattr(sl, "excerpt_sha256", None)
            if not _is_valid_sha256_hex(sl_excerpt_sha):
                return None, "RETRIEVE_EVIDENCE_INVALID_EXCERPT_SHA256"

            content = str(getattr(sl, "content", ""))
            actual_bytes = len(content.encode("utf-8"))
            reported_bc = getattr(sl, "byte_count", None)
            if isinstance(reported_bc, bool) or not isinstance(reported_bc, int) or reported_bc < 0:
                return None, "RETRIEVE_EVIDENCE_INVALID_BYTE_COUNT"
            byte_len = max(actual_bytes, reported_bc)
            total_byte_count += byte_len

            loc = str(getattr(sl, "locator", ""))
            locators.append(loc)
            excerpt_hashes.append(sl_excerpt_sha)
            items.append(
                {
                    "evidence_id": sl_eid,
                    "source_sha256": sl_src_sha,
                    "locator": loc,
                    "content": content,
                    "byte_count": byte_len,
                    "excerpt_sha256": sl_excerpt_sha,
                    "trust_level": "UNTRUSTED_TOOL_DATA",
                    "executable_as_instruction": False,
                }
            )

        source_byte_length: int | None = None
        ev_store = getattr(context_manager, "evidence_store", None)
        verify_fn = getattr(ev_store, "verify_record_on_disk", None)
        if callable(verify_fn):
            try:
                rec = verify_fn(evidence_id)
                cand_sha = getattr(rec, "raw_sha256", None)
                cand_bytes = getattr(rec, "raw_bytes", None)
                if not slices and _is_valid_sha256_hex(cand_sha):
                    source_sha256 = cand_sha
                if _is_strict_int(cand_bytes) and cand_bytes >= 0:
                    source_byte_length = cand_bytes
            except Exception:
                if not slices:
                    source_sha256 = None

        if not _is_valid_sha256_hex(source_sha256):
            return None, "RETRIEVE_EVIDENCE_MISSING_SOURCE_SHA256"

        if total_byte_count > effective_cap or total_byte_count > requested_max_bytes:
            return None, "RETRIEVE_EVIDENCE_RESPONSE_EXCEEDS_CAP"

        if len(excerpt_hashes) == 1:
            agg_excerpt_sha = excerpt_hashes[0]
            agg_locator: Any = locators[0]
        elif len(excerpt_hashes) > 1:
            agg_excerpt_sha = hashlib.sha256(_canonical_json_bytes_strict(excerpt_hashes)).hexdigest()
            agg_locator = f"multi_slice:{len(slices)}:[{','.join(locators)}]"
        else:
            agg_excerpt_sha = hashlib.sha256(b"").hexdigest()
            agg_locator = f"{operation}:0_hits"

        payload: dict[str, Any] = {
            "task_id": task_id,
            "evidence_id": evidence_id,
            "source_sha256": source_sha256,
            "locator": agg_locator,
            "excerpt_sha256": agg_excerpt_sha,
            "byte_length": total_byte_count,
            "slices": items,
        }
        canonical_sha = hashlib.sha256(_canonical_json_bytes_strict(payload)).hexdigest()
        full_source_returned = bool(source_byte_length is not None and total_byte_count == source_byte_length)
        return (
            {
                "task_id": task_id,
                "evidence_id": evidence_id,
                "operation": operation,
                "source_sha256": source_sha256,
                "source_byte_length": source_byte_length,
                "full_source_returned": full_source_returned,
                "excerpt_sha256": agg_excerpt_sha,
                "locator": agg_locator,
                "byte_length": total_byte_count,
                "returned_bytes": total_byte_count,
                "effective_hard_cap_bytes": effective_cap,
                "slice_sha256": canonical_sha,
                "non_m_reg": True,
                "trust_level": "UNTRUSTED_TOOL_DATA",
                "executable_as_instruction": False,
                "payload": payload,
            },
            None,
        )

    if isinstance(raw_res, dict):
        returned_task_id = raw_res.get("task_id")
        if returned_task_id is not None and str(returned_task_id) != task_id:
            return None, "RETRIEVE_EVIDENCE_CROSS_TASK_RESPONSE_BLOCKED"

        if raw_res.get("trust_level", "UNTRUSTED_TOOL_DATA") != "UNTRUSTED_TOOL_DATA":
            return None, "RETRIEVE_EVIDENCE_UNTRUSTED_TAG_VIOLATION"
        if raw_res.get("executable_as_instruction", False) is not False:
            return None, "RETRIEVE_EVIDENCE_UNTRUSTED_TAG_VIOLATION"

        src_sha = raw_res.get("source_sha256")
        if not _is_valid_sha256_hex(src_sha):
            return None, "RETRIEVE_EVIDENCE_MISSING_SOURCE_SHA256"

        try:
            serialized_bytes = _utf8_json_byte_len(raw_res)
        except (TypeError, ValueError):
            return None, "RETRIEVE_EVIDENCE_INVALID_RESPONSE"
        if serialized_bytes > effective_cap or serialized_bytes > requested_max_bytes:
            return None, "RETRIEVE_EVIDENCE_RESPONSE_EXCEEDS_CAP"

        explicit_bc = raw_res.get("byte_count", raw_res.get("byte_length"))
        if _is_strict_int(explicit_bc) and explicit_bc >= 0:
            byte_len = explicit_bc
            if byte_len > effective_cap or byte_len > requested_max_bytes:
                return None, "RETRIEVE_EVIDENCE_RESPONSE_EXCEEDS_CAP"
        else:
            byte_len = serialized_bytes

        canonical_sha = hashlib.sha256(_canonical_json_bytes_strict(raw_res)).hexdigest()
        return (
            {
                "task_id": task_id,
                "evidence_id": evidence_id,
                "operation": operation,
                "source_sha256": src_sha,
                "source_byte_length": raw_res.get("source_byte_length"),
                "full_source_returned": bool(raw_res.get("full_source_returned", False)),
                "excerpt_sha256": raw_res.get("excerpt_sha256"),
                "locator": raw_res.get("locator"),
                "byte_length": byte_len,
                "returned_bytes": serialized_bytes,
                "effective_hard_cap_bytes": effective_cap,
                "slice_sha256": canonical_sha,
                "non_m_reg": True,
                "trust_level": "UNTRUSTED_TOOL_DATA",
                "executable_as_instruction": False,
                "payload": raw_res,
            },
            None,
        )

    return None, "RETRIEVE_EVIDENCE_INVALID_RESPONSE"


def validate_and_execute_retrieve_evidence(
    *,
    decision: ModelDecision,
    adapter: ModelAdapter,
    task: TaskSpec,
    budget_controller: BudgetControllerProtocol,
    context_manager: ContextManagerProtocol | None,
    security_policy: SecurityPolicyProtocol | None = None,
    cancel_token: CancellationToken | None = None,
    meter_step: bool = True,
    decision_id: str | None = None,
    pricing: Any | None = None,
    task_terminal_state: Any = None,
) -> tuple[dict[str, Any] | None, str | None, bool, BudgetStepObservation]:
    """Enforce full IC01-GPT-01/02/05 RETRIEVE_EVIDENCE boundary and execute R0 same-task read.

    Returns `(untrusted_evidence_record, fail_closed_diagnostic_code, step_was_consumed, budget_observation)`.
    """
    trusted_task_id = task.task_id
    eff_decision_id = decision_id or f"dec:{trusted_task_id}:retrieve_evidence"
    eff_pricing = pricing if pricing is not None else getattr(adapter, "pricing", None)

    req_raw = decision.evidence_request
    if req_raw is None and isinstance(decision.structured_output, dict):
        req_raw = decision.structured_output
    raw_eid = req_raw.get("evidence_id") if isinstance(req_raw, dict) else None
    raw_eid_str = raw_eid if isinstance(raw_eid, str) else None
    raw_op = str(req_raw.get("operation", "fetch_lines")) if isinstance(req_raw, dict) else None

    def _deny_before_consume(
        code: str,
        *,
        req_bytes: int | None = None,
        eff_cap: int | None = None,
        outcome: str = "DENIED_BEFORE_CONSUMPTION",
    ) -> tuple[None, str, bool, BudgetStepObservation]:
        return (
            None,
            code,
            False,
            _make_unchanged_observation(
                task_id=trusted_task_id,
                decision_id=eff_decision_id,
                evidence_id=raw_eid_str,
                operation=raw_op,
                budget_controller=budget_controller,
                requested_slice_bytes=req_bytes,
                effective_hard_cap_bytes=eff_cap,
                consumption_outcome=outcome,
                diagnostic_code=code,
            ),
        )

    supports_packet = bool(getattr(adapter, "supports_context_packet", False))
    if not supports_packet or context_manager is None:
        return _deny_before_consume("INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE")

    if cancel_token is not None and cancel_token.is_cancelled():
        return _deny_before_consume(
            cancel_token.reason() or "TASK_CANCELLED",
            outcome="CANCELLED_BEFORE_CONSUMPTION",
        )

    if not isinstance(req_raw, dict):
        return _deny_before_consume("RETRIEVE_EVIDENCE_INVALID_REQUEST")

    # Trusted active task identity comes strictly from Runtime TaskSpec, NEVER model declaration (IC01-GPT-01)
    if "task_id" in req_raw and req_raw["task_id"] is not None:
        raw_req_task_id = str(req_raw["task_id"])
        if raw_req_task_id != trusted_task_id:
            return _deny_before_consume("RETRIEVE_EVIDENCE_CROSS_TASK_DENIED")
    else:
        raw_req_task_id = trusted_task_id

    eid_ok, eid_err = validate_evidence_id(raw_eid, active_task_id=trusted_task_id)
    if not eid_ok:
        return _deny_before_consume(eid_err or "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID")
    evidence_id_str = str(raw_eid)

    operation = str(req_raw.get("operation", "fetch_lines"))
    if operation not in ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS:
        return _deny_before_consume(f"RETRIEVE_EVIDENCE_FORBIDDEN_OPERATION:{operation}")

    # IC01-GPT-02: Mandatory real budget_controller binding (fail-closed)
    valid_bc, bc_err = _validate_real_budget_controller_binding(budget_controller)
    if not valid_bc:
        return _deny_before_consume(bc_err or "SECURITY_DEPENDENCY_MISSING")

    try:
        effective_cap = resolve_effective_hard_cap_bytes(budget_controller, pricing=eff_pricing)
    except Exception:
        return _deny_before_consume("RETRIEVE_EVIDENCE_INVALID_BUDGET_CONFIG")

    requested_max_bytes = req_raw.get("max_bytes", min(2048, effective_cap))
    if not _is_strict_int(requested_max_bytes) or requested_max_bytes <= 0:
        return _deny_before_consume("RETRIEVE_EVIDENCE_INVALID_MAX_BYTES", eff_cap=effective_cap)
    if requested_max_bytes > effective_cap:
        return _deny_before_consume(
            "RETRIEVE_EVIDENCE_EXCEEDS_EFFECTIVE_HARD_CAP",
            req_bytes=requested_max_bytes,
            eff_cap=effective_cap,
        )

    # Mandatory real security_policy binding (fail-closed SECURITY_DEPENDENCY_MISSING if absent)
    if security_policy is None or not callable(
        getattr(security_policy, "evaluate_retrieve_evidence_admission", None)
    ):
        return _deny_before_consume(
            "SECURITY_DEPENDENCY_MISSING",
            req_bytes=requested_max_bytes,
            eff_cap=effective_cap,
        )

    # Real remaining steps directly from bound budget_controller (ZERO fake +1 bump!)
    rem_fn = getattr(budget_controller, "remaining_steps", None)
    if callable(rem_fn):
        real_remaining_steps = int(rem_fn())
    else:
        real_remaining_steps = max(0, int(budget_controller.max_steps) - int(budget_controller.steps_used))

    if meter_step and real_remaining_steps <= 0:
        return _deny_before_consume(
            "MAX_STEPS_EXCEEDED",
            req_bytes=requested_max_bytes,
            eff_cap=effective_cap,
        )
    if float(budget_controller.remaining_sec()) <= 0.0:
        return _deny_before_consume(
            "TIMEOUT_EXCEEDED",
            req_bytes=requested_max_bytes,
            eff_cap=effective_cap,
        )

    # Phase A (Admission — read-only, ZERO consumption): call real A02 SecurityPolicy directly
    policy_fn = security_policy.evaluate_retrieve_evidence_admission
    a02_policy_kwargs: dict[str, Any] = {
        "supports_context_packet": supports_packet,
        "context_manager_attached": True,
        "active_task_id": trusted_task_id,
        "request_task_id": raw_req_task_id,
        "evidence_id": evidence_id_str,
        "requested_slice_bytes": requested_max_bytes,
        "remaining_steps": real_remaining_steps,
        "max_input_bytes": effective_cap,
        "pricing": eff_pricing,
        "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
        "mutates": False,
        "budget_controller": budget_controller,
        "context_manager": context_manager,
        "cancel_token": cancel_token,
        "task_terminal_state": task_terminal_state,
    }
    sig = inspect.signature(policy_fn)
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    if has_var_kw:
        call_kwargs = dict(a02_policy_kwargs)
    else:
        call_kwargs = {k: v for k, v in a02_policy_kwargs.items() if k in sig.parameters}
        if "effective_hard_cap_bytes" in sig.parameters:
            call_kwargs["effective_hard_cap_bytes"] = effective_cap
    try:
        policy_res = policy_fn(**call_kwargs)
    except Exception as exc:
        if isinstance(exc, SimulatedCrashInterrupt) or type(exc).__name__ == "SimulatedCrashInterrupt":
            raise
        return _deny_before_consume(
            f"RETRIEVE_EVIDENCE_POLICY_ERROR:{type(exc).__name__}",
            req_bytes=requested_max_bytes,
            eff_cap=effective_cap,
        )

    if isinstance(policy_res, tuple) and len(policy_res) >= 2:
        allowed, reason_code = bool(policy_res[0]), str(policy_res[1] or "RETRIEVE_EVIDENCE_POLICY_DENIED")
    elif hasattr(policy_res, "decision"):
        allowed = str(getattr(policy_res, "decision", "DENY")) == "ALLOW"
        reason_code = str(getattr(policy_res, "reason_code", "RETRIEVE_EVIDENCE_POLICY_DENIED"))
    else:
        return _deny_before_consume(
            "RETRIEVE_EVIDENCE_INVALID_POLICY_DECISION",
            req_bytes=requested_max_bytes,
            eff_cap=effective_cap,
        )
    if not allowed:
        return _deny_before_consume(
            reason_code,
            req_bytes=requested_max_bytes,
            eff_cap=effective_cap,
            outcome=("CANCELLED_BEFORE_CONSUMPTION" if reason_code == "TASK_CANCELLED" else "DENIED_BEFORE_CONSUMPTION"),
        )

    # Phase B (Consumption — strictly ONCE before actual read, with real before/after observation)
    if meter_step:
        ok_meter, meter_err, step_consumed, obs = _consume_single_retrieve_evidence_step_observed(
            task_id=trusted_task_id,
            decision_id=eff_decision_id,
            evidence_id=evidence_id_str,
            operation=operation,
            budget_controller=budget_controller,
            requested_slice_bytes=requested_max_bytes,
            effective_cap=effective_cap,
            pricing=eff_pricing,
            cancel_token=cancel_token,
        )
        if not ok_meter:
            return None, meter_err or "L2_BUDGET_EXCEEDED", step_consumed, obs
    else:
        step_consumed = False
        obs = _make_unchanged_observation(
            task_id=trusted_task_id,
            decision_id=eff_decision_id,
            evidence_id=evidence_id_str,
            operation=operation,
            budget_controller=budget_controller,
            requested_slice_bytes=requested_max_bytes,
            effective_hard_cap_bytes=effective_cap,
            consumption_outcome="ADMISSION_ONLY_NO_METER",
            diagnostic_code=None,
        )

    # Phase C (Read — ContextManager called with budget_controller=None & security_policy=None because
    # real A02 admission & single authoritative consumption already completed above)
    extra_params = {
        k: v for k, v in req_raw.items() if k not in {"task_id", "evidence_id", "operation", "max_bytes"}
    }
    if operation == "fetch_lines":
        extra_params.setdefault("start_line", 1)
        extra_params.setdefault("end_line", 20)

    retrieve_fn = context_manager.retrieve_evidence
    ret_sig = inspect.signature(retrieve_fn)
    try:
        if "supports_context_packet" in ret_sig.parameters:
            cm_kwargs: dict[str, Any] = {
                "supports_context_packet": True,
                "request_task_id": trusted_task_id,
                "budget_controller": None,
                "security_policy": None,
                "budget_max_input_bytes": effective_cap,
                "require_budget_controller": False,
                "max_bytes": requested_max_bytes,
                **extra_params,
            }
            if "cancel_token" in ret_sig.parameters:
                cm_kwargs["cancel_token"] = cancel_token
            if "task_terminal_state" in ret_sig.parameters:
                cm_kwargs["task_terminal_state"] = task_terminal_state
            if "pricing" in ret_sig.parameters and eff_pricing is not None:
                cm_kwargs["pricing"] = eff_pricing
            raw_res = retrieve_fn(operation, evidence_id_str, **cm_kwargs)
        else:
            raw_res = retrieve_fn(
                task_id=trusted_task_id,
                evidence_id=evidence_id_str,
                operation=operation,
                max_bytes=requested_max_bytes,
                params=extra_params,
            )
    except Exception as exc:
        if isinstance(exc, SimulatedCrashInterrupt) or type(exc).__name__ == "SimulatedCrashInterrupt":
            raise
        err_code = getattr(exc, "code", None) or getattr(exc, "error_code", None)
        final_code = str(err_code) if err_code else f"RETRIEVE_EVIDENCE_ERROR:{type(exc).__name__}"
        failed_obs = dataclasses.replace(
            obs,
            consumption_outcome="CONSUMED_BUT_READ_FAILED" if step_consumed else obs.consumption_outcome,
            diagnostic_code=final_code,
        )
        return None, final_code, step_consumed, failed_obs

    normalized, norm_err = _normalize_retrieved_evidence_result(
        raw_res=raw_res,
        task_id=trusted_task_id,
        evidence_id=evidence_id_str,
        operation=operation,
        requested_max_bytes=requested_max_bytes,
        effective_cap=effective_cap,
        context_manager=context_manager,
    )
    if norm_err is not None or normalized is None:
        final_code = norm_err or "RETRIEVE_EVIDENCE_INVALID_RESPONSE"
        failed_obs = dataclasses.replace(
            obs,
            consumption_outcome="CONSUMED_BUT_READ_FAILED" if step_consumed else obs.consumption_outcome,
            diagnostic_code=final_code,
        )
        return None, final_code, step_consumed, failed_obs

    final_obs = dataclasses.replace(
        obs,
        consumption_outcome="CONSUMED_AND_READ_OK" if step_consumed else obs.consumption_outcome,
        diagnostic_code=None,
    )
    normalized["decision_id"] = eff_decision_id
    normalized["budget_observation"] = final_obs.to_dict()
    return normalized, None, step_consumed, final_obs


__all__ = [
    "ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS",
    "BLOCKED_ADAPTER_LAYERS",
    "BlockedExternalModelAdapter",
    "BlockedUpstreamOmegaAdapter",
    "BudgetStepObservation",
    "ModelAdapter",
    "invoke_model_adapter",
    "resolve_effective_hard_cap_bytes",
    "validate_and_execute_retrieve_evidence",
    "validate_evidence_id",
]
