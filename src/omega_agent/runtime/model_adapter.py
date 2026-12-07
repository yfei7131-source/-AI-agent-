"""Pluggable ModelAdapter boundary with R4 4-arg compatibility and gated context_packet/RETRIEVE_EVIDENCE.

Implements A01.ModelAdapterBoundary per design/P04-PRE-A01/CONTRACT.json, P05-01-A01 T03,
and P05-IC01-A01 source-level convergence (IC-C03, IC-C04, IC-C05):
  - Preserves R4 4-argument decide(task, observations, step_index, budget_controller=budget)
    whenever supports_context_packet is False or no ContextManager is attached.
  - Passes keyword-only context_packet ONLY when supports_context_packet is True AND a real
    ContextManager is attached, calling real A04 ContextManager.build_context_packet(budget_max_input_bytes=...).
  - Enforces effective_hard_cap_bytes = min(32768, budget.max_input_bytes) (R4 default 32000 B)
    using compact canonical UTF-8 JSON measurement matching A02/A04/A05.
  - Strictly enforces RETRIEVE_EVIDENCE permissions (same-task trusted identity, R0 read-only,
    ev:<task_id>:<seq> validation, single-step metering via real A02 consume_retrieve_evidence_step
    BEFORE the read, effective_hard_cap_bytes, optional A02 SecurityPolicy admission, non-M_reg
    isolation, authentic source_sha256/excerpt_sha256/locator/byte_length preservation with ZERO
    slice_sha256 fallback).
  - Strictly prohibits live external model HTTP calls and paid experiments;
    Layer 2 and P03 PROJECT Omega/Omega-H remain fail-closed BLOCKED.
"""

from __future__ import annotations

import abc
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


def resolve_effective_hard_cap_bytes(budget_controller: Any | None) -> int:
    """Resolve effective_hard_cap_bytes = min(32768, budget.max_input_bytes).

    Queries A02 BudgetController.effective_input_byte_cap() or max_input_bytes
    if provided, defaulting to R4 ModelPricing.max_input_bytes (32,000 bytes).
    """
    budget_cap: int | None = None
    if budget_controller is not None:
        cap_fn = getattr(budget_controller, "effective_input_byte_cap", None)
        if callable(cap_fn):
            raw_cap = cap_fn()
            if isinstance(raw_cap, int) and not isinstance(raw_cap, bool):
                budget_cap = raw_cap
        if budget_cap is None:
            raw_attr = getattr(budget_controller, "max_input_bytes", None)
            if isinstance(raw_attr, int) and not isinstance(raw_attr, bool):
                budget_cap = raw_attr
    if budget_cap is None:
        budget_cap = R4_DEFAULT_MAX_INPUT_BYTES
    return compute_effective_hard_cap_bytes(budget_cap)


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
        # Backward compatibility for test-only doubles still exposing legacy kwargs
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
) -> tuple[ModelDecision, dict[str, Any]]:
    """Invoke ModelAdapter respecting R4 4-arg compatibility and gated context_packet delivery.

    Returns (decision, dispatch_metadata).
    """
    layer = str(getattr(adapter, "adapter_layer", "UNKNOWN"))
    if layer in BLOCKED_ADAPTER_LAYERS:
        # Fail closed even if a custom adapter sets a blocked layer without raising itself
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

    effective_cap = resolve_effective_hard_cap_bytes(budget_controller)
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
        # Strict R4 legacy 4-argument dispatch: zero signature break on legacy adapters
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
    """Validate IC-C05 evidence_id against trusted active_task_id.

    Rules (IC-C05):
      - Real A04 evidence IDs preserve `ev:<active_task_id>:<digits>` format.
      - Cross-task `ev:<other_task_id>:<digits>` is rejected with RETRIEVE_EVIDENCE_CROSS_TASK_DENIED.
      - Path traversal (`..`), filesystem separators (`/`, `\\`), NUL/control chars, whitespace,
        or malformed colon formats are rejected with RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID.
      - Legacy unit-test safe identifiers without colons (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
        are accepted only when free of traversal/separators.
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
        or any(ord(ch) < 32 or ch.isspace() for ch in evidence_id)
    ):
        return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"

    if evidence_id.startswith("ev:"):
        parts = evidence_id.split(":")
        if len(parts) != 3:
            return False, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"
        _, embedded_task_id, seq_part = parts
        if not embedded_task_id or not seq_part or not seq_part.isdigit():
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
        or any(ord(ch) < 32 or ch.isspace() for ch in evidence_id)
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


def _meter_single_retrieve_evidence_step(
    *,
    budget_controller: BudgetControllerProtocol,
    requested_slice_bytes: int,
    effective_cap: int,
    cancel_token: CancellationToken | None,
) -> tuple[bool, str | None, bool]:
    """Perform single-count RETRIEVE_EVIDENCE budget metering BEFORE the actual read (IC-C04).

    Uses real A02 TaskBudgetController.consume_retrieve_evidence_step(...) when available so
    cancellation, timeout, max_steps, L2 tokens/cost, and effective_hard_cap_bytes are checked
    atomically and steps_used is incremented EXACTLY ONCE (never double-counted).

    Returns (allowed, diagnostic_code, step_was_consumed).
    """
    if cancel_token is not None and cancel_token.is_cancelled():
        return False, cancel_token.reason() or "TASK_CANCELLED", False

    consume_fn = getattr(budget_controller, "consume_retrieve_evidence_step", None)
    if callable(consume_fn):
        sig = inspect.signature(consume_fn)
        call_kwargs: dict[str, Any] = {"requested_slice_bytes": requested_slice_bytes}
        if "cancel_token" in sig.parameters:
            call_kwargs["cancel_token"] = cancel_token
        try:
            consume_fn(**call_kwargs)
        except Exception as exc:
            if isinstance(exc, SimulatedCrashInterrupt) or type(exc).__name__ == "SimulatedCrashInterrupt":
                raise
            return False, _extract_budget_code_local(exc), False
        return True, None, True

    # Fallback for minimal BudgetControllerProtocol implementations without consume_retrieve_evidence_step
    try:
        budget_controller.check_time_and_steps()
    except Exception as exc:
        if isinstance(exc, SimulatedCrashInterrupt) or type(exc).__name__ == "SimulatedCrashInterrupt":
            raise
        return False, _extract_budget_code_local(exc), False

    if budget_controller.remaining_sec() <= 0.0:
        return False, "TIMEOUT_EXCEEDED", False
    if requested_slice_bytes > effective_cap:
        return False, "RETRIEVE_EVIDENCE_EXCEEDS_EFFECTIVE_HARD_CAP", False
    if int(budget_controller.steps_used) >= int(budget_controller.max_steps):
        return False, "MAX_STEPS_EXCEEDED", False
    budget_controller.steps_used = int(budget_controller.steps_used) + 1
    if hasattr(budget_controller, "retrieve_evidence_steps_used"):
        budget_controller.retrieve_evidence_steps_used = int(
            getattr(budget_controller, "retrieve_evidence_steps_used", 0)
        ) + 1
    return True, None, True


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

        if not slices:
            # Empty search result: obtain authentic on-disk raw_sha256 from evidence_store; never fake it
            ev_store = getattr(context_manager, "evidence_store", None)
            verify_fn = getattr(ev_store, "verify_record_on_disk", None)
            if callable(verify_fn):
                try:
                    rec = verify_fn(evidence_id)
                    cand = getattr(rec, "raw_sha256", None)
                    if _is_valid_sha256_hex(cand):
                        source_sha256 = cand
                except Exception:
                    source_sha256 = None
            if not _is_valid_sha256_hex(source_sha256):
                return None, "RETRIEVE_EVIDENCE_MISSING_SOURCE_SHA256"

        if total_byte_count > effective_cap or total_byte_count > requested_max_bytes:
            return None, "RETRIEVE_EVIDENCE_RESPONSE_EXCEEDS_CAP"

        payload: dict[str, Any] = {
            "task_id": task_id,
            "evidence_id": evidence_id,
            "source_sha256": source_sha256,
            "locator": locators[0] if len(locators) == 1 else locators,
            "excerpt_sha256": excerpt_hashes[0] if len(excerpt_hashes) == 1 else excerpt_hashes,
            "byte_length": total_byte_count,
            "slices": items,
        }
        canonical_sha = hashlib.sha256(_canonical_json_bytes_strict(payload)).hexdigest()
        return (
            {
                "task_id": task_id,
                "evidence_id": evidence_id,
                "operation": operation,
                "source_sha256": source_sha256,
                "excerpt_sha256": payload["excerpt_sha256"],
                "locator": payload["locator"],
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
            # Fail closed: NEVER substitute slice_sha256 for missing/invalid source_sha256
            return None, "RETRIEVE_EVIDENCE_MISSING_SOURCE_SHA256"

        try:
            serialized_bytes = _utf8_json_byte_len(raw_res)
        except (TypeError, ValueError):
            return None, "RETRIEVE_EVIDENCE_INVALID_RESPONSE"
        if serialized_bytes > effective_cap or serialized_bytes > requested_max_bytes:
            return None, "RETRIEVE_EVIDENCE_RESPONSE_EXCEEDS_CAP"

        explicit_bc = raw_res.get("byte_count", raw_res.get("byte_length"))
        if isinstance(explicit_bc, int) and not isinstance(explicit_bc, bool) and explicit_bc >= 0:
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
) -> tuple[dict[str, Any] | None, str | None, bool]:
    """Enforce full T03/IC-C04/IC-C05 RETRIEVE_EVIDENCE boundary and execute R0 same-task read.

    Single-step metering contract (IC-C04):
      - When `meter_step=True` (the default used by AgentRuntime), this function meters the
        RETRIEVE_EVIDENCE decision step EXACTLY ONCE BEFORE the actual read via real A02
        `budget_controller.consume_retrieve_evidence_step(...)` (checking cancel, timeout,
        max_steps, L2 tokens/cost, and effective_hard_cap_bytes) and invokes real A04
        `context_manager.retrieve_evidence(..., budget_controller=None, require_budget_controller=False)`
        so ContextManager NEVER double-increments `steps_used` and no fake budget view is needed.

    Returns `(untrusted_evidence_record, fail_closed_diagnostic_code, step_was_consumed)`.
    """
    supports_packet = bool(getattr(adapter, "supports_context_packet", False))
    if not supports_packet or context_manager is None:
        return None, "INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE", False

    if cancel_token is not None and cancel_token.is_cancelled():
        return None, cancel_token.reason() or "TASK_CANCELLED", False

    req_raw = decision.evidence_request
    if req_raw is None and isinstance(decision.structured_output, dict):
        req_raw = decision.structured_output
    if not isinstance(req_raw, dict):
        return None, "RETRIEVE_EVIDENCE_INVALID_REQUEST", False

    # Trusted active task identity comes strictly from TaskSpec, never model claims (IC-C05)
    trusted_task_id = task.task_id
    if "task_id" in req_raw and req_raw["task_id"] is not None:
        if str(req_raw["task_id"]) != trusted_task_id:
            return None, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED", False

    evidence_id = req_raw.get("evidence_id")
    eid_ok, eid_err = validate_evidence_id(evidence_id, active_task_id=trusted_task_id)
    if not eid_ok:
        return None, eid_err or "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID", False
    evidence_id_str = str(evidence_id)

    operation = str(req_raw.get("operation", "fetch_lines"))
    if operation not in ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS:
        return None, f"RETRIEVE_EVIDENCE_FORBIDDEN_OPERATION:{operation}", False

    effective_cap = resolve_effective_hard_cap_bytes(budget_controller)
    requested_max_bytes = req_raw.get("max_bytes", min(2048, effective_cap))
    if (
        isinstance(requested_max_bytes, bool)
        or not isinstance(requested_max_bytes, int)
        or requested_max_bytes <= 0
    ):
        return None, "RETRIEVE_EVIDENCE_INVALID_MAX_BYTES", False
    if requested_max_bytes > effective_cap:
        return None, "RETRIEVE_EVIDENCE_EXCEEDS_EFFECTIVE_HARD_CAP", False

    # Real remaining steps BEFORE consuming this single RETRIEVE_EVIDENCE step (NO fake +1 bump!)
    real_remaining_steps = max(0, int(budget_controller.max_steps) - int(budget_controller.steps_used))
    if meter_step and real_remaining_steps <= 0:
        return None, "MAX_STEPS_EXCEEDED", False
    if budget_controller.remaining_sec() <= 0.0:
        return None, "TIMEOUT_EXCEEDED", False

    # Optional A02 SecurityPolicy admission check (with authoritative trusted active_task_id)
    if security_policy is not None and callable(
        getattr(security_policy, "evaluate_retrieve_evidence_admission", None)
    ):
        policy_fn = security_policy.evaluate_retrieve_evidence_admission
        all_policy_kwargs: dict[str, Any] = {
            "supports_context_packet": supports_packet,
            "context_manager_attached": True,
            "request_task_id": trusted_task_id,
            "active_task_id": trusted_task_id,
            "evidence_id": evidence_id_str,
            "requested_slice_bytes": requested_max_bytes,
            "effective_hard_cap_bytes": effective_cap,
            "max_input_bytes": effective_cap,
            "remaining_steps": real_remaining_steps,
            "cancel_token": cancel_token,
        }
        sig = inspect.signature(policy_fn)
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        call_kwargs = (
            all_policy_kwargs
            if has_var_kw
            else {k: v for k, v in all_policy_kwargs.items() if k in sig.parameters}
        )
        try:
            policy_res = policy_fn(**call_kwargs)
        except Exception as exc:
            if isinstance(exc, SimulatedCrashInterrupt) or type(exc).__name__ == "SimulatedCrashInterrupt":
                raise
            return None, f"RETRIEVE_EVIDENCE_POLICY_ERROR:{type(exc).__name__}", False

        if isinstance(policy_res, tuple) and len(policy_res) >= 2:
            allowed, reason_code = bool(policy_res[0]), str(policy_res[1] or "RETRIEVE_EVIDENCE_POLICY_DENIED")
        elif hasattr(policy_res, "decision"):
            allowed = str(getattr(policy_res, "decision", "DENY")) == "ALLOW"
            reason_code = str(getattr(policy_res, "reason_code", "RETRIEVE_EVIDENCE_POLICY_DENIED"))
        else:
            return None, "RETRIEVE_EVIDENCE_INVALID_POLICY_DECISION", False
        if not allowed:
            return None, reason_code, False

    # IC-C04: Single-step budget metering strictly BEFORE the actual read operation
    step_consumed = False
    if meter_step:
        ok_meter, meter_err, step_consumed = _meter_single_retrieve_evidence_step(
            budget_controller=budget_controller,
            requested_slice_bytes=requested_max_bytes,
            effective_cap=effective_cap,
            cancel_token=cancel_token,
        )
        if not ok_meter:
            return None, meter_err or "L2_BUDGET_EXCEEDED", step_consumed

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
            # Direct real A04 ContextManager.retrieve_evidence invocation (zero adapter / zero double-count)
            raw_res = retrieve_fn(
                operation,
                evidence_id_str,
                supports_context_packet=True,
                request_task_id=trusted_task_id,
                budget_controller=None,
                security_policy=None,  # Already enforced once above with trusted active_task_id
                budget_max_input_bytes=effective_cap,
                require_budget_controller=False,  # Single-step metering already completed via A02 above
                max_bytes=requested_max_bytes,
                **extra_params,
            )
        else:
            # Backward compatibility for test-only doubles using keyword-only signature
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
        return None, str(err_code) if err_code else f"RETRIEVE_EVIDENCE_ERROR:{type(exc).__name__}", step_consumed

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
        return None, norm_err or "RETRIEVE_EVIDENCE_INVALID_RESPONSE", step_consumed
    return normalized, None, step_consumed


__all__ = [
    "ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS",
    "BLOCKED_ADAPTER_LAYERS",
    "BlockedExternalModelAdapter",
    "BlockedUpstreamOmegaAdapter",
    "ModelAdapter",
    "invoke_model_adapter",
    "resolve_effective_hard_cap_bytes",
    "validate_and_execute_retrieve_evidence",
    "validate_evidence_id",
]
