"""Pluggable ModelAdapter boundary with R4 4-arg compatibility and gated context_packet/RETRIEVE_EVIDENCE.

Implements A01.ModelAdapterBoundary per design/P04-PRE-A01/CONTRACT.json & P05-01-A01 T03:
  - Preserves R4 4-argument decide(task, observations, step_index, budget_controller=budget)
    whenever supports_context_packet is False or no ContextManager is attached.
  - Passes keyword-only context_packet ONLY when supports_context_packet is True AND a real
    ContextManager is attached.
  - Enforces effective_hard_cap_bytes = min(32768, budget.max_input_bytes) (R4 default 32000 B).
  - Strictly enforces RETRIEVE_EVIDENCE permissions (same-task, R0 read-only, step & L2 budget,
    effective_hard_cap_bytes, optional A02 SecurityPolicy admission, non-M_reg isolation).
  - Strictly prohibits live external model HTTP calls and paid experiments in P05-01-A01;
    Layer 2 and P03 PROJECT Omega/Omega-H remain fail-closed BLOCKED.
"""

from __future__ import annotations

import abc
import hashlib
import inspect
import json
from typing import Any

from omega_agent.contracts import (
    R4_DEFAULT_MAX_INPUT_BYTES,
    ModelDecision,
    TaskSpec,
    compute_effective_hard_cap_bytes,
)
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
            "Layer 2 external real model calls are strictly BLOCKED in P05-01-A01 (cost_usd=0.0)",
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
    return len(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8"))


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
    """Call attached ContextManager and strictly verify serialized payload <= effective_hard_cap_bytes."""
    packet = context_manager.build_context_packet(
        task=task,
        observations=observations,
        step_index=step_index,
        hard_cap_bytes=effective_hard_cap_bytes,
    )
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
            f"Adapter layer {layer!r} is strictly BLOCKED in P05-01-A01 (no live external/upstream calls)",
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


def _is_safe_evidence_id(evidence_id: Any) -> bool:
    if not isinstance(evidence_id, str) or not evidence_id.strip():
        return False
    stripped = evidence_id.strip()
    if len(stripped) > 128:
        return False
    # Reject path traversal, filesystem separators, or control characters
    if ".." in stripped or "/" in stripped or "\\" in stripped or "\x00" in stripped:
        return False
    return True


def validate_and_execute_retrieve_evidence(
    *,
    decision: ModelDecision,
    adapter: ModelAdapter,
    task: TaskSpec,
    budget_controller: BudgetControllerProtocol,
    context_manager: ContextManagerProtocol | None,
    security_policy: SecurityPolicyProtocol | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Enforce full T03 RETRIEVE_EVIDENCE admission boundary and execute R0 same-task read.

    Returns (untrusted_evidence_record, None) on admission + bounded read success,
    or (None, fail_closed_diagnostic_code) on any policy/permission/budget violation.
    """
    supports_packet = bool(getattr(adapter, "supports_context_packet", False))
    if not supports_packet or context_manager is None:
        return None, "INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE"

    req_raw = decision.evidence_request
    if req_raw is None and isinstance(decision.structured_output, dict):
        req_raw = decision.structured_output
    if not isinstance(req_raw, dict):
        return None, "RETRIEVE_EVIDENCE_INVALID_REQUEST"

    req_task_id = str(req_raw.get("task_id", task.task_id))
    if req_task_id != task.task_id:
        return None, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED"

    evidence_id = req_raw.get("evidence_id")
    if not _is_safe_evidence_id(evidence_id):
        return None, "RETRIEVE_EVIDENCE_INVALID_EVIDENCE_ID"

    operation = str(req_raw.get("operation", "fetch_lines"))
    if operation not in ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS:
        return None, f"RETRIEVE_EVIDENCE_FORBIDDEN_OPERATION:{operation}"

    effective_cap = resolve_effective_hard_cap_bytes(budget_controller)
    requested_max_bytes = req_raw.get("max_bytes", min(2048, effective_cap))
    if (
        isinstance(requested_max_bytes, bool)
        or not isinstance(requested_max_bytes, int)
        or requested_max_bytes <= 0
    ):
        return None, "RETRIEVE_EVIDENCE_INVALID_MAX_BYTES"
    if requested_max_bytes > effective_cap:
        return None, "RETRIEVE_EVIDENCE_EXCEEDS_EFFECTIVE_HARD_CAP"

    # Step & L2 wall-clock budget checks (RETRIEVE_EVIDENCE already consumed 1 step in runtime loop)
    if budget_controller.remaining_sec() <= 0.0:
        return None, "TIMEOUT_EXCEEDED"
    remaining_steps_after_decision = max(0, int(budget_controller.max_steps) - int(budget_controller.steps_used))

    if security_policy is not None and callable(
        getattr(security_policy, "evaluate_retrieve_evidence_admission", None)
    ):
        policy_fn = security_policy.evaluate_retrieve_evidence_admission
        all_policy_kwargs: dict[str, Any] = {
            "supports_context_packet": supports_packet,
            "context_manager_attached": True,
            "request_task_id": req_task_id,
            "active_task_id": task.task_id,
            "evidence_id": str(evidence_id),
            "requested_slice_bytes": requested_max_bytes,
            "effective_hard_cap_bytes": effective_cap,
            "remaining_steps": remaining_steps_after_decision + 1,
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
            return None, f"RETRIEVE_EVIDENCE_POLICY_ERROR:{type(exc).__name__}"

        if isinstance(policy_res, tuple) and len(policy_res) >= 2:
            allowed, reason_code = bool(policy_res[0]), str(policy_res[1] or "RETRIEVE_EVIDENCE_POLICY_DENIED")
        elif hasattr(policy_res, "decision"):
            allowed = str(getattr(policy_res, "decision", "DENY")) == "ALLOW"
            reason_code = str(getattr(policy_res, "reason_code", "RETRIEVE_EVIDENCE_POLICY_DENIED"))
        else:
            return None, "RETRIEVE_EVIDENCE_INVALID_POLICY_DECISION"
        if not allowed:
            return None, reason_code

    extra_params = {
        k: v for k, v in req_raw.items() if k not in {"task_id", "evidence_id", "operation", "max_bytes"}
    }
    try:
        slice_payload = context_manager.retrieve_evidence(
            task_id=task.task_id,
            evidence_id=str(evidence_id),
            operation=operation,
            max_bytes=requested_max_bytes,
            params=extra_params,
        )
    except Exception as exc:
        if isinstance(exc, SimulatedCrashInterrupt) or type(exc).__name__ == "SimulatedCrashInterrupt":
            raise
        err_code = getattr(exc, "code", None) or getattr(exc, "error_code", None)
        return None, str(err_code) if err_code else f"RETRIEVE_EVIDENCE_ERROR:{type(exc).__name__}"
    if not isinstance(slice_payload, dict):
        return None, "RETRIEVE_EVIDENCE_INVALID_RESPONSE"

    # Cross-task safety re-check on returned payload if task_id is embedded
    returned_task_id = slice_payload.get("task_id")
    if returned_task_id is not None and str(returned_task_id) != task.task_id:
        return None, "RETRIEVE_EVIDENCE_CROSS_TASK_RESPONSE_BLOCKED"

    returned_bytes = _utf8_json_byte_len(slice_payload)
    if returned_bytes > effective_cap or returned_bytes > requested_max_bytes:
        return None, "RETRIEVE_EVIDENCE_RESPONSE_EXCEEDS_CAP"

    canonical_sha = hashlib.sha256(
        json.dumps(slice_payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    return (
        {
            "task_id": task.task_id,
            "evidence_id": str(evidence_id),
            "operation": operation,
            "returned_bytes": returned_bytes,
            "effective_hard_cap_bytes": effective_cap,
            "slice_sha256": canonical_sha,
            "non_m_reg": True,
            "trust_level": "UNTRUSTED_TOOL_DATA",
            "executable_as_instruction": False,
            "payload": slice_payload,
        },
        None,
    )


__all__ = [
    "ALLOWED_RETRIEVE_EVIDENCE_OPERATIONS",
    "BLOCKED_ADAPTER_LAYERS",
    "BlockedExternalModelAdapter",
    "BlockedUpstreamOmegaAdapter",
    "ModelAdapter",
    "invoke_model_adapter",
    "resolve_effective_hard_cap_bytes",
    "validate_and_execute_retrieve_evidence",
]
