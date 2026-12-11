"""Pre-call resource budget reservation, proven token upper bound & batch circuit breaker implementing A02.BudgetControllerContract (1.0.0-candidate).

Inherited from R4 `experiments/P02-01/runner/budget.py` and hardened for P05:
- Immutable L2 hard ceilings (`100_000` tokens, `USD 0.50`, `300.0s` wall-clock).
- Enforces `effective_hard_cap_bytes = min(32768, budget.max_input_bytes)` (`32,000` bytes under R4 default
  pricing) so A02's stricter serialized UTF-8 byte cap ALWAYS wins over A04's 32,768-byte reference cap.
- Pure-stdlib proven byte-level prompt token upper bound:
      actual_prompt_tokens <= len(utf8_payload_bytes) + 16 * len(messages) + 64
  Fails closed (`BudgetEstimationError`) on unregistered models, unverified tokenizer modes, non-text /
  multimodal payloads, `n != 1`, and unknown payload keys INCLUDING provider-native `'tools'` (`IC01-CF-08`
  gate MUST NOT be lifted without a formal mathematical proof).
- Strictly separates conservative pre-call reservations (`reserved_*`) and anomalous-billing fallback charges
  (`anomalous_fallback_*`) from real provider-settled metering (`actual_settled_*`) so estimates NEVER
  masquerade as actual usage.
- Crash-continuous end-to-end wall clock (`max(prior_elapsed + mono_delta, wall_time - started_epoch_sec)`)
  and persisted `max_retries` (`consume_retry_if_pending`).
- Supports `RETRIEVE_EVIDENCE` step/byte/L2 metering and cooperative `CancellationToken` checks.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import math
import time
from typing import Any

from ._protocols import (
    INTERFACE_VERSIONS,
    CancellationTokenProtocol,
    check_cancel_token,
)

INTERFACE_ID = "A02.BudgetControllerContract"
INTERFACE_VERSION = INTERFACE_VERSIONS[INTERFACE_ID]

L2_HARD_MAX_TOKENS = 100_000
L2_HARD_MAX_COST_USD = 0.50
L2_HARD_MAX_TIMEOUT_SEC = 300.0

A04_CONTEXT_REFERENCE_CAP_BYTES = 32_768
R4_DEFAULT_MAX_INPUT_BYTES = 32_000

PER_MESSAGE_FRAMING_UPPER_BOUND = 16
REQUEST_ENVELOPE_FRAMING_UPPER_BOUND = 64

VERIFIED_TOKEN_BOUND_MODES = frozenset(
    {
        "byte_bpe_utf8_1to1_upper_bound",
        "deterministic_mock_zero_cost",
    }
)

# IC01-CF-08: Provider-native 'tools', 'tool_choice', 'functions', etc. remain STRICTLY excluded
# (fail-closed UNMETERED_PAYLOAD_FIELDS) until a formal byte-level token upper-bound proof is accepted.
_ALLOWED_PAYLOAD_KEYS = frozenset(
    {
        "model",
        "messages",
        "temperature",
        "top_p",
        "max_tokens",
        "max_completion_tokens",
        "response_format",
        "stop",
        "seed",
        "n",
        "modalities",
    }
)


class BudgetExceededError(RuntimeError):
    """Raised BEFORE any model or tool call when budget, wall-clock time, or cancellation fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class BudgetEstimationError(BudgetExceededError):
    """Raised when pricing or token upper bounds cannot be reliably computed (fail-closed)."""


class AnomalousBillingError(BudgetExceededError):
    """Raised when provider returns missing, negative, boolean, or cap-breaching usage data."""


class BatchCircuitBreakerError(BudgetExceededError):
    """Raised when Layer 2 batch task count (<=6) or total USD (<=0.50) cap would be exceeded."""


class BudgetLifecycleError(BudgetExceededError):
    """Raised on invalid controller lifecycle transition or work dispatched after termination."""


class BudgetLifecycleState(str, Enum):
    """Bounded object-level lifecycle state for TaskBudgetController (MR-01 Wave 1A).

    Irreversible two-state terminal lifecycle (`ACTIVE -> TERMINATED`).
    Suspend/resume and cross-process checkpoint lifecycle migration are intentionally deferred.
    """

    ACTIVE = "ACTIVE"
    TERMINATED = "TERMINATED"


@dataclass(frozen=True)
class ModelPricing:
    model_id: str
    usd_per_1k_prompt: float
    usd_per_1k_completion: float
    max_input_bytes: int = R4_DEFAULT_MAX_INPUT_BYTES
    max_output_tokens: int = 1024
    token_bound_mode: str = "byte_bpe_utf8_1to1_upper_bound"


# Trusted pricing catalog inherited verbatim from R4.
# Unknown models or unverified token bound modes are rejected fail-closed (no unestimated paid calls).
TRUSTED_MODEL_PRICING: dict[str, ModelPricing] = {
    "deterministic-scripted-v0.1": ModelPricing(
        model_id="deterministic-scripted-v0.1",
        usd_per_1k_prompt=0.0,
        usd_per_1k_completion=0.0,
        max_input_bytes=64_000,
        max_output_tokens=2048,
        token_bound_mode="deterministic_mock_zero_cost",
    ),
    "loopback-protocol-test": ModelPricing(
        model_id="loopback-protocol-test",
        usd_per_1k_prompt=0.001,
        usd_per_1k_completion=0.002,
        max_input_bytes=24_000,
        max_output_tokens=512,
        token_bound_mode="byte_bpe_utf8_1to1_upper_bound",
    ),
    "gpt-4o-mini": ModelPricing(
        model_id="gpt-4o-mini",
        usd_per_1k_prompt=0.00015,
        usd_per_1k_completion=0.00060,
        max_input_bytes=32_000,
        max_output_tokens=1024,
        token_bound_mode="byte_bpe_utf8_1to1_upper_bound",
    ),
    "gemini-2.5-flash": ModelPricing(
        model_id="gemini-2.5-flash",
        usd_per_1k_prompt=0.00030,
        usd_per_1k_completion=0.00250,
        max_input_bytes=32_000,
        max_output_tokens=1024,
        token_bound_mode="byte_bpe_utf8_1to1_upper_bound",
    ),
}


def effective_hard_cap_bytes(
    max_input_bytes: int | None = None,
    *,
    pricing: ModelPricing | None = None,
) -> int:
    """Compute effective_hard_cap_bytes = min(32768, budget.max_input_bytes) (A01 Field Matrix rule).

    Under R4 default pricing (`32_000` bytes), returns `32_000`; stricter A02 cap ALWAYS wins.
    """
    if pricing is not None:
        raw_cap = pricing.max_input_bytes
    elif max_input_bytes is not None:
        raw_cap = max_input_bytes
    else:
        raw_cap = R4_DEFAULT_MAX_INPUT_BYTES
    if type(raw_cap) is not int or raw_cap <= 0:
        raise ValueError(f"max_input_bytes must be a positive int, got {raw_cap!r}")
    return min(A04_CONTEXT_REFERENCE_CAP_BYTES, raw_cap)


def compute_proven_prompt_token_upper_bound(
    payload: dict[str, Any],
    pricing: ModelPricing,
) -> tuple[int, int]:
    """Validate payload meterability and compute proven byte-level prompt token upper bound.

    Returns (utf8_payload_bytes, proven_prompt_token_upper_bound).
    Fails closed with BudgetEstimationError if payload contains non-text/multimodal content,
    unsupported amplification fields (`n != 1`, provider-native `tools`/audio/reasoning), or
    unverified tokenizer mode.
    """
    if not isinstance(pricing, ModelPricing):
        raise BudgetEstimationError(
            "BUDGET_ESTIMATION_UNAVAILABLE",
            "Refusing call: ModelPricing instance required",
        )
    if pricing.token_bound_mode not in VERIFIED_TOKEN_BOUND_MODES:
        raise BudgetEstimationError(
            "UNVERIFIED_TOKEN_METERING_MODE",
            f"Refusing call: unsupported token_bound_mode={pricing.token_bound_mode!r}",
        )
    if not isinstance(payload, dict):
        raise BudgetEstimationError("UNMETERABLE_PAYLOAD", "Model request payload must be a JSON object")

    unknown_keys = set(payload.keys()) - _ALLOWED_PAYLOAD_KEYS
    if unknown_keys:
        raise BudgetEstimationError(
            "UNMETERED_PAYLOAD_FIELDS",
            f"Fail-closed: un-metered payload fields present: {sorted(unknown_keys)}",
        )

    n_val = payload.get("n", 1)
    if type(n_val) is not int or n_val != 1:
        raise BudgetEstimationError(
            "UNSUPPORTED_MULTI_CHOICE_N",
            f"Fail-closed: only n=1 is metered safely, got n={n_val!r}",
        )

    modalities = payload.get("modalities")
    if modalities is not None:
        if not isinstance(modalities, list) or any(m != "text" for m in modalities):
            raise BudgetEstimationError(
                "UNMETERABLE_NON_TEXT_MODALITY",
                f"Fail-closed: non-text modalities cannot be byte-bounded: {modalities!r}",
            )

    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        raise BudgetEstimationError("UNMETERABLE_MESSAGES", "Payload must contain non-empty messages list")

    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            raise BudgetEstimationError("UNMETERABLE_MESSAGE_ITEM", f"Message[{idx}] must be an object")
        role = msg.get("role")
        content = msg.get("content")
        if not isinstance(role, str) or not role.strip():
            raise BudgetEstimationError("UNMETERABLE_MESSAGE_ROLE", f"Message[{idx}] missing valid role")
        if not isinstance(content, str):
            raise BudgetEstimationError(
                "UNMETERABLE_NON_TEXT_CONTENT",
                f"Fail-closed: Message[{idx}].content must be plain UTF-8 str (non-text/multimodal refused)",
            )
        extra_msg_keys = set(msg.keys()) - {"role", "content", "name"}
        if extra_msg_keys:
            raise BudgetEstimationError(
                "UNMETERABLE_MESSAGE_FIELDS",
                f"Fail-closed: Message[{idx}] has un-metered fields: {sorted(extra_msg_keys)}",
            )

    try:
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise BudgetEstimationError(
            "UNSERIALIZABLE_PAYLOAD",
            f"Payload failed strict UTF-8 JSON encoding: {exc}",
        ) from exc

    payload_bytes = len(encoded)
    if payload_bytes > pricing.max_input_bytes:
        raise BudgetExceededError(
            "INPUT_SIZE_LIMIT_EXCEEDED",
            f"Serialized UTF-8 payload ({payload_bytes} bytes) exceeds max_input_bytes ({pricing.max_input_bytes})",
        )

    # Proven conservative upper bound: <= 1 token per UTF-8 byte + framing upper bound
    upper_bound_tokens = (
        payload_bytes + (PER_MESSAGE_FRAMING_UPPER_BOUND * len(messages)) + REQUEST_ENVELOPE_FRAMING_UPPER_BOUND
    )
    return payload_bytes, upper_bound_tokens


@dataclass(frozen=True)
class BudgetReservation:
    """Conservative pre-call upper-bound reservation (NEVER treated as actual settled metering)."""

    reserved_prompt_tokens: int
    reserved_completion_tokens: int
    reserved_usd: float
    token_bound_mode: str = "byte_bpe_utf8_1to1_upper_bound"
    is_estimate_only: bool = True


@dataclass
class BatchCircuitBreaker:
    """Hardcoded Layer 2 batch safety cap (<= 6 tasks, <= USD 0.50). Not a payment authorization."""

    max_tasks: int = 6
    max_total_usd: float = L2_HARD_MAX_COST_USD
    tasks_started: int = 0
    spent_usd: float = 0.0
    reserved_usd: float = 0.0
    actual_settled_usd: float = 0.0
    anomalous_fallback_usd: float = 0.0

    def __post_init__(self) -> None:
        if type(self.max_tasks) is not int or self.max_tasks <= 0 or self.max_tasks > 6:
            raise ValueError("Hardcoded Layer 2 circuit breaker requires 1 <= max_tasks <= 6")
        if (
            isinstance(self.max_total_usd, bool)
            or not isinstance(self.max_total_usd, (int, float))
            or not math.isfinite(self.max_total_usd)
            or self.max_total_usd <= 0.0
            or self.max_total_usd > L2_HARD_MAX_COST_USD
        ):
            raise ValueError(f"Hardcoded Layer 2 circuit breaker requires 0 < max_total_usd <= {L2_HARD_MAX_COST_USD}")
        self.max_total_usd = float(self.max_total_usd)

    @property
    def total_cost_usd(self) -> float:
        return round(self.spent_usd, 6)

    @property
    def remaining_usd(self) -> float:
        return round(max(0.0, self.max_total_usd - self.spent_usd - self.reserved_usd), 6)

    def check_before_task(self) -> None:
        if self.tasks_started >= self.max_tasks:
            raise BatchCircuitBreakerError(
                "BATCH_MAX_TASKS_EXCEEDED",
                f"Batch task cap reached: {self.tasks_started}/{self.max_tasks}",
            )
        if round(self.spent_usd + self.reserved_usd, 6) >= self.max_total_usd:
            raise BatchCircuitBreakerError(
                "BATCH_MAX_USD_EXCEEDED",
                f"Batch USD cap reached: {self.spent_usd:.4f}/{self.max_total_usd:.2f}",
            )
        self.tasks_started += 1

    def reserve(self, amount_usd: float) -> None:
        if isinstance(amount_usd, bool) or not isinstance(amount_usd, (int, float)) or amount_usd < 0 or not math.isfinite(amount_usd):
            raise ValueError("Negative or non-finite reservation disallowed")
        if round(self.spent_usd + self.reserved_usd + amount_usd, 6) > self.max_total_usd:
            raise BatchCircuitBreakerError(
                "BATCH_PRECALL_USD_EXCEEDED",
                f"Pre-call reservation USD {amount_usd:.4f} exceeds batch remaining USD {self.remaining_usd:.4f}",
            )
        self.reserved_usd = round(self.reserved_usd + float(amount_usd), 6)

    def reconcile(
        self,
        reserved_amount: float,
        actual_amount: float,
        *,
        is_anomalous_fallback: bool = False,
    ) -> None:
        self.reserved_usd = round(max(0.0, self.reserved_usd - float(reserved_amount)), 6)
        settled = max(0.0, float(actual_amount))
        self.spent_usd = round(self.spent_usd + settled, 6)
        if is_anomalous_fallback:
            self.anomalous_fallback_usd = round(self.anomalous_fallback_usd + settled, 6)
        else:
            self.actual_settled_usd = round(self.actual_settled_usd + settled, 6)
        if self.spent_usd > self.max_total_usd:
            raise BatchCircuitBreakerError(
                "BATCH_ACTUAL_USD_EXCEEDED",
                f"Batch USD cap exceeded after settlement: {self.spent_usd:.4f} > {self.max_total_usd:.2f}",
            )

    def release(self, reserved_amount: float) -> None:
        self.reserved_usd = round(max(0.0, self.reserved_usd - float(reserved_amount)), 6)


class TaskBudgetController:
    """Unified per-task budget tracker shared across planning, tools, retries & crash recovery.

    End-to-end wall-clock duration:
    Tracks BOTH monotonic process elapsed time AND persisted wall-clock origin `started_epoch_sec`
    so crashes, downtime, process restarts, and recovery time are NEVER dropped or reset.

    Metering truthfulness:
    `reserved_tokens`/`reserved_usd` track pre-call conservative upper bounds only;
    `actual_settled_tokens`/`actual_settled_usd` track verified provider-reported usage only;
    `anomalous_fallback_tokens`/`anomalous_fallback_usd` track fail-closed reservation penalties
    charged when provider billing is missing/invalid/anomalous.
    """

    INTERFACE_ID = INTERFACE_ID
    INTERFACE_VERSION = INTERFACE_VERSION

    def __init__(
        self,
        *,
        max_steps: int,
        timeout_sec: float,
        max_tokens: int = L2_HARD_MAX_TOKENS,
        max_cost_usd: float = L2_HARD_MAX_COST_USD,
        max_retries: int = 3,
        prior_elapsed_sec: float = 0.0,
        started_epoch_sec: float | None = None,
        steps_used: int = 0,
        tokens_used: int = 0,
        cost_usd_used: float = 0.0,
        retries_used: int = 0,
        failed_attempts_used: int = 0,
        pending_error_retry: bool = False,
        batch_breaker: BatchCircuitBreaker | None = None,
        actual_settled_tokens: int | None = None,
        actual_settled_usd: float | None = None,
        anomalous_fallback_tokens: int = 0,
        anomalous_fallback_usd: float = 0.0,
        retrieve_evidence_steps_used: int = 0,
        max_input_bytes: int = R4_DEFAULT_MAX_INPUT_BYTES,
    ) -> None:
        if type(max_steps) is not int or max_steps <= 0:
            raise ValueError(f"max_steps must be a positive int, got {max_steps!r}")
        if type(max_tokens) is not int or max_tokens > L2_HARD_MAX_TOKENS or max_tokens <= 0:
            raise ValueError(f"max_tokens must be in 1..{L2_HARD_MAX_TOKENS}")
        if (
            isinstance(max_cost_usd, bool)
            or not isinstance(max_cost_usd, (int, float))
            or not math.isfinite(max_cost_usd)
            or max_cost_usd > L2_HARD_MAX_COST_USD
            or max_cost_usd <= 0.0
        ):
            raise ValueError(f"max_cost_usd must be in (0, {L2_HARD_MAX_COST_USD}]")
        if (
            isinstance(timeout_sec, bool)
            or not isinstance(timeout_sec, (int, float))
            or not math.isfinite(timeout_sec)
            or timeout_sec > L2_HARD_MAX_TIMEOUT_SEC
            or timeout_sec <= 0.0
        ):
            raise ValueError(f"timeout_sec must be in (0, {L2_HARD_MAX_TIMEOUT_SEC}]")
        if type(max_retries) is not int or max_retries < 0:
            raise ValueError(f"max_retries must be a non-negative int, got {max_retries!r}")
        if (
            isinstance(prior_elapsed_sec, bool)
            or not isinstance(prior_elapsed_sec, (int, float))
            or not math.isfinite(prior_elapsed_sec)
            or prior_elapsed_sec < 0.0
        ):
            raise ValueError(f"prior_elapsed_sec must be non-negative finite float, got {prior_elapsed_sec!r}")
        if type(steps_used) is not int or steps_used < 0:
            raise ValueError(f"steps_used must be a non-negative int, got {steps_used!r}")
        if type(tokens_used) is not int or tokens_used < 0:
            raise ValueError(f"tokens_used must be a non-negative int, got {tokens_used!r}")
        if type(retries_used) is not int or retries_used < 0:
            raise ValueError(f"retries_used must be a non-negative int, got {retries_used!r}")
        if type(failed_attempts_used) is not int or failed_attempts_used < 0:
            raise ValueError(f"failed_attempts_used must be a non-negative int, got {failed_attempts_used!r}")
        if type(retrieve_evidence_steps_used) is not int or retrieve_evidence_steps_used < 0:
            raise ValueError(
                f"retrieve_evidence_steps_used must be a non-negative int, got {retrieve_evidence_steps_used!r}"
            )
        if type(max_input_bytes) is not int or max_input_bytes <= 0:
            raise ValueError(f"max_input_bytes must be a positive int, got {max_input_bytes!r}")

        self.max_steps = max_steps
        self.timeout_sec = float(timeout_sec)
        self.max_tokens = max_tokens
        self.max_cost_usd = float(max_cost_usd)
        self.max_retries = max_retries
        self.max_input_bytes = max_input_bytes
        self.prior_elapsed_sec = float(prior_elapsed_sec)
        now_epoch = time.time()
        self.started_epoch_sec = float(started_epoch_sec) if started_epoch_sec is not None else now_epoch
        self.steps_used = steps_used
        self.tokens_used = tokens_used
        self.cost_usd_used = round(float(cost_usd_used), 6)
        self.retries_used = retries_used
        self.failed_attempts_used = failed_attempts_used
        self.pending_error_retry = bool(pending_error_retry)
        self.reserved_tokens = 0
        self.reserved_usd = 0.0
        self.anomalous_fallback_tokens = int(anomalous_fallback_tokens)
        self.anomalous_fallback_usd = round(float(anomalous_fallback_usd), 6)
        self.actual_settled_tokens = (
            int(actual_settled_tokens)
            if actual_settled_tokens is not None
            else max(0, self.tokens_used - self.anomalous_fallback_tokens)
        )
        self.actual_settled_usd = (
            round(float(actual_settled_usd), 6)
            if actual_settled_usd is not None
            else round(max(0.0, self.cost_usd_used - self.anomalous_fallback_usd), 6)
        )
        self.retrieve_evidence_steps_used = int(retrieve_evidence_steps_used)
        self.ordinary_steps_used = 0
        self.batch_breaker = batch_breaker
        self._start_mono = time.perf_counter()
        self._outstanding_reservations = 0
        self._lifecycle_state = BudgetLifecycleState.ACTIVE
        self._terminal_reason: str | None = None
        self._terminated_at_epoch_sec: float | None = None
        self._terminal_elapsed_sec: float | None = None
        self._termination_event_count = 0

    @classmethod
    def from_budget(cls, budget: Any, **kwargs: Any) -> "TaskBudgetController":
        """Construct from an A01/R4 `Budget` dataclass without importing A01 `contracts.py`."""
        return cls(
            max_steps=budget.max_steps,
            timeout_sec=budget.timeout_sec,
            max_tokens=budget.max_tokens,
            max_cost_usd=budget.max_cost_usd,
            max_retries=budget.max_retries,
            **kwargs,
        )

    def effective_input_byte_cap(
        self,
        pricing: ModelPricing | None = None,
        *,
        max_input_bytes: int | None = None,
    ) -> int:
        caps = [A04_CONTEXT_REFERENCE_CAP_BYTES, self.max_input_bytes]
        if pricing is not None:
            if not isinstance(pricing, ModelPricing) or type(pricing.max_input_bytes) is not int or pricing.max_input_bytes <= 0:
                raise ValueError(f"Invalid ModelPricing: {pricing!r}")
            caps.append(pricing.max_input_bytes)
        if max_input_bytes is not None:
            if type(max_input_bytes) is not int or max_input_bytes <= 0:
                raise ValueError(f"max_input_bytes must be a positive int, got {max_input_bytes!r}")
            caps.append(max_input_bytes)
        return min(caps)

    def remaining_steps(self) -> int:
        return max(0, self.max_steps - self.steps_used)

    def elapsed_sec(self) -> float:
        mono_total = self.prior_elapsed_sec + (time.perf_counter() - self._start_mono)
        wall_total = max(0.0, time.time() - self.started_epoch_sec)
        return round(max(mono_total, wall_total), 4)

    def remaining_sec(self) -> float:
        return round(self.timeout_sec - self.elapsed_sec(), 4)

    def remaining_tokens(self) -> int:
        return max(0, self.max_tokens - self.tokens_used - self.reserved_tokens)

    def remaining_usd(self) -> float:
        return round(max(0.0, self.max_cost_usd - self.cost_usd_used - self.reserved_usd), 6)

    def remaining_retries(self) -> int:
        return max(0, self.max_retries - self.retries_used)

    @property
    def lifecycle_state(self) -> BudgetLifecycleState:
        return self._lifecycle_state

    @property
    def is_active(self) -> bool:
        return self._lifecycle_state is BudgetLifecycleState.ACTIVE

    @property
    def is_terminated(self) -> bool:
        return self._lifecycle_state is BudgetLifecycleState.TERMINATED

    @property
    def terminal_reason(self) -> str | None:
        return self._terminal_reason

    @property
    def terminated_at_epoch_sec(self) -> float | None:
        return self._terminated_at_epoch_sec

    @property
    def has_outstanding_reservations(self) -> bool:
        return (
            self._outstanding_reservations > 0
            or self.reserved_tokens > 0
            or self.reserved_usd > 0.0
        )

    def lifecycle_status(self) -> dict[str, Any]:
        """Read-only lifecycle and settlement audit snapshot (always permitted after termination)."""
        return {
            "lifecycle_state": self._lifecycle_state.value,
            "is_active": self.is_active,
            "is_terminated": self.is_terminated,
            "terminal_reason": self._terminal_reason,
            "terminated_at_epoch_sec": self._terminated_at_epoch_sec,
            "terminal_elapsed_sec": self._terminal_elapsed_sec,
            "outstanding_reservations": self._outstanding_reservations,
            "reserved_tokens": self.reserved_tokens,
            "reserved_usd": self.reserved_usd,
            "termination_event_count": self._termination_event_count,
        }

    def _require_active(self, operation: str) -> None:
        if self._lifecycle_state is not BudgetLifecycleState.ACTIVE:
            raise BudgetLifecycleError(
                "BUDGET_CONTROLLER_TERMINATED",
                f"Refusing {operation}: TaskBudgetController is already {self._lifecycle_state.value} "
                f"(reason={self._terminal_reason!r})",
            )

    def terminate(self, *, reason: str = "COMPLETED") -> dict[str, Any]:
        """Irreversibly terminate this TaskBudgetController once all reservations are resolved.

        - Blocks transition with `BudgetLifecycleError` if any reservation is still outstanding
          or if reservation accounting is inconsistent (preserving all counters and state).
        - Repeat calls on an already-TERMINATED controller are idempotent and NEVER reset
          historical metering counters, original `terminal_reason`, or `terminated_at_epoch_sec`.
        """
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"termination reason must be a non-empty string, got {reason!r}")
        if self._lifecycle_state is BudgetLifecycleState.TERMINATED:
            self._termination_event_count += 1
            return self.lifecycle_status()
        if self._outstanding_reservations < 0 or self.reserved_tokens < 0 or self.reserved_usd < 0.0:
            raise BudgetLifecycleError(
                "BUDGET_LIFECYCLE_ACCOUNTING_CONFLICT",
                f"Cannot terminate controller with inconsistent negative reservation state "
                f"(outstanding={self._outstanding_reservations}, reserved_tokens={self.reserved_tokens}, "
                f"reserved_usd={self.reserved_usd})",
            )
        if self.has_outstanding_reservations:
            raise BudgetLifecycleError(
                "BUDGET_TERMINATION_BLOCKED_OUTSTANDING_RESERVATION",
                f"Cannot terminate controller while reservations remain unresolved "
                f"(outstanding={self._outstanding_reservations}, reserved_tokens={self.reserved_tokens}, "
                f"reserved_usd={self.reserved_usd})",
            )
        self._lifecycle_state = BudgetLifecycleState.TERMINATED
        self._terminal_reason = reason.strip()
        self._terminated_at_epoch_sec = round(time.time(), 6)
        self._terminal_elapsed_sec = self.elapsed_sec()
        self._termination_event_count = 1
        return self.lifecycle_status()

    def finalize(self, *, reason: str = "FINALIZED") -> dict[str, Any]:
        """Alias for `terminate()` implementing irreversible object-level finalization."""
        return self.terminate(reason=reason)

    def retire(self, *, reason: str = "RETIRED") -> dict[str, Any]:
        """Alias for `terminate()` implementing irreversible object-level retirement."""
        return self.terminate(reason=reason)

    def transition_lifecycle(self, target_state: BudgetLifecycleState | str, *, reason: str = "TERMINATED") -> dict[str, Any]:
        """Validated lifecycle transition helper (explicitly forbids reactivation from TERMINATED)."""
        if isinstance(target_state, BudgetLifecycleState):
            target = target_state
        elif isinstance(target_state, str) and target_state in (
            BudgetLifecycleState.ACTIVE.value,
            BudgetLifecycleState.TERMINATED.value,
        ):
            target = BudgetLifecycleState(target_state)
        else:
            raise BudgetLifecycleError(
                "BUDGET_LIFECYCLE_INVALID_TRANSITION",
                f"Unsupported target lifecycle state: {target_state!r}",
            )
        if target is BudgetLifecycleState.ACTIVE:
            if self._lifecycle_state is BudgetLifecycleState.TERMINATED:
                raise BudgetLifecycleError(
                    "BUDGET_LIFECYCLE_REACTIVATION_FORBIDDEN",
                    "Irreversible lifecycle violation: TERMINATED TaskBudgetController cannot be reactivated",
                )
            return self.lifecycle_status()
        return self.terminate(reason=reason)

    def metering_summary(self) -> dict[str, Any]:
        """Return explicit separation between actual provider-settled usage, anomalous penalties, and reservations."""
        return {
            "actual_settled_tokens": self.actual_settled_tokens,
            "actual_settled_usd": self.actual_settled_usd,
            "anomalous_fallback_tokens": self.anomalous_fallback_tokens,
            "anomalous_fallback_usd": self.anomalous_fallback_usd,
            "reserved_tokens_estimate_only": self.reserved_tokens,
            "reserved_usd_estimate_only": self.reserved_usd,
            "total_budget_consumed_tokens": self.tokens_used,
            "total_budget_consumed_usd": self.cost_usd_used,
            "ordinary_steps_used": self.ordinary_steps_used,
            "retrieve_evidence_steps_used": self.retrieve_evidence_steps_used,
            "lifecycle_state": self._lifecycle_state.value,
            "estimates_never_counted_as_actual": True,
        }

    def to_checkpoint(self) -> dict[str, Any]:
        return {
            "started_epoch_sec": round(self.started_epoch_sec, 6),
            "prior_elapsed_sec": self.elapsed_sec(),
            "steps_used": self.steps_used,
            "tokens_used": self.tokens_used,
            "cost_usd_used": self.cost_usd_used,
            "actual_settled_tokens": self.actual_settled_tokens,
            "actual_settled_usd": self.actual_settled_usd,
            "anomalous_fallback_tokens": self.anomalous_fallback_tokens,
            "anomalous_fallback_usd": self.anomalous_fallback_usd,
            "max_retries": self.max_retries,
            "retries_used": self.retries_used,
            "failed_attempts_used": self.failed_attempts_used,
            "pending_error_retry": self.pending_error_retry,
            "retrieve_evidence_steps_used": self.retrieve_evidence_steps_used,
            "max_input_bytes": self.max_input_bytes,
        }

    def _check_cancel(self, cancel_token: CancellationTokenProtocol | None) -> None:
        cancelled, reason = check_cancel_token(cancel_token)
        if cancelled:
            raise BudgetExceededError("TASK_CANCELLED", f"Task cancelled before budget dispatch: {reason}")

    def check_time_and_steps(
        self,
        *,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> None:
        self._require_active("check_time_and_steps")
        self._check_cancel(cancel_token)
        if self.remaining_sec() <= 0.0:
            raise BudgetExceededError("TIMEOUT_EXCEEDED", f"Wall-clock timeout {self.timeout_sec}s exceeded")
        if self.steps_used >= self.max_steps:
            raise BudgetExceededError("MAX_STEPS_EXCEEDED", f"Step cap {self.max_steps} reached")

    def consume_ordinary_step(
        self,
        *,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> int:
        """Unified ordinary step accounting entry point (MR-01 Wave 1A / UC02-REQ-01 subset).

        Enforces ACTIVE lifecycle, cancellation, wall-clock timeout, step cap, and L2 ceilings.
        Increments `steps_used` and `ordinary_steps_used` by 1 on success; zero mutation on rejection.
        """
        self._require_active("consume_ordinary_step")
        self.check_time_and_steps(cancel_token=cancel_token)
        if (
            self.tokens_used > self.max_tokens
            or self.tokens_used > L2_HARD_MAX_TOKENS
            or self.cost_usd_used > self.max_cost_usd
            or self.cost_usd_used > L2_HARD_MAX_COST_USD
        ):
            raise BudgetExceededError("L2_BUDGET_EXCEEDED", "Refusing ordinary step after L2 budget exhaustion")
        self.steps_used += 1
        self.ordinary_steps_used += 1
        return self.steps_used

    def consume_retry_if_pending(self) -> bool:
        """Enforce runtime max_retries hard cap BEFORE dispatching a retry tool call."""
        self._require_active("consume_retry_if_pending")
        if not self.pending_error_retry:
            return False
        if self.retries_used >= self.max_retries:
            raise BudgetExceededError(
                "MAX_RETRIES_EXCEEDED",
                f"Retry cap {self.max_retries} exhausted (retries_used={self.retries_used}, failed_attempts={self.failed_attempts_used})",
            )
        self.retries_used += 1
        self.pending_error_retry = False
        return True

    def record_tool_error(self) -> None:
        """Record a failed tool attempt; marks next tool call as a retry requiring budget slot."""
        self._require_active("record_tool_error")
        self.failed_attempts_used += 1
        self.pending_error_retry = True

    def record_tool_success(self) -> None:
        """Clear pending retry flag once a tool call succeeds or is idempotently reconciled."""
        self._require_active("record_tool_success")
        self.pending_error_retry = False

    def precheck_tool_call(
        self,
        requested_timeout_sec: float = 30.0,
        *,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> float:
        self._require_active("precheck_tool_call")
        self._check_cancel(cancel_token)
        rem = self.remaining_sec()
        if rem <= 0.0:
            raise BudgetExceededError("TIMEOUT_EXCEEDED", "Refusing tool side effect after task timeout")
        if self.tokens_used > self.max_tokens or self.cost_usd_used > self.max_cost_usd:
            raise BudgetExceededError("L2_BUDGET_EXCEEDED", "Refusing tool side effect after budget exhaustion")
        return max(0.2, min(float(requested_timeout_sec), rem))

    def consume_retrieve_evidence_step(
        self,
        *,
        requested_slice_bytes: int,
        pricing: ModelPricing | None = None,
        max_input_bytes: int | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> int:
        """Enforce step, L2 ceiling, cancellation, timeout & effective_hard_cap_bytes for R0 RETRIEVE_EVIDENCE (T03).

        Single authoritative metering entry point for RETRIEVE_EVIDENCE:
          - Allows the exact last legal step (`steps_used == max_steps - 1`).
          - Fails closed (`MAX_STEPS_EXCEEDED`) once `steps_used >= max_steps` with zero state mutation.
          - Enforces cancellation, wall-clock timeout, L2 token/cost ceilings, and `min(32768, max_input_bytes)`.
          - Atomically increments `steps_used += 1` and `retrieve_evidence_steps_used += 1` exactly once.
        """
        self.check_time_and_steps(cancel_token=cancel_token)
        if (
            self.tokens_used > self.max_tokens
            or self.tokens_used > L2_HARD_MAX_TOKENS
            or self.cost_usd_used > self.max_cost_usd
            or self.cost_usd_used > L2_HARD_MAX_COST_USD
        ):
            raise BudgetExceededError("L2_BUDGET_EXCEEDED", "Refusing RETRIEVE_EVIDENCE after L2 budget exhaustion")
        try:
            cap = self.effective_input_byte_cap(pricing=pricing, max_input_bytes=max_input_bytes)
        except ValueError as exc:
            raise BudgetEstimationError("BUDGET_ESTIMATION_INVALID", str(exc)) from exc
        if type(requested_slice_bytes) is not int or requested_slice_bytes <= 0:
            raise BudgetExceededError(
                "RETRIEVE_EVIDENCE_INVALID_SLICE",
                f"requested_slice_bytes must be a positive int, got {requested_slice_bytes!r}",
            )
        if requested_slice_bytes > cap:
            raise BudgetExceededError(
                "RETRIEVE_EVIDENCE_CAP_EXCEEDED",
                f"Requested evidence slice ({requested_slice_bytes} bytes) exceeds effective_hard_cap_bytes ({cap})",
            )
        self.steps_used += 1
        self.retrieve_evidence_steps_used += 1
        return cap

    def precheck_and_reserve_model_call(
        self,
        *,
        pricing: ModelPricing | None,
        payload: dict[str, Any] | None = None,
        prompt_bytes: int | None = None,
        message_count: int = 2,
        requested_max_output_tokens: int | None = None,
        cancel_token: CancellationTokenProtocol | None = None,
    ) -> BudgetReservation:
        self.check_time_and_steps(cancel_token=cancel_token)
        if pricing is None or not isinstance(pricing, ModelPricing):
            raise BudgetEstimationError(
                "BUDGET_ESTIMATION_UNAVAILABLE",
                "Refusing model call: no trusted ModelPricing registered for model",
            )
        if (
            isinstance(pricing.usd_per_1k_prompt, bool)
            or isinstance(pricing.usd_per_1k_completion, bool)
            or not math.isfinite(pricing.usd_per_1k_prompt)
            or not math.isfinite(pricing.usd_per_1k_completion)
            or pricing.usd_per_1k_prompt < 0
            or pricing.usd_per_1k_completion < 0
        ):
            raise BudgetEstimationError("BUDGET_ESTIMATION_INVALID", "Negative or non-finite pricing is invalid")
        if pricing.token_bound_mode not in VERIFIED_TOKEN_BOUND_MODES:
            raise BudgetEstimationError(
                "UNVERIFIED_TOKEN_METERING_MODE",
                f"Refusing model call: unverified token_bound_mode={pricing.token_bound_mode!r}",
            )

        if payload is not None:
            _, est_prompt_tokens = compute_proven_prompt_token_upper_bound(payload, pricing)
        elif prompt_bytes is not None:
            if type(prompt_bytes) is not int or prompt_bytes <= 0 or type(message_count) is not int or message_count <= 0:
                raise BudgetEstimationError("BUDGET_ESTIMATION_INVALID", "Invalid prompt_bytes or message_count")
            if prompt_bytes > pricing.max_input_bytes:
                raise BudgetExceededError(
                    "INPUT_SIZE_LIMIT_EXCEEDED",
                    f"Serialized UTF-8 payload ({prompt_bytes} bytes) exceeds max_input_bytes ({pricing.max_input_bytes})",
                )
            est_prompt_tokens = (
                prompt_bytes + (PER_MESSAGE_FRAMING_UPPER_BOUND * message_count) + REQUEST_ENVELOPE_FRAMING_UPPER_BOUND
            )
        else:
            raise BudgetEstimationError(
                "BUDGET_ESTIMATION_UNAVAILABLE",
                "Fail-closed: either payload or explicit UTF-8 prompt_bytes is required",
            )

        out_cap = (
            pricing.max_output_tokens
            if requested_max_output_tokens is None
            else min(requested_max_output_tokens, pricing.max_output_tokens)
        )
        if type(out_cap) is not int or out_cap <= 0:
            raise BudgetEstimationError("BUDGET_ESTIMATION_INVALID", "max_output_tokens must be a positive int")

        total_est_tokens = est_prompt_tokens + out_cap
        if total_est_tokens > self.remaining_tokens():
            raise BudgetExceededError(
                "BUDGET_PRECALL_TOKENS_EXCEEDED",
                f"Proven upper-bound estimate {total_est_tokens} tokens > remaining {self.remaining_tokens()}",
            )

        est_usd = round(
            (est_prompt_tokens / 1000.0) * pricing.usd_per_1k_prompt
            + (out_cap / 1000.0) * pricing.usd_per_1k_completion,
            6,
        )
        if est_usd > self.remaining_usd():
            raise BudgetExceededError(
                "BUDGET_PRECALL_USD_EXCEEDED",
                f"Conservative reservation USD {est_usd:.4f} > task remaining USD {self.remaining_usd():.4f}",
            )
        if self.batch_breaker is not None and est_usd > 0.0:
            self.batch_breaker.reserve(est_usd)

        # Conservative reservations stay strictly in reserved_* (never mixed into actual_settled_*)
        self.reserved_tokens += total_est_tokens
        self.reserved_usd = round(self.reserved_usd + est_usd, 6)
        self._outstanding_reservations += 1
        return BudgetReservation(
            reserved_prompt_tokens=est_prompt_tokens,
            reserved_completion_tokens=out_cap,
            reserved_usd=est_usd,
            token_bound_mode=pricing.token_bound_mode,
            is_estimate_only=True,
        )

    def release_reservation(self, reservation: BudgetReservation) -> None:
        self.reserved_tokens = max(
            0, self.reserved_tokens - (reservation.reserved_prompt_tokens + reservation.reserved_completion_tokens)
        )
        self.reserved_usd = round(max(0.0, self.reserved_usd - reservation.reserved_usd), 6)
        self._outstanding_reservations = max(0, self._outstanding_reservations - 1)
        if self.batch_breaker is not None and reservation.reserved_usd > 0.0:
            self.batch_breaker.release(reservation.reserved_usd)

    def reconcile_model_call(
        self,
        reservation: BudgetReservation,
        *,
        actual_prompt_tokens: int | None,
        actual_completion_tokens: int | None,
        pricing: ModelPricing,
    ) -> tuple[int, float]:
        """Settle actual token & USD usage against proven upper-bound reservation, flagging anomalies."""
        self.reserved_tokens = max(
            0, self.reserved_tokens - (reservation.reserved_prompt_tokens + reservation.reserved_completion_tokens)
        )
        self.reserved_usd = round(max(0.0, self.reserved_usd - reservation.reserved_usd), 6)
        self._outstanding_reservations = max(0, self._outstanding_reservations - 1)

        anomaly_reason: str | None = None
        is_fallback_estimate = False
        if (
            type(actual_prompt_tokens) is not int
            or type(actual_completion_tokens) is not int
            or actual_prompt_tokens < 0
            or actual_completion_tokens < 0
        ):
            anomaly_reason = (
                f"MISSING_OR_INVALID_USAGE(prompt={actual_prompt_tokens!r},completion={actual_completion_tokens!r})"
            )
            settled_tokens = reservation.reserved_prompt_tokens + reservation.reserved_completion_tokens
            settled_usd = reservation.reserved_usd
            is_fallback_estimate = True
        else:
            if actual_prompt_tokens > reservation.reserved_prompt_tokens:
                anomaly_reason = (
                    f"PROMPT_TOKENS_EXCEEDED_PROVEN_UPPER_BOUND({actual_prompt_tokens}>{reservation.reserved_prompt_tokens})"
                )
            elif actual_completion_tokens > reservation.reserved_completion_tokens:
                anomaly_reason = (
                    f"COMPLETION_TOKENS_EXCEEDED_WIRE_CAP({actual_completion_tokens}>{reservation.reserved_completion_tokens})"
                )
            settled_tokens = actual_prompt_tokens + actual_completion_tokens
            settled_usd = round(
                (actual_prompt_tokens / 1000.0) * pricing.usd_per_1k_prompt
                + (actual_completion_tokens / 1000.0) * pricing.usd_per_1k_completion,
                6,
            )

        self.tokens_used += settled_tokens
        self.cost_usd_used = round(self.cost_usd_used + settled_usd, 6)
        if is_fallback_estimate:
            # Conservative fallback is NEVER misreported as actual provider-settled metering
            self.anomalous_fallback_tokens += settled_tokens
            self.anomalous_fallback_usd = round(self.anomalous_fallback_usd + settled_usd, 6)
        else:
            self.actual_settled_tokens += settled_tokens
            self.actual_settled_usd = round(self.actual_settled_usd + settled_usd, 6)

        if self.batch_breaker is not None and (reservation.reserved_usd > 0.0 or settled_usd > 0.0):
            self.batch_breaker.reconcile(
                reservation.reserved_usd,
                settled_usd,
                is_anomalous_fallback=is_fallback_estimate,
            )

        if anomaly_reason is not None:
            raise AnomalousBillingError(
                "ANOMALOUS_PROVIDER_BILLING",
                f"Anomalous billing usage detected: {anomaly_reason}",
            )
        if self.tokens_used > self.max_tokens:
            raise BudgetExceededError(
                "L2_TOKENS_EXCEEDED",
                f"Actual tokens {self.tokens_used} > L2 cap {self.max_tokens}",
            )
        if self.cost_usd_used > self.max_cost_usd:
            raise BudgetExceededError(
                "L2_USD_EXCEEDED",
                f"Actual cost USD {self.cost_usd_used:.4f} > L2 cap USD {self.max_cost_usd:.2f}",
            )
        return settled_tokens, settled_usd


__all__ = [
    "A04_CONTEXT_REFERENCE_CAP_BYTES",
    "AnomalousBillingError",
    "BatchCircuitBreaker",
    "BatchCircuitBreakerError",
    "BudgetEstimationError",
    "BudgetExceededError",
    "BudgetLifecycleError",
    "BudgetLifecycleState",
    "BudgetReservation",
    "INTERFACE_ID",
    "INTERFACE_VERSION",
    "L2_HARD_MAX_COST_USD",
    "L2_HARD_MAX_TIMEOUT_SEC",
    "L2_HARD_MAX_TOKENS",
    "ModelPricing",
    "PER_MESSAGE_FRAMING_UPPER_BOUND",
    "R4_DEFAULT_MAX_INPUT_BYTES",
    "REQUEST_ENVELOPE_FRAMING_UPPER_BOUND",
    "TRUSTED_MODEL_PRICING",
    "TaskBudgetController",
    "VERIFIED_TOKEN_BOUND_MODES",
    "compute_proven_prompt_token_upper_bound",
    "effective_hard_cap_bytes",
]
