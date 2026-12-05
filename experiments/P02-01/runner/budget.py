"""Pre-call resource budget reservation, proven token upper bound & batch circuit breaker (R02/R2).

Token upper-bound proof (pure Python stdlib, zero third-party tokenizers):
For byte-level BPE (e.g., OpenAI cl100k_base / o200k_base) and SentencePiece byte-fallback
tokenizers (e.g., Gemini / Llama / Qwen), every raw UTF-8 byte 0x00..0xFF is representable by
at most 1 base byte token, and subword merges strictly preserve or reduce token count.
Therefore, for any verified pure-UTF-8-text chat payload:
    actual_prompt_tokens <= len(utf8_payload_bytes) + 16 * len(messages) + 64
Non-text / multimodal inputs (images, audio, binary attachments), multi-choice `n != 1`,
unverified tokenizer modes, or unregistered models fail closed BEFORE any network call.
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from typing import Any

L2_HARD_MAX_TOKENS = 100_000
L2_HARD_MAX_COST_USD = 0.50
L2_HARD_MAX_TIMEOUT_SEC = 300.0

PER_MESSAGE_FRAMING_UPPER_BOUND = 16
REQUEST_ENVELOPE_FRAMING_UPPER_BOUND = 64

VERIFIED_TOKEN_BOUND_MODES = frozenset(
    {
        "byte_bpe_utf8_1to1_upper_bound",
        "deterministic_mock_zero_cost",
    }
)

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
    """Raised BEFORE any model or tool call when budget or wall-clock time is insufficient."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class BudgetEstimationError(BudgetExceededError):
    """Raised when pricing or token upper bounds cannot be reliably computed (fail-closed)."""


class AnomalousBillingError(BudgetExceededError):
    """Raised when provider returns missing, negative, boolean, or cap-breaching usage data."""


class BatchCircuitBreakerError(BudgetExceededError):
    """Raised when Layer 2 batch task count (<=6) or total USD (<=0.50) cap would be exceeded."""


@dataclass(frozen=True)
class ModelPricing:
    model_id: str
    usd_per_1k_prompt: float
    usd_per_1k_completion: float
    max_input_bytes: int = 32_000
    max_output_tokens: int = 1024
    token_bound_mode: str = "byte_bpe_utf8_1to1_upper_bound"


# Trusted pricing catalog for Layer 2 pre-call reservation.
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


def compute_proven_prompt_token_upper_bound(
    payload: dict[str, Any],
    pricing: ModelPricing,
) -> tuple[int, int]:
    """Validate payload meterability and compute proven byte-level prompt token upper bound.

    Returns (utf8_payload_bytes, proven_prompt_token_upper_bound).
    Fails closed with BudgetEstimationError if payload contains non-text/multimodal content,
    unsupported amplification fields (`n != 1`, tools/audio/reasoning), or unverified tokenizer mode.
    """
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
        raise BudgetEstimationError("UNSERIALIZABLE_PAYLOAD", f"Payload failed strict UTF-8 JSON encoding: {exc}") from exc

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
    reserved_prompt_tokens: int
    reserved_completion_tokens: int
    reserved_usd: float
    token_bound_mode: str = "byte_bpe_utf8_1to1_upper_bound"


@dataclass
class BatchCircuitBreaker:
    """Hardcoded Layer 2 batch safety cap (<= 6 tasks, <= USD 0.50). Not a payment authorization."""

    max_tasks: int = 6
    max_total_usd: float = 0.50
    tasks_started: int = 0
    spent_usd: float = 0.0
    reserved_usd: float = 0.0

    def __post_init__(self) -> None:
        if self.max_tasks <= 0 or self.max_tasks > 6:
            raise ValueError("Hardcoded P02-01 circuit breaker requires 1 <= max_tasks <= 6")
        if self.max_total_usd <= 0.0 or self.max_total_usd > 0.50:
            raise ValueError("Hardcoded P02-01 circuit breaker requires 0 < max_total_usd <= 0.50")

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
        if amount_usd < 0 or not math.isfinite(amount_usd):
            raise ValueError("Negative or non-finite reservation disallowed")
        if round(self.spent_usd + self.reserved_usd + amount_usd, 6) > self.max_total_usd:
            raise BatchCircuitBreakerError(
                "BATCH_PRECALL_USD_EXCEEDED",
                f"Pre-call reservation USD {amount_usd:.4f} exceeds batch remaining USD {self.remaining_usd:.4f}",
            )
        self.reserved_usd = round(self.reserved_usd + amount_usd, 6)

    def reconcile(self, reserved_amount: float, actual_amount: float) -> None:
        self.reserved_usd = round(max(0.0, self.reserved_usd - reserved_amount), 6)
        self.spent_usd = round(self.spent_usd + max(0.0, actual_amount), 6)
        if self.spent_usd > self.max_total_usd:
            raise BatchCircuitBreakerError(
                "BATCH_ACTUAL_USD_EXCEEDED",
                f"Batch USD cap exceeded after settlement: {self.spent_usd:.4f} > {self.max_total_usd:.2f}",
            )

    def release(self, reserved_amount: float) -> None:
        self.reserved_usd = round(max(0.0, self.reserved_usd - reserved_amount), 6)


class TaskBudgetController:
    """Unified per-task budget tracker shared across planning, tools, retries & crash recovery.

    End-to-end wall-clock duration (R3):
    Tracks BOTH monotonic process elapsed time AND persisted wall-clock origin `started_epoch_sec`
    so crashes, downtime, process restarts, and recovery time are NEVER dropped or reset.
    """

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
    ) -> None:
        if max_tokens > L2_HARD_MAX_TOKENS or max_tokens <= 0:
            raise ValueError(f"max_tokens must be in 1..{L2_HARD_MAX_TOKENS}")
        if max_cost_usd > L2_HARD_MAX_COST_USD or max_cost_usd <= 0.0:
            raise ValueError(f"max_cost_usd must be in (0, {L2_HARD_MAX_COST_USD}]")
        if timeout_sec > L2_HARD_MAX_TIMEOUT_SEC or timeout_sec <= 0.0:
            raise ValueError(f"timeout_sec must be in (0, {L2_HARD_MAX_TIMEOUT_SEC}]")
        if type(max_retries) is not int or max_retries < 0:
            raise ValueError(f"max_retries must be a non-negative int, got {max_retries!r}")

        self.max_steps = max_steps
        self.timeout_sec = float(timeout_sec)
        self.max_tokens = max_tokens
        self.max_cost_usd = float(max_cost_usd)
        self.max_retries = max_retries
        self.prior_elapsed_sec = float(prior_elapsed_sec)
        now_epoch = time.time()
        self.started_epoch_sec = float(started_epoch_sec) if started_epoch_sec is not None else now_epoch
        self.steps_used = steps_used
        self.tokens_used = tokens_used
        self.cost_usd_used = round(cost_usd_used, 6)
        self.retries_used = int(retries_used)
        self.failed_attempts_used = int(failed_attempts_used)
        self.pending_error_retry = bool(pending_error_retry)
        self.reserved_tokens = 0
        self.reserved_usd = 0.0
        self.batch_breaker = batch_breaker
        self._start_mono = time.perf_counter()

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

    def to_checkpoint(self) -> dict[str, Any]:
        return {
            "started_epoch_sec": round(self.started_epoch_sec, 6),
            "prior_elapsed_sec": self.elapsed_sec(),
            "steps_used": self.steps_used,
            "tokens_used": self.tokens_used,
            "cost_usd_used": self.cost_usd_used,
            "max_retries": self.max_retries,
            "retries_used": self.retries_used,
            "failed_attempts_used": self.failed_attempts_used,
            "pending_error_retry": self.pending_error_retry,
        }

    def check_time_and_steps(self) -> None:
        if self.remaining_sec() <= 0.0:
            raise BudgetExceededError("TIMEOUT_EXCEEDED", f"Wall-clock timeout {self.timeout_sec}s exceeded")
        if self.steps_used >= self.max_steps:
            raise BudgetExceededError("MAX_STEPS_EXCEEDED", f"Step cap {self.max_steps} reached")

    def consume_retry_if_pending(self) -> bool:
        """Enforce runtime max_retries hard cap BEFORE dispatching a retry tool call (R3).

        Attempt #1 is initial execution (retries_used = 0). Each subsequent retry after an ERROR
        consumes 1 retry slot; attempting beyond max_retries raises BudgetExceededError immediately.
        """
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
        self.failed_attempts_used += 1
        self.pending_error_retry = True

    def record_tool_success(self) -> None:
        """Clear pending retry flag once a tool call succeeds or is idempotently reconciled."""
        self.pending_error_retry = False

    def precheck_tool_call(self, requested_timeout_sec: float = 30.0) -> float:
        rem = self.remaining_sec()
        if rem <= 0.0:
            raise BudgetExceededError("TIMEOUT_EXCEEDED", "Refusing tool side effect after task timeout")
        if self.tokens_used > self.max_tokens or self.cost_usd_used > self.max_cost_usd:
            raise BudgetExceededError("L2_BUDGET_EXCEEDED", "Refusing tool side effect after budget exhaustion")
        return max(0.2, min(float(requested_timeout_sec), rem))

    def precheck_and_reserve_model_call(
        self,
        *,
        pricing: ModelPricing | None,
        payload: dict[str, Any] | None = None,
        prompt_bytes: int | None = None,
        message_count: int = 2,
        requested_max_output_tokens: int | None = None,
    ) -> BudgetReservation:
        self.check_time_and_steps()
        if pricing is None:
            raise BudgetEstimationError(
                "BUDGET_ESTIMATION_UNAVAILABLE",
                "Refusing model call: no trusted ModelPricing registered for model",
            )
        if (
            not math.isfinite(pricing.usd_per_1k_prompt)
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
            # Proven 1-token-per-UTF-8-byte upper bound + framing upper bound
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

        self.reserved_tokens += total_est_tokens
        self.reserved_usd = round(self.reserved_usd + est_usd, 6)
        return BudgetReservation(
            reserved_prompt_tokens=est_prompt_tokens,
            reserved_completion_tokens=out_cap,
            reserved_usd=est_usd,
            token_bound_mode=pricing.token_bound_mode,
        )

    def release_reservation(self, reservation: BudgetReservation) -> None:
        self.reserved_tokens = max(
            0, self.reserved_tokens - (reservation.reserved_prompt_tokens + reservation.reserved_completion_tokens)
        )
        self.reserved_usd = round(max(0.0, self.reserved_usd - reservation.reserved_usd), 6)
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

        anomaly_reason: str | None = None
        if (
            type(actual_prompt_tokens) is not int
            or type(actual_completion_tokens) is not int
            or actual_prompt_tokens < 0
            or actual_completion_tokens < 0
        ):
            anomaly_reason = f"MISSING_OR_INVALID_USAGE(prompt={actual_prompt_tokens!r},completion={actual_completion_tokens!r})"
            settled_tokens = reservation.reserved_prompt_tokens + reservation.reserved_completion_tokens
            settled_usd = reservation.reserved_usd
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
        if self.batch_breaker is not None and (reservation.reserved_usd > 0.0 or settled_usd > 0.0):
            self.batch_breaker.reconcile(reservation.reserved_usd, settled_usd)

        if anomaly_reason is not None:
            raise AnomalousBillingError(
                "ANOMALOUS_PROVIDER_BILLING",
                f"Anomalous billing usage detected: {anomaly_reason}",
            )
        if self.tokens_used > self.max_tokens:
            raise BudgetExceededError(
                "L2_TOKENS_EXCEEDED", f"Actual tokens {self.tokens_used} > L2 cap {self.max_tokens}"
            )
        if self.cost_usd_used > self.max_cost_usd:
            raise BudgetExceededError(
                "L2_USD_EXCEEDED", f"Actual cost USD {self.cost_usd_used:.4f} > L2 cap USD {self.max_cost_usd:.2f}"
            )
        return settled_tokens, settled_usd
