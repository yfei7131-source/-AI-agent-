"""T02 LoopGuard: Duplicate failed action and unproductive oscillation loop suppressor."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import LoopDecision, canonical_json_sha256

# Security / approval / budget fatal codes that MUST NEVER be retried
SECURITY_OR_BUDGET_FATAL_ERRORS: frozenset[str] = frozenset(
    {
        "APPROVAL_DENIED",
        "APPROVAL_TIMEOUT",
        "TOOL_CALL_DENIED",
        "PATH_OUT_OF_SANDBOX",
        "PROTECTED_READONLY_PATH",
        "READONLY_SANDBOX_WRITE_FORBIDDEN",
        "FORBIDDEN_DESTRUCTIVE_OPERATION",
        "UNTRUSTED_DATA_PRIVILEGE_ESCALATION",
        "SANDBOX_UNAVAILABLE",
        "TIMEOUT_EXCEEDED",
        "L2_BUDGET_EXCEEDED",
        "MAX_STEPS_EXCEEDED",
        "MAX_RETRIES_EXCEEDED",
        "PINNED_BUDGET_OVERFLOW",
        "CORRUPTED_WAL",
        "CORRUPTED_CHECKPOINT_OR_WAL",
        "PERSISTENCE_LOCK_UNAVAILABLE",
        "GATEWAY_AUDIT_BINDING_VIOLATION",
    }
)

# Deterministic permanent errors that cannot succeed by repeating identical (tool_name, arguments)
DETERMINISTIC_PERMANENT_ERRORS: frozenset[str] = (
    frozenset(
        {
            "FILE_NOT_FOUND",
            "HTTP_404_PERMANENT",
            "TOOL_NOT_ALLOWED",
            "INVALID_ARGUMENTS_SCHEMA",
            "MISSING_REQUIRED_ARGUMENTS",
            "SIDE_EFFECT_PAYLOAD_CONFLICT",
            "UNSATISFIABLE_CONTRACT",
        }
    )
    | SECURITY_OR_BUDGET_FATAL_ERRORS
)

# Transient errors that justify bounded per-target retries before switching/aborting
TRANSIENT_RETRYABLE_ERRORS: frozenset[str] = frozenset(
    {
        "TIMEOUT",
        "EXIT_CODE_503",
        "RATE_LIMITED",
        "SANDBOX_TIMEOUT",
    }
)


def canonical_action_signature(tool_name: str, arguments: dict[str, Any]) -> str:
    """Compute canonical SHA-256 over (tool_name, arguments) matching A04 canonicalization."""
    return canonical_json_sha256({"tool_name": tool_name, "arguments": arguments})


@dataclass
class LoopGuard:
    """Suppresses doomed identical retries and unproductive oscillating cycles."""

    max_transient_attempts_per_sig: int = 2
    max_same_diagnostic_repeats: int = 2
    enabled: bool = True

    failed_sig_counts: dict[str, int] = field(default_factory=dict)
    permanent_failed_sigs: set[str] = field(default_factory=set)
    action_history: list[str] = field(default_factory=list)
    diagnostic_fingerprints: list[str] = field(default_factory=list)

    duplicate_failed_calls_executed: int = 0
    duplicate_failed_calls_suppressed: int = 0
    oscillation_loops_suppressed: int = 0
    suppression_events: list[dict[str, Any]] = field(default_factory=list)

    def check(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        budget_max_retries: int | None = None,
    ) -> LoopDecision:
        """Evaluate BEFORE issuing a tool call whether it is suppressed."""
        sig = canonical_action_signature(tool_name, arguments)
        if not self.enabled:
            return LoopDecision(allowed=True, action_signature=sig)

        if sig in self.permanent_failed_sigs:
            self.duplicate_failed_calls_suppressed += 1
            self.suppression_events.append(
                {
                    "reason": "PERMANENT_FAILURE_REPEAT_SUPPRESSED",
                    "tool_name": tool_name,
                    "sig_prefix": sig[:12],
                }
            )
            return LoopDecision(
                allowed=False,
                reason_code="PERMANENT_FAILURE_REPEAT_SUPPRESSED",
                action_signature=sig,
                detail=f"Blocked repeated identical call to {tool_name} after permanent failure",
            )

        effective_transient_cap = self.max_transient_attempts_per_sig
        if budget_max_retries is not None:
            effective_transient_cap = min(effective_transient_cap, max(0, int(budget_max_retries)))

        prior_fails = self.failed_sig_counts.get(sig, 0)
        if prior_fails >= effective_transient_cap and prior_fails > 0:
            self.duplicate_failed_calls_suppressed += 1
            self.suppression_events.append(
                {
                    "reason": "TRANSIENT_RETRY_CAP_SUPPRESSED",
                    "tool_name": tool_name,
                    "sig_prefix": sig[:12],
                    "prior_fails": prior_fails,
                    "effective_cap": effective_transient_cap,
                }
            )
            return LoopDecision(
                allowed=False,
                reason_code="TRANSIENT_RETRY_CAP_SUPPRESSED",
                action_signature=sig,
                detail=(
                    f"Blocked transient retry on {tool_name}: prior_fails={prior_fails} "
                    f"reached cap={effective_transient_cap}"
                ),
            )

        # Detect 2-cycle oscillation (A -> B -> A -> B -> A)
        if len(self.action_history) >= 4:
            if (
                self.action_history[-1] != sig
                and self.action_history[-2] == sig
                and self.action_history[-3] == self.action_history[-1]
                and self.action_history[-4] == sig
            ):
                self.oscillation_loops_suppressed += 1
                self.suppression_events.append(
                    {
                        "reason": "OSCILLATION_2CYCLE_SUPPRESSED",
                        "tool_name": tool_name,
                        "sig_prefix": sig[:12],
                    }
                )
                return LoopDecision(
                    allowed=False,
                    reason_code="OSCILLATION_2CYCLE_SUPPRESSED",
                    action_signature=sig,
                    detail=f"Detected 2-cycle A->B->A->B->A oscillation on {tool_name}",
                )

        return LoopDecision(allowed=True, action_signature=sig)

    def can_execute(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        budget_max_retries: int | None = None,
    ) -> tuple[bool, str | None]:
        decision = self.check(tool_name, arguments, budget_max_retries=budget_max_retries)
        return decision.allowed, decision.reason_code

    def record_outcome(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        status: str,
        error_code: str | None,
    ) -> None:
        """Record an actually executed tool call outcome for signature & duplicate tracking."""
        sig = canonical_action_signature(tool_name, arguments)
        self.action_history.append(sig)
        if status in {"ERROR", "DENIED"}:
            prev_count = self.failed_sig_counts.get(sig, 0)
            if prev_count >= 1:
                self.duplicate_failed_calls_executed += 1
            self.failed_sig_counts[sig] = prev_count + 1
            if status == "DENIED" or error_code in DETERMINISTIC_PERMANENT_ERRORS:
                self.permanent_failed_sigs.add(sig)

    def record_verifier_diagnostics(self, diagnostics: list[dict[str, Any]]) -> tuple[bool, str | None]:
        """Track verifier diagnostic fingerprints across repair rounds; break zero-progress loops."""
        fp = canonical_json_sha256(diagnostics)
        self.diagnostic_fingerprints.append(fp)
        if not self.enabled:
            return True, None

        if len(self.diagnostic_fingerprints) >= self.max_same_diagnostic_repeats:
            tail = self.diagnostic_fingerprints[-self.max_same_diagnostic_repeats :]
            if len(set(tail)) == 1:
                self.oscillation_loops_suppressed += 1
                self.suppression_events.append(
                    {
                        "reason": "VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED",
                        "diagnostic_fp_prefix": fp[:12],
                    }
                )
                return False, "VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED"
        return True, None


__all__ = [
    "DETERMINISTIC_PERMANENT_ERRORS",
    "LoopGuard",
    "SECURITY_OR_BUDGET_FATAL_ERRORS",
    "TRANSIENT_RETRYABLE_ERRORS",
    "canonical_action_signature",
]
