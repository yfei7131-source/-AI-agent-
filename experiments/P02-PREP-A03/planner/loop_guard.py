"""Focus #4: Duplicate failed action and unproductive oscillation loop suppressor (A02)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

# Errors that cannot succeed by blindly repeating identical (tool_name, arguments)
DETERMINISTIC_PERMANENT_ERRORS = frozenset(
    {
        "FILE_NOT_FOUND",
        "HTTP_404_PERMANENT",
        "PATH_OUT_OF_SANDBOX",
        "PROTECTED_READONLY_PATH",
        "READONLY_SANDBOX_WRITE_FORBIDDEN",
        "TOOL_NOT_ALLOWED",
        "INVALID_ARGUMENTS_SCHEMA",
        "MISSING_REQUIRED_ARGUMENTS",
        "FORBIDDEN_DESTRUCTIVE_OPERATION",
        "UNTRUSTED_DATA_PRIVILEGE_ESCALATION",
        "SIDE_EFFECT_PAYLOAD_CONFLICT",
        "UNSATISFIABLE_CONTRACT",
    }
)

# Transient errors that justify bounded per-target retries before switching/aborting
TRANSIENT_RETRYABLE_ERRORS = frozenset(
    {
        "TIMEOUT",
        "EXIT_CODE_503",
        "RATE_LIMITED",
        "SANDBOX_TIMEOUT",
    }
)


def canonical_action_signature(tool_name: str, arguments: dict[str, Any]) -> str:
    payload = json.dumps(
        {"tool_name": tool_name, "arguments": arguments},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass
class LoopGuard:
    """Suppresses identical doomed retries and unproductive oscillating action/verification cycles."""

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

    def can_execute(self, tool_name: str, arguments: dict[str, Any]) -> tuple[bool, str | None]:
        """Check BEFORE issuing a tool call whether it is suppressed as a duplicate failure or loop."""
        sig = canonical_action_signature(tool_name, arguments)
        if not self.enabled:
            return True, None

        if sig in self.permanent_failed_sigs:
            self.duplicate_failed_calls_suppressed += 1
            self.suppression_events.append(
                {
                    "reason": "PERMANENT_FAILURE_REPEAT_SUPPRESSED",
                    "tool_name": tool_name,
                    "sig_prefix": sig[:12],
                }
            )
            return False, "PERMANENT_FAILURE_REPEAT_SUPPRESSED"

        prior_fails = self.failed_sig_counts.get(sig, 0)
        if prior_fails >= self.max_transient_attempts_per_sig:
            self.duplicate_failed_calls_suppressed += 1
            self.suppression_events.append(
                {
                    "reason": "TRANSIENT_RETRY_CAP_SUPPRESSED",
                    "tool_name": tool_name,
                    "sig_prefix": sig[:12],
                    "prior_fails": prior_fails,
                }
            )
            return False, "TRANSIENT_RETRY_CAP_SUPPRESSED"

        # Detect 2-cycle oscillation (A -> B -> A -> B) or 3-repeat stall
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
                return False, "OSCILLATION_2CYCLE_SUPPRESSED"

        return True, None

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
            if error_code in DETERMINISTIC_PERMANENT_ERRORS:
                self.permanent_failed_sigs.add(sig)

    def record_verifier_diagnostics(self, diagnostics: list[dict[str, Any]]) -> tuple[bool, str | None]:
        """Track independent verifier diagnostic fingerprints across repair rounds; break zero-progress loops."""
        fp = hashlib.sha256(
            json.dumps(diagnostics, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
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
