"""Test-only dependency fixtures strictly isolated inside tests/p05_a01/.

IMPORTANT: These fakes are for local A01 runtime & boundary unit tests ONLY while peer
windows (A02-A05) are implemented in parallel. They are NEVER imported by src/omega_agent/
and NEVER represent real cross-window A02/A04/A05 integration acceptance.
"""

from __future__ import annotations

import pathlib
import tempfile
import time
from typing import Any, Callable

from omega_agent.contracts import (
    Budget,
    ModelDecision,
    RiskTier,
    TaskSpec,
    ToolCall,
    ToolOutcome,
    VerificationReport,
    VerifierVerdict,
)
from omega_agent.runtime.cancellation import CancellationToken
from omega_agent.runtime.exceptions import (
    BudgetExceededError,
    CorruptedPersistenceError,
    PinnedBudgetOverflowError,
    SimulatedCrashInterrupt,
)
from omega_agent.runtime.model_adapter import ModelAdapter


def make_sample_task(
    *,
    task_id: str = "T-A01-001",
    category: str = "C1_FILE_DATA",
    risk_tier: RiskTier = RiskTier.R1_LOCAL_WRITE,
    budget: Budget | None = None,
    expected_terminal_state: str = "SUCCEEDED",
) -> TaskSpec:
    return TaskSpec(
        task_id=task_id,
        title="P05 A01 local runtime test task",
        category=category,
        split="dev_public",
        risk_tier=risk_tier,
        goal="Verify bounded deterministic A01 runtime scheduling",
        constraints=["no-network", "bounded-steps"],
        allowed_tools=["read_file", "write_file", "batch_overwrite", "fetch_data"],
        sandbox_root="/tmp/fake-sandbox",
        budget=budget or Budget(max_steps=8, timeout_sec=60, max_tokens=100_000, max_cost_usd=0.50, max_retries=2),
        expected_terminal_state=expected_terminal_state,
    )


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeBudgetController:
    """Minimal test-only budget controller matching A02.BudgetControllerContract protocol."""

    def __init__(
        self,
        *,
        task: TaskSpec,
        state: dict[str, Any],
        clock: Callable[[], float] = time.time,
        max_input_bytes: int = 32_000,
    ) -> None:
        self.max_steps = task.budget.max_steps
        self.timeout_sec = float(task.budget.timeout_sec)
        self.max_tokens = task.budget.max_tokens
        self.max_cost_usd = float(task.budget.max_cost_usd)
        self.max_retries = task.budget.max_retries
        self.max_input_bytes = max_input_bytes
        self._clock = clock

        self.started_epoch_sec = float(state.get("started_epoch_sec") or clock())
        self.prior_elapsed_sec = float(state.get("prior_elapsed_sec", 0.0))
        self.steps_used = int(state.get("steps_used", 0))
        self.tokens_used = int(state.get("tokens_used", 0))
        self.cost_usd_used = float(state.get("cost_usd_used", 0.0))
        self.retries_used = int(state.get("retries_used", 0))
        self.failed_attempts_used = int(state.get("failed_attempts_used", 0))
        self.pending_error_retry = bool(state.get("pending_error_retry", False))

    def elapsed_sec(self) -> float:
        return round(max(0.0, self._clock() - self.started_epoch_sec), 6)

    def remaining_sec(self) -> float:
        return max(0.0, self.timeout_sec - self.elapsed_sec())

    def check_time_and_steps(self) -> None:
        if self.elapsed_sec() >= self.timeout_sec:
            raise BudgetExceededError("TIMEOUT_EXCEEDED", "Wall-clock timeout reached")
        if self.steps_used >= self.max_steps:
            raise BudgetExceededError("MAX_STEPS_EXCEEDED", f"Step cap {self.max_steps} reached")
        if self.tokens_used > self.max_tokens:
            raise BudgetExceededError("MAX_TOKENS_EXCEEDED", "Token cap exceeded")
        if self.cost_usd_used > self.max_cost_usd + 1e-9:
            raise BudgetExceededError("MAX_COST_EXCEEDED", "Cost cap exceeded")

    def consume_retry_if_pending(self) -> bool:
        if not self.pending_error_retry:
            return False
        if self.retries_used >= self.max_retries:
            raise BudgetExceededError("MAX_RETRIES_EXCEEDED", f"Retry cap {self.max_retries} reached")
        self.retries_used += 1
        self.pending_error_retry = False
        return True

    def record_tool_error(self) -> None:
        self.failed_attempts_used += 1
        self.pending_error_retry = True

    def record_tool_success(self) -> None:
        self.pending_error_retry = False

    def to_checkpoint(self) -> dict[str, Any]:
        return {
            "started_epoch_sec": self.started_epoch_sec,
            "prior_elapsed_sec": self.elapsed_sec(),
            "steps_used": self.steps_used,
            "tokens_used": self.tokens_used,
            "cost_usd_used": self.cost_usd_used,
            "retries_used": self.retries_used,
            "failed_attempts_used": self.failed_attempts_used,
            "pending_error_retry": self.pending_error_retry,
        }


def make_fake_budget_factory(
    *,
    clock: Callable[[], float] = time.time,
    max_input_bytes: int = 32_000,
) -> Callable[[TaskSpec, dict[str, Any]], FakeBudgetController]:
    def _factory(task: TaskSpec, state: dict[str, Any]) -> FakeBudgetController:
        return FakeBudgetController(task=task, state=state, clock=clock, max_input_bytes=max_input_bytes)

    return _factory


class FakeStateStore:
    """In-memory test-only persistence store matching A04.StateStoreWALContract."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        explicit_secrets: list[str] | None = None,
        corrupt_on_load: bool = False,
        base_dir: pathlib.Path | None = None,
    ) -> None:
        root = base_dir or pathlib.Path(tempfile.gettempdir()) / "p05_a01_fake_store"
        self.checkpoint_path = root / "checkpoint.json"
        self.trace_path = root / "trace.jsonl"
        self.wal_path = root / "wal.jsonl"
        self.explicit_secrets: list[str] = list(explicit_secrets or [])
        self._clock = clock
        self.corrupt_on_load = corrupt_on_load
        self.trace_events: list[dict[str, Any]] = []
        self.checkpoint: dict[str, Any] | None = None
        self.wal_entries: list[dict[str, Any]] = []
        self.load_order: list[str] = []

    def append_trace(self, event_type: str, data: dict[str, Any]) -> None:
        self.trace_events.append({"ts": self._clock(), "event_type": event_type, "data": data})

    def read_trace(self) -> list[dict[str, Any]]:
        self.load_order.append("trace")
        if self.corrupt_on_load:
            raise CorruptedPersistenceError("Simulated corrupted trace.jsonl")
        return list(self.trace_events)

    def save_checkpoint(self, state: dict[str, Any]) -> None:
        self.checkpoint = dict(state)

    def load_checkpoint(self) -> dict[str, Any] | None:
        self.load_order.append("checkpoint")
        if self.corrupt_on_load:
            raise CorruptedPersistenceError("Simulated corrupted checkpoint.json")
        return dict(self.checkpoint) if self.checkpoint is not None else None

    def load_wal(self) -> list[dict[str, Any]]:
        self.load_order.append("wal")
        if self.corrupt_on_load:
            raise CorruptedPersistenceError("Simulated corrupted wal.jsonl")
        return list(self.wal_entries)

    def reset_artifacts(self) -> None:
        self.corrupt_on_load = False
        self.trace_events.clear()
        self.checkpoint = None
        self.wal_entries.clear()


class FakeApprovalGrant:
    def __init__(self, grant_id: str = "grant-001", secret_sig: str = "HMAC-RAW-SECRET-SIG-999") -> None:
        self.grant_id = grant_id
        self.hmac_signature = secret_sig

    def public_audit_view(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "scope": "targets/*.json",
            "hmac_signature": self.hmac_signature,  # Runtime must still redact signature keys!
        }


class FakeToolGateway:
    """Test-only gateway supporting cancel_token, approvals, errors, and crash hooks."""

    def __init__(
        self,
        handler: Callable[[ToolCall, str, CancellationToken | None, list[Any]], ToolOutcome],
    ) -> None:
        self._handler = handler
        self.approval_authority = object()
        self.budget_controller: Any = None
        self.write_tool_calls: int = 0
        self.audit_events: list[dict[str, Any]] = []
        self.submitted_grants: list[Any] = []
        self.calls: list[tuple[ToolCall, str, CancellationToken | None]] = []

    def execute(
        self,
        call: ToolCall,
        category: str,
        cancel_token: CancellationToken | None = None,
    ) -> ToolOutcome:
        self.calls.append((call, category, cancel_token))
        outcome = self._handler(call, category, cancel_token, self.submitted_grants)
        if outcome.status == "OK" and call.tool_name in {"write_file", "batch_overwrite", "append_ledger"}:
            self.write_tool_calls += 1
        return outcome

    def submit_approval_grant(self, grant: Any) -> None:
        self.submitted_grants.append(grant)


class LegacyTwoArgToolGateway:
    """Test-only legacy gateway accepting strictly 2 positional arguments (no cancel_token)."""

    def __init__(self, outcome: ToolOutcome) -> None:
        self._outcome = outcome
        self.approval_authority = object()
        self.budget_controller: Any = None
        self.write_tool_calls: int = 0
        self.audit_events: list[dict[str, Any]] = []
        self.calls: list[tuple[ToolCall, str]] = []

    def execute(self, call: ToolCall, category: str) -> ToolOutcome:
        self.calls.append((call, category))
        return self._outcome

    def submit_approval_grant(self, grant: Any) -> None:
        pass


class FakeContextManager:
    """Test-only A04.ContextManagerContract fixture."""

    def __init__(
        self,
        *,
        packet_override: dict[str, Any] | None = None,
        raise_pinned_overflow: bool = False,
        evidence_store: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.packet_override = packet_override
        self.raise_pinned_overflow = raise_pinned_overflow
        self.evidence_store = evidence_store or {}
        self.build_calls: list[dict[str, Any]] = []
        self.retrieve_calls: list[dict[str, Any]] = []
        self.ingested_outcomes: list[ToolOutcome] = []

    def build_context_packet(
        self,
        *,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        hard_cap_bytes: int,
    ) -> dict[str, Any]:
        self.build_calls.append(
            {"task_id": task.task_id, "step_index": step_index, "hard_cap_bytes": hard_cap_bytes}
        )
        if self.raise_pinned_overflow:
            raise PinnedBudgetOverflowError("Pinned control plane exceeds effective hard cap")
        if self.packet_override is not None:
            return dict(self.packet_override)
        return {
            "schema_version": "omega.context_packet/v1-candidate",
            "task_id": task.task_id,
            "step_index": step_index,
            "hard_cap_bytes": hard_cap_bytes,
            "control_plane": {"goal": task.goal},
            "data_plane": {
                "trust_level": "UNTRUSTED_TOOL_DATA",
                "executable_as_instruction": False,
                "observations_count": len(observations),
            },
        }

    def retrieve_evidence(
        self,
        *,
        task_id: str,
        evidence_id: str,
        operation: str,
        max_bytes: int,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.retrieve_calls.append(
            {
                "task_id": task_id,
                "evidence_id": evidence_id,
                "operation": operation,
                "max_bytes": max_bytes,
                "params": params,
            }
        )
        if evidence_id in self.evidence_store:
            return dict(self.evidence_store[evidence_id])
        return {"task_id": task_id, "evidence_id": evidence_id, "lines": ["line 1: sanitized evidence"]}

    def ingest_tool_outcome(
        self,
        *,
        step: int,
        call: ToolCall,
        canonical_args_sha256: str,
        outcome: ToolOutcome,
    ) -> None:
        self.ingested_outcomes.append(outcome)


class FakeSecurityPolicy:
    def __init__(self, allow: bool = True, reason: str = "OK") -> None:
        self.allow = allow
        self.reason = reason
        self.calls: list[dict[str, Any]] = []

    def evaluate_retrieve_evidence_admission(self, **kwargs: Any) -> tuple[bool, str]:
        self.calls.append(kwargs)
        return self.allow, self.reason


class LegacyFourArgAdapter(ModelAdapter):
    """Strict R4 4-argument adapter (raises TypeError if context_packet is ever passed)."""

    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    model_id = "legacy-4arg-test-adapter"
    supports_context_packet = False

    def __init__(self, decisions: list[ModelDecision | Callable[[int, list[dict[str, Any]]], ModelDecision]]) -> None:
        self._decisions = list(decisions)
        self.invocations: list[dict[str, Any]] = []

    def decide(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        budget_controller: Any | None = None,
    ) -> ModelDecision:
        self.invocations.append({"task_id": task.task_id, "step_index": step_index, "obs_len": len(observations)})
        item = self._decisions[min(len(self.invocations) - 1, len(self._decisions) - 1)]
        return item(step_index, observations) if callable(item) else item


class ContextPacketAdapter(ModelAdapter):
    """Opt-in context_packet adapter accepting keyword-only context_packet."""

    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    model_id = "context-packet-test-adapter"
    supports_context_packet = True

    def __init__(self, decisions: list[ModelDecision | Callable[[int, list[dict[str, Any]], dict[str, Any] | None], ModelDecision]]) -> None:
        self._decisions = list(decisions)
        self.invocations: list[dict[str, Any]] = []

    def decide(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        budget_controller: Any | None = None,
        *,
        context_packet: dict[str, Any] | None = None,
    ) -> ModelDecision:
        self.invocations.append(
            {
                "task_id": task.task_id,
                "step_index": step_index,
                "has_context_packet": context_packet is not None,
                "context_packet": context_packet,
            }
        )
        item = self._decisions[min(len(self.invocations) - 1, len(self._decisions) - 1)]
        return item(step_index, observations, context_packet) if callable(item) else item


def pass_evaluator(task: TaskSpec, run_context: dict[str, Any]) -> VerificationReport:
    return VerificationReport(
        verdict=VerifierVerdict.PASS,
        deterministic=True,
        checks_passed=["fake_eval_ok"],
        details={"exit_code": 0, "raw_verifier_stdout": "PASS"},
    )


def fail_evaluator(task: TaskSpec, run_context: dict[str, Any]) -> VerificationReport:
    return VerificationReport(
        verdict=VerifierVerdict.FAIL,
        deterministic=True,
        checks_failed=["fake_eval_failed"],
        details={"exit_code": 1, "raw_verifier_stdout": "FAIL"},
    )


def unknown_evaluator(task: TaskSpec, run_context: dict[str, Any]) -> VerificationReport:
    return VerificationReport(
        verdict=VerifierVerdict.UNKNOWN,
        deterministic=True,
        checks_failed=["fake_eval_unknown"],
        details={"exit_code": 2, "raw_verifier_stdout": "UNKNOWN"},
    )
