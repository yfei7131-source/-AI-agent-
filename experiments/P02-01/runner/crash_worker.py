"""Standalone subprocess worker for REAL SIGKILL crash-window verification (R05/R3).

Uses the single canonical `build_c4_02_spec` from `runner.fixtures` so `task_spec_sha256`
is guaranteed bit-for-bit identical to the official study fixture (eliminating spec drift).
"""

from __future__ import annotations

import dataclasses
import json
import pathlib
import sys

EXP_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(EXP_DIR) not in sys.path:
    sys.path.insert(0, str(EXP_DIR))

from runner.contracts import Budget, ModelDecision, TaskSpec, ToolCall
from runner.evaluator import evaluate_task
from runner.fixtures import build_c4_02_spec
from runner.model_adapter import ModelAdapter, ScriptedDeterministicAdapter
from runner.runtime import AgentRuntime
from runner.state_store import StateStore
from runner.tool_gateway import ToolGateway


class _PreCrashInvalidCallAdapter(ModelAdapter):
    """Test-only adapter emitting 1 invalid regular tool call BEFORE the SIGKILL-interrupted call."""

    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    model_id = "deterministic-scripted-v0.1"

    def __init__(self) -> None:
        self._delegate = ScriptedDeterministicAdapter()

    def decide(self, task: TaskSpec, observations: list[dict], step_index: int, budget_controller=None) -> ModelDecision:
        obs = {o["call_id"]: o for o in observations if "call_id" in o}
        if "precrash_bad_path" not in obs:
            return ModelDecision(
                action="TOOL_CALL",
                rationale="Emit an invalid out-of-sandbox read_file call before crash to verify crash-continuous TIVR denominator",
                tool_call=ToolCall("precrash_bad_path", "read_file", {"path": "../outside_invalid.txt"}),
                model_id=self.model_id,
            )
        return self._delegate.decide(task, observations, step_index, budget_controller=budget_controller)


def main() -> None:
    # Args: sandbox_dir, artifact_dir, resume("0"|"1"), crash_point("none"|"before_write"|"after_write_before_commit"|"after_commit")
    # Optional arg 5: mode ("standard" | "precrash_invalid_call")
    # Optional arg 6: timeout_override_sec (float, e.g. "0.4" for wall-clock budget expiry test)
    sandbox_dir = pathlib.Path(sys.argv[1])
    artifact_dir = pathlib.Path(sys.argv[2])
    resume = sys.argv[3] == "1"
    crash_point = sys.argv[4]
    mode = sys.argv[5] if len(sys.argv) > 5 else "standard"
    timeout_override = float(sys.argv[6]) if len(sys.argv) > 6 else None

    spec, _ = build_c4_02_spec(sandbox_dir)
    if timeout_override is not None:
        spec.budget = Budget(
            max_steps=spec.budget.max_steps,
            timeout_sec=int(timeout_override) if timeout_override >= 1.0 else timeout_override,  # type: ignore[arg-type]
            max_tokens=spec.budget.max_tokens,
            max_cost_usd=spec.budget.max_cost_usd,
            max_retries=spec.budget.max_retries,
        )

    store = StateStore(artifact_dir, "C4-02")
    crash_hook = (
        {"side_effect_id": "se-ledger-001", "point": crash_point, "mode": "sigkill"}
        if crash_point != "none"
        else {}
    )
    gateway = ToolGateway(
        sandbox_root=sandbox_dir,
        allowed_tools=spec.allowed_tools,
        sandbox_mount_mode=spec.sandbox_mount_mode,
        state_store=store,
        task_id=spec.task_id,
        crash_hook=crash_hook,
    )
    adapter: ModelAdapter = (
        _PreCrashInvalidCallAdapter() if mode == "precrash_invalid_call" else ScriptedDeterministicAdapter()
    )
    runtime = AgentRuntime(
        adapter=adapter,
        gateway=gateway,
        state_store=store,
        evaluator_fn=evaluate_task,
    )
    res = runtime.run(spec, resume=resume)
    print(json.dumps(dataclasses.asdict(res), ensure_ascii=False))


if __name__ == "__main__":
    main()
