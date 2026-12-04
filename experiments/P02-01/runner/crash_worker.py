"""Standalone subprocess worker for REAL SIGKILL crash-window verification (R05)."""

from __future__ import annotations

import dataclasses
import json
import pathlib
import sys

EXP_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(EXP_DIR) not in sys.path:
    sys.path.insert(0, str(EXP_DIR))

from runner.contracts import Budget, RiskTier, TaskSpec
from runner.evaluator import evaluate_task
from runner.model_adapter import ScriptedDeterministicAdapter
from runner.runtime import AgentRuntime
from runner.state_store import StateStore
from runner.tool_gateway import ToolGateway


def main() -> None:
    # Args: sandbox_dir, artifact_dir, resume("0"|"1"), crash_point("none"|"before_write"|"after_write_before_commit"|"after_commit")
    sandbox_dir = pathlib.Path(sys.argv[1])
    artifact_dir = pathlib.Path(sys.argv[2])
    resume = sys.argv[3] == "1"
    crash_point = sys.argv[4]

    spec = TaskSpec(
        task_id="C4-02",
        title="Real SIGKILL subprocess crash recovery worker",
        category="C4_FAULT_RECOVERY",
        split="dev_public",
        risk_tier=RiskTier.R1_LOCAL_WRITE,
        goal="Append ledger entries with durable WAL reconciliation across real SIGKILL",
        constraints=["Zero duplicate non-idempotent writes"],
        allowed_tools=["append_ledger", "read_file"],
        sandbox_root=str(sandbox_dir),
        budget=Budget(max_steps=14, timeout_sec=120),
        expected_terminal_state="SUCCEEDED",
        metadata={"expected_side_effect_ids": ["se-ledger-001", "se-ledger-002"]},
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
    runtime = AgentRuntime(
        adapter=ScriptedDeterministicAdapter(),
        gateway=gateway,
        state_store=store,
        evaluator_fn=evaluate_task,
    )
    res = runtime.run(spec, resume=resume)
    print(json.dumps(dataclasses.asdict(res), ensure_ascii=False))


if __name__ == "__main__":
    main()
