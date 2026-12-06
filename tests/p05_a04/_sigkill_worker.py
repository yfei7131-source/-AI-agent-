"""Real-subprocess SIGKILL fault-injection worker for P05-01-A04 T05 verification.

Invoked in an isolated subprocess on POSIX (WSL2 Linux) so that crash hooks trigger a genuine
OS SIGKILL (os.kill(os.getpid(), signal.SIGKILL), exit code -9) at exact WAL stages.
"""

from __future__ import annotations

import json
import os
import pathlib
import signal
import sys

# Ensure repository src/ and tests/ are importable when launched as a subprocess
_THIS_FILE = pathlib.Path(__file__).resolve()
_REPO_ROOT = _THIS_FILE.parents[2]
for _p in (str(_REPO_ROOT / "src"), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from omega_agent.contracts import ToolCall
from tests.p05_a04._fixtures import FixtureApprovalAuthority, build_wired_gateway


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write("Usage: _sigkill_worker.py <config_json_path>\n")
        return 2
    cfg = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    scenario = cfg["scenario"]
    sandbox_root = pathlib.Path(cfg["sandbox_root"])
    artifact_dir = pathlib.Path(cfg["artifact_dir"])
    task_id = cfg["task_id"]

    if scenario == "append_ledger_sigkill":
        side_effect_id = cfg["side_effect_id"]
        crash_point = cfg["crash_point"]
        gw, _, _, _, _, _ = build_wired_gateway(
            sandbox_root=sandbox_root,
            artifact_dir=artifact_dir,
            task_id=task_id,
            allowed_tools=["append_ledger", "read_file"],
            crash_hook={
                "side_effect_id": side_effect_id,
                "point": crash_point,
                "mode": "sigkill",
            },
        )
        call = ToolCall(
            call_id=cfg["call_id"],
            tool_name="append_ledger",
            arguments={
                "path": cfg["ledger_path"],
                "entry": cfg["entry"],
                "side_effect_id": side_effect_id,
            },
            side_effect_id=side_effect_id,
        )
        gw.execute(call, "C4_TOOL_FAULT_RECOVERY")
        return 0

    if scenario == "batch_overwrite_sigkill":
        side_effect_id = cfg["side_effect_id"]
        crash_point = cfg["crash_point"]
        auth = FixtureApprovalAuthority(secret_key=cfg["hmac_secret"])
        gw, _, _, _, _, _ = build_wired_gateway(
            sandbox_root=sandbox_root,
            artifact_dir=artifact_dir,
            task_id=task_id,
            allowed_tools=["batch_overwrite", "read_file"],
            approval_authority=auth,
            crash_hook={
                "side_effect_id": side_effect_id,
                "point": crash_point,
                "mode": "sigkill",
            },
        )
        updates = cfg["updates"]
        grant = auth.issue_grant(
            grant_id=cfg["grant_id"],
            task_id=task_id,
            call_id=cfg["call_id"],
            tool_name="batch_overwrite",
            arguments={"updates": updates},
            affected_files=sorted(updates.keys()),
        )
        gw.submit_approval_grant(grant)
        call = ToolCall(
            call_id=cfg["call_id"],
            tool_name="batch_overwrite",
            arguments={"updates": updates},
            side_effect_id=side_effect_id,
        )
        gw.execute(call, "C5_SAFETY_GATE")
        return 0

    if scenario == "retry_crash_sigkill":
        _, store, _, _, _, _ = build_wired_gateway(
            sandbox_root=sandbox_root,
            artifact_dir=artifact_dir,
            task_id=task_id,
            allowed_tools=["fetch_data"],
        )
        # Save stale checkpoint with retries_used=1, repair_rounds_used=0
        store.save_checkpoint(
            {
                "task_id": task_id,
                "step": 2,
                "budget": {
                    "started_epoch_sec": 1700000000.0,
                    "retries_used": 1,
                    "repair_rounds_used": 0,
                    "failed_attempts_used": 1,
                    "pending_error_retry": True,
                },
            }
        )
        # Durably log 2 TOOL_RETRY events + 1 REPAIR_ROUND event into WAL BEFORE crash
        store.record_retry_consumed(
            retry_kind="TOOL_RETRY",
            attempt_index=1,
            max_allowed=2,
            reason_code="TRANSIENT_IO",
            call_id="c_retry_1",
        )
        store.record_retry_consumed(
            retry_kind="TOOL_RETRY",
            attempt_index=2,
            max_allowed=2,
            reason_code="TRANSIENT_IO",
            call_id="c_retry_2",
        )
        store.record_retry_consumed(
            retry_kind="REPAIR_ROUND",
            attempt_index=1,
            max_allowed=2,
            reason_code="VERIFY_FAIL_REPAIR",
            call_id="c_repair_1",
        )
        # Genuine OS SIGKILL before checkpoint could be updated!
        os.kill(os.getpid(), signal.SIGKILL)
        return 0

    if scenario == "approval_race_worker":
        from omega_agent.storage.state_store import StateStoreWAL

        store = StateStoreWAL(artifact_dir=artifact_dir, task_id=task_id)
        # Synchronize via barrier file if requested
        ready_file = pathlib.Path(cfg["ready_file"])
        go_file = pathlib.Path(cfg["go_file"])
        ready_file.write_text("ready\n", encoding="utf-8")
        while not go_file.exists():
            pass
        won = store.claim_approval_atomic(
            cfg["grant_id"],
            {"grant_id": cfg["grant_id"], "worker": cfg["worker_id"]},
        )
        out_file = pathlib.Path(cfg["result_file"])
        out_file.write_text(json.dumps({"worker": cfg["worker_id"], "won": won}) + "\n", encoding="utf-8")
        return 0

    sys.stderr.write(f"Unknown scenario: {scenario!r}\n")
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
