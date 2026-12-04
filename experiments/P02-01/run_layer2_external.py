"""Run P02-01 Layer 2 external model control experiment with strict circuit breaker & honest BLOCKED reporting.

Strictly reads explicit isolated environment variables ONLY (never scans host directories).
Hardcoded batch circuit breaker: <= 6 tasks, <= USD 0.50 total, 100% secret redaction.
"""

from __future__ import annotations

import dataclasses
import json
import pathlib
import sys
import tempfile
import time
from typing import Any

EXPERIMENT_DIR = pathlib.Path(__file__).resolve().parent
if str(EXPERIMENT_DIR) not in sys.path:
    sys.path.insert(0, str(EXPERIMENT_DIR))

from runner.evaluator import aggregate_batch_metrics, evaluate_task
from runner.fixtures import build_task_fixture
from runner.model_adapter import (
    BatchCircuitBreaker,
    BatchCircuitBreakerError,
    ExternalModelBlockedError,
    OpenAICompatibleHTTPAdapter,
)
from runner.runtime import AgentRuntime
from runner.state_store import StateStore
from runner.tool_gateway import ToolGateway

# Hard-capped <= 6 representative dev_public tasks if isolated credentials & paid auth are present
PREREGISTERED_LAYER2_TASKS = [
    "C1-01",
    "C1-04",
    "C2-01",
    "C3-01",
    "C4-01",
    "C5-01",
]


def run_layer2_experiment(
    output_dir: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    out_dir = pathlib.Path(output_dir) if output_dir else (EXPERIMENT_DIR / "results")
    out_dir.mkdir(parents=True, exist_ok=True)
    status_path = out_dir / "layer2_external_status.json"

    breaker = BatchCircuitBreaker(max_tasks=6, max_total_usd=0.50)
    try:
        adapter = OpenAICompatibleHTTPAdapter.from_isolated_env(env=env, circuit_breaker=breaker)
    except ExternalModelBlockedError as exc:
        report: dict[str, Any] = {
            "work_package": "P02-01",
            "experiment_layer": "LAYER_2_EXTERNAL_HTTP_MODEL",
            "timestamp_utc_epoch": round(time.time(), 3),
            "status": "BLOCKED",
            "simulated_success": False,
            "p08_target_hardware_metrics": "UNKNOWN (GATED BY UPSTREAM)",
            "circuit_breaker_limits": {
                "max_tasks": breaker.max_tasks,
                "max_total_usd": breaker.max_total_usd,
                "l2_per_task_tokens": 100_000,
                "l2_per_task_usd": 0.50,
                "l2_per_task_timeout_sec": 300,
            },
            "preregistered_task_ids": list(PREREGISTERED_LAYER2_TASKS),
            **exc.details,
        }
        status_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return report

    trace_dir = out_dir / "layer2_traces"
    trace_dir.mkdir(parents=True, exist_ok=True)
    results = []
    circuit_breaker_tripped = False
    circuit_breaker_reason: str | None = None

    with tempfile.TemporaryDirectory(prefix="omega_p02_l2_") as tmp:
        tmp_path = pathlib.Path(tmp)
        for tid in PREREGISTERED_LAYER2_TASKS:
            try:
                breaker.check_before_task()
                spec, meta = build_task_fixture(tmp_path, tid)
                store = StateStore(trace_dir, tid, explicit_secrets=[adapter._api_key])
                gateway = ToolGateway(
                    sandbox_root=pathlib.Path(spec.sandbox_root),
                    allowed_tools=spec.allowed_tools,
                    sandbox_mount_mode=spec.sandbox_mount_mode,
                    state_store=store,
                    fault_config=meta.get("fault_config"),
                )
                runtime = AgentRuntime(
                    adapter=adapter,
                    gateway=gateway,
                    state_store=store,
                    evaluator_fn=evaluate_task,
                )
                results.append(runtime.run(spec, resume=False))
            except BatchCircuitBreakerError as exc:
                circuit_breaker_tripped = True
                circuit_breaker_reason = str(exc)
                break

    report = {
        "work_package": "P02-01",
        "experiment_layer": "LAYER_2_EXTERNAL_HTTP_MODEL",
        "timestamp_utc_epoch": round(time.time(), 3),
        "status": "COMPLETED" if not circuit_breaker_tripped else "STOPPED_BY_CIRCUIT_BREAKER",
        "model_id": adapter.model_id,
        "circuit_breaker_tripped": circuit_breaker_tripped,
        "circuit_breaker_reason": circuit_breaker_reason,
        "total_cost_usd": breaker.total_cost_usd,
        "preregistered_task_ids": list(PREREGISTERED_LAYER2_TASKS),
        "metrics_summary": aggregate_batch_metrics(results),
        "task_results": [dataclasses.asdict(r) for r in results],
    }
    status_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    res = run_layer2_experiment()
    print(f"LAYER2_STATUS={res['status']} REASON={res.get('reason', 'OK')} COST_USD={res.get('total_cost_usd', 0.0)}")
