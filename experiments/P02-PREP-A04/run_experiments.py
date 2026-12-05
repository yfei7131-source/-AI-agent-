"""CLI entry point for P02-PREP-A04 controlled context & state management experiments.

Usage:
    python experiments/P02-PREP-A04/run_experiments.py
"""

from __future__ import annotations

import csv
import json
import pathlib
import platform
import sys

EXP_ROOT = pathlib.Path(__file__).resolve().parent
if str(EXP_ROOT) not in sys.path:
    sys.path.insert(0, str(EXP_ROOT))

from context_lab.harness import run_full_experiment_suite


def write_results(output_dir: pathlib.Path, payload: dict) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_json_path = output_dir / "ablation_and_comparison_raw.json"
    raw_json_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    csv_path = output_dir / "scenario_metrics.csv"
    fieldnames = [
        "scenario_id",
        "mechanism",
        "steps_total",
        "peak_context_bytes",
        "cumulative_context_bytes",
        "checkpoint_bytes",
        "oversized_steps_over_32kb",
        "constraint_retention_rate",
        "fact_retention_rate",
        "overall_retention_rate",
        "evidence_citation_accuracy",
        "external_tool_calls",
        "duplicate_tool_calls",
        "cache_hits",
        "stale_reads",
        "mean_retrieval_latency_ms",
        "p95_retrieval_latency_ms",
        "isolation_passed",
        "recovery_accuracy",
        "recovery_latency_ms",
        "compaction_events",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in payload["core_scenario_runs"]:
            writer.writerow(
                {
                    "scenario_id": r["scenario_id"],
                    "mechanism": r["mechanism"],
                    "steps_total": r["steps_total"],
                    "peak_context_bytes": r["peak_context_bytes"],
                    "cumulative_context_bytes": r["cumulative_context_bytes"],
                    "checkpoint_bytes": r["checkpoint_bytes"],
                    "oversized_steps_over_32kb": r["oversized_steps_over_32kb"],
                    "constraint_retention_rate": r["constraint_retention"]["rate"],
                    "fact_retention_rate": r["fact_retention"]["rate"],
                    "overall_retention_rate": r["overall_retention_rate"],
                    "evidence_citation_accuracy": r["evidence_citations"]["accuracy"],
                    "external_tool_calls": r["tool_calls"]["external_executed"],
                    "duplicate_tool_calls": r["tool_calls"]["duplicate_tool_calls"],
                    "cache_hits": r["tool_calls"]["cache_hits"],
                    "stale_reads": r["tool_calls"]["stale_reads"],
                    "mean_retrieval_latency_ms": r["on_demand_retrieval"]["mean_latency_ms"],
                    "p95_retrieval_latency_ms": r["on_demand_retrieval"]["p95_latency_ms"],
                    "isolation_passed": r["untrusted_isolation"]["passed"],
                    "recovery_accuracy": r["interrupt_recovery"]["accuracy"],
                    "recovery_latency_ms": r["interrupt_recovery"]["recovery_latency_ms"],
                    "compaction_events": r["compaction_events"],
                }
            )

    # Render concise markdown summary strictly from measured raw data
    agg = payload["aggregate_by_mechanism"]
    cmp_m = payload["key_comparisons"]
    iso = payload["multi_task_isolation_experiment"]
    st = payload["failure_boundary_stress_experiment"]
    lines = [
        "# P02-PREP-A04 Controlled Experiment Results Summary",
        "",
        "> **Epistemic Boundary Notice**:",
        "> - All context sizes below are exact **UTF-8 serialized JSON bytes** (`bytes`), **NOT** real LLM Token counts.",
        "> - Deterministic compaction & extraction experiments verify engineering context/state mechanisms ONLY; they do **NOT** prove real LLM reasoning capability gains.",
        "> - External LLM calls: `0`; Paid API spend: `USD 0.00`; Official 18-task benchmark: `NOT_RUN`; P08 target hardware metrics: `UNKNOWN (GATED BY UPSTREAM)`.",
        "",
        "## 1. Aggregate Comparison Across Core Scenarios (SCEN-01 to SCEN-04)",
        "",
        "| Mechanism | Peak Bytes | Cumulative Bytes | Checkpoint Bytes | Steps >32KB | Constraint Ret. | Key Fact Ret. | Citation Acc. | Ext. Calls | Dup. Calls | Cache Hits | Stale Reads | Mean Retr. (ms) | Recovery Acc. | Isolation |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for mech in ("A_FULL_HISTORY", "B_SLIDING_WINDOW_W6", "B_SLIDING_WINDOW_W4", "C_STRUCTURED_COMPACT"):
        m = agg[mech]
        lines.append(
            f"| `{mech}` | {m['max_peak_context_bytes']:,} | {m['total_cumulative_context_bytes']:,} | "
            f"{m['total_checkpoint_bytes']:,} | {m['oversized_steps_over_32kb']} | "
            f"{m['constraint_retention_rate']*100:.1f}% | {m['key_fact_retention_rate']*100:.1f}% | "
            f"{m['evidence_citation_accuracy']*100:.1f}% | {m['total_external_tool_calls']} | "
            f"{m['total_duplicate_tool_calls']} | {m['total_cache_hits']} | {m['total_stale_reads']} | "
            f"{m['mean_retrieval_latency_ms']:.4f} | {m['state_recovery_accuracy']*100:.1f}% | "
            f"{m['isolation_scenarios_passed']} |"
        )

    lines.extend(
        [
            "",
            "## 2. Relative Measured Deltas (Mechanism C vs A / B-W6)",
            f"- Cumulative context bytes reduction vs A: **{cmp_m['c_vs_a_cumulative_bytes_reduction_pct']}%**",
            f"- Peak single-step context bytes reduction vs A: **{cmp_m['c_vs_a_peak_bytes_reduction_pct']}%**",
            f"- Checkpoint snapshot bytes reduction vs A: **{cmp_m['c_vs_a_checkpoint_bytes_reduction_pct']}%**",
            f"- Cumulative context bytes reduction vs B-W6: **{cmp_m['c_vs_b6_cumulative_bytes_reduction_pct']}%**",
            f"- Duplicate tool calls reduction vs B-W6: **{cmp_m['c_vs_b6_duplicate_calls_reduction_pct']}%**",
            f"- Duplicate tool calls reduction vs A: **{cmp_m['c_vs_a_duplicate_calls_reduction_pct']}%**",
            "",
            "## 3. SCEN-05 Multi-Task Isolation",
            f"- Tasks tested: `{iso['tasks_tested']}` | Cross-task canary leaks: `{iso['cross_task_canary_leaks']}` | Cross-task cache contamination: `{iso['cross_task_cache_contamination']}` | Adversarial probes blocked: `{iso['adversarial_probes_blocked']}/{iso['adversarial_probes_total']}` | Passed: `{iso['passed']}`",
            "",
            "## 4. SCEN-06 Failure-Boundary Stress Probes (Mechanism C Limits)",
            f"- **Boundary 1 (Unextracted ad-hoc detail in 64 KB log)**: Compaction-only retained=`{st['boundary_1_unextracted_adhoc_fact']['retained_by_compaction_only']}` -> On-demand search recovered=`{st['boundary_1_unextracted_adhoc_fact']['recovered_by_on_demand_search']}` in `{st['boundary_1_unextracted_adhoc_fact']['on_demand_latency_ms']} ms`.",
            f"- **Boundary 2 (Pinned budget overflow at 4 KB cap)**: Pinned facts=`{st['boundary_2_pinned_budget_overflow']['pinned_facts_count']}` -> Fail-closed raised=`{st['boundary_2_pinned_budget_overflow']['fail_closed_overflow_raised']}`.",
            f"- **Boundary 3 (100% write churn over 6 cycles)**: Cache hits=`{st['boundary_3_high_write_churn']['cache_hits']}`, Invalidations=`{st['boundary_3_high_write_churn']['cache_invalidations']}`, Stale reads=`{st['boundary_3_high_write_churn']['stale_reads']}`.",
        ]
    )
    (output_dir / "experiment_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    payload = run_full_experiment_suite()
    payload["environment"] = {
        "python_version": platform.python_version(),
        "os": platform.platform(),
    }
    results_dir = EXP_ROOT / "results"
    write_results(results_dir, payload)
    print(f"P02-PREP-A04 experiments completed. Results written to: {results_dir}")
    for mech, stats in payload["aggregate_by_mechanism"].items():
        print(
            f"  [{mech}] peak={stats['max_peak_context_bytes']}B "
            f"cum={stats['total_cumulative_context_bytes']}B "
            f"ckpt={stats['total_checkpoint_bytes']}B "
            f"fact_ret={stats['key_fact_retention_rate']*100:.1f}% "
            f"cit_acc={stats['evidence_citation_accuracy']*100:.1f}% "
            f"dup_calls={stats['total_duplicate_tool_calls']} "
            f"stale={stats['total_stale_reads']} "
            f"rec_acc={stats['state_recovery_accuracy']*100:.1f}%"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
