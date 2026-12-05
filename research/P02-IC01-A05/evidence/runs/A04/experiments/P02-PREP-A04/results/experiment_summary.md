# P02-PREP-A04 Controlled Experiment Results Summary

> **Epistemic Boundary Notice**:
> - All context sizes below are exact **UTF-8 serialized JSON bytes** (`bytes`), **NOT** real LLM Token counts.
> - Deterministic compaction & extraction experiments verify engineering context/state mechanisms ONLY; they do **NOT** prove real LLM reasoning capability gains.
> - External LLM calls: `0`; Paid API spend: `USD 0.00`; Official 18-task benchmark: `NOT_RUN`; P08 target hardware metrics: `UNKNOWN (GATED BY UPSTREAM)`.

## 1. Aggregate Comparison Across Core Scenarios (SCEN-01 to SCEN-04)

| Mechanism | Peak Bytes | Cumulative Bytes | Checkpoint Bytes | Steps >32KB | Constraint Ret. | Key Fact Ret. | Citation Acc. | Ext. Calls | Dup. Calls | Cache Hits | Stale Reads | Mean Retr. (ms) | Recovery Acc. | Isolation |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `A_FULL_HISTORY` | 241,347 | 8,682,542 | 748,200 | 54 | 100.0% | 100.0% | 0.0% | 44 | 9 | 0 | 0 | 0.0000 | 100.0% | 0/4 |
| `B_SLIDING_WINDOW_W6` | 208,160 | 7,132,139 | 530,956 | 54 | 100.0% | 82.6% | 0.0% | 50 | 15 | 0 | 0 | 0.0000 | 87.5% | 0/4 |
| `B_SLIDING_WINDOW_W4` | 207,628 | 5,344,798 | 349,452 | 45 | 100.0% | 73.9% | 0.0% | 50 | 15 | 0 | 0 | 0.0000 | 62.5% | 0/4 |
| `C_STRUCTURED_COMPACT` | 15,232 | 640,554 | 82,821 | 0 | 100.0% | 100.0% | 100.0% | 35 | 0 | 9 | 0 | 0.5369 | 100.0% | 4/4 |

## 2. Relative Measured Deltas (Mechanism C vs A / B-W6)
- Cumulative context bytes reduction vs A: **92.62%**
- Peak single-step context bytes reduction vs A: **93.69%**
- Checkpoint snapshot bytes reduction vs A: **88.93%**
- Cumulative context bytes reduction vs B-W6: **91.02%**
- Duplicate tool calls reduction vs B-W6: **100.0%**
- Duplicate tool calls reduction vs A: **100.0%**

## 3. SCEN-05 Multi-Task Isolation
- Tasks tested: `3` | Cross-task canary leaks: `0` | Cross-task cache contamination: `False` | Adversarial probes blocked: `3/3` | Passed: `True`

## 4. SCEN-06 Failure-Boundary Stress Probes (Mechanism C Limits)
- **Boundary 1 (Unextracted ad-hoc detail in 64 KB log)**: Compaction-only retained=`False` -> On-demand search recovered=`True` in `9.4648 ms`.
- **Boundary 2 (Pinned budget overflow at 4 KB cap)**: Pinned facts=`45` -> Fail-closed raised=`True`.
- **Boundary 3 (100% write churn over 6 cycles)**: Cache hits=`0`, Invalidations=`5`, Stale reads=`0`.
