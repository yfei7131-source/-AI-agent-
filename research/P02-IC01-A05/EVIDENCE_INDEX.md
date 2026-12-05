# 技术成果与证据索引

ZIP 的 `FILE_INDEX.json` 记录五个冻结 Git 树各文件的原路径、Git blob、实际归档成员、字节长度和 SHA-256。该索引还记录随附 A03/A04/A05 历史 ZIP 的来源 SHA-256 及文件差异。新核验材料按 GitHub 增量路径保存，ZIP 外层回执记录最终提交的远端 SHA，避免提交自引用。

| 成果 | 固定输入证据 | 本轮复核 |
|---|---|---|
| 治理与需求 | main 与 R4 的 `ROADMAP.md`、`PRD.md`、`ARCHITECTURE.md`、`DECISIONS.md`、`STATE.md` | [门禁矩阵](EXIT_GATES.md)、[五版本 Git blob 核验](evidence/input_verification.json) |
| R4 技术路线、A01/A02/A03/A04/A05/A09 能力与风险 | R4 `research/P02-01/TECHNOLOGY_EVALUATION.md`、`docs/P02-01_DELIVERY.md`、`experiments/P02-01/runner/` | [综合报告 §2、§6](FINAL_REPORT.md)、[候选](CANDIDATE_INTEGRATION.md) |
| R4 固定身份及三套分母、分组、墙钟、预算、M7 | R4 `experiments/P02-01/results/layer1_results.json`、`layer1_summary.md`、完整 `layer1_traces/`；R4 `benchmarks/` | [原始](evidence/audits/r4_original/strict_m7.json)、[复跑](evidence/audits/r4_rerun/strict_m7.json)、[逐题补充](evidence/independent_review.json) |
| 恢复、物理副作用、审批 | R4 `layer1_evidence/`、C4-02/C5-03B WAL、检查点、轨迹及批准消费回执 | [原始 C4 对账](evidence/audits/r4_original/c402_effects.json)、[复跑 C4 对账](evidence/audits/r4_rerun/c402_effects.json)、[C5 快照对账](evidence/independent_review.json) |
| R4 原生运行、预算和治理 | R4 `run_layer1_baseline.py`、`tests/`、`tests/validate_p01_specs.py` | [复跑源输出](evidence/runs/R4/experiments/P02-01/results/layer1_results.json)、[53 项日志](evidence/raw_logs/r4_unittest_wsl2.log)、[14 项日志](evidence/raw_logs/r4_governance_wsl2.log) |
| A03 机制收益、预注册、试验边界 | A03 `research/P02-PREP-A03/`、`preregistration.json`、三个机制的轨迹与结果、原版测试 | [复跑原始数据](evidence/runs/A03/experiments/P02-PREP-A03/results/a03_comparison_results.json)、[测试日志](evidence/raw_logs/a03_unittest_wsl2.log) |
| A03 与 R4 候选兼容 | A03 `gateway_ext.py`、`tasks/evaluator.py` 与 R4 `runner/tool_gateway.py`、`runner/tecr_verifier.py` | [混合原始数据和失败](evidence/runs/A03-on-R4/experiments/P02-PREP-A03/results/a03_comparison_results.json)、[离线回环测试](evidence/raw_logs/a03_on_r4_legacy_loopback_wsl2.log) |
| A04 累计、峰值、恢复和边界 | A04 `research/P02-PREP-A04/`、`context_lab/`、`ablation_and_comparison_raw.json`、`scenario_metrics.csv` | [复跑 JSON](evidence/runs/A04/experiments/P02-PREP-A04/results/ablation_and_comparison_raw.json)、[复跑 CSV](evidence/runs/A04/experiments/P02-PREP-A04/results/scenario_metrics.csv)、[测试日志](evidence/raw_logs/a04_unittest_windows.log) |
| A05 独立工具与负向验证 | A05 `experiments/P02-PREP-A05/`、`tests/p02_prep_a05/`、`research/P02-PREP-A05/` | [22 项日志](evidence/raw_logs/a05_unittest_windows.log)、[负向控制](evidence/audits/A05_synthetic/negative_control_matrix.json)、[副作用观察](evidence/audits/A05_synthetic/side_effect_scenarios.json) |
| 真实模型和上下游边界 | R4 和 A03 原始 Layer 2 状态、R4 D005/D012/D013 | [R4 阻塞原始状态](evidence/runs/R4/experiments/P02-01/results/layer2_external_status.json)、[A03 阻塞原始状态](evidence/runs/A03/experiments/P02-PREP-A03/results/a03_layer2_external_status.json) |
| 剩余问题、异常与复现 | R4 交付报告、A02 R2 历史及最终 R4 安全报告 | [缺陷清单](REMAINING_ISSUES.md)、[环境和复现](REPRODUCTION.md)、[本轮原样命令日志](evidence/raw_logs/) |

## 提供的历史包

A03 和 A05 历史 ZIP 的额外报告、提交回执与校验清单作为补充证据。A04 历史 ZIP 另有原测试记录。其 `ablation_and_comparison_raw.json`、`experiment_summary.md`、`scenario_metrics.csv` 与固定 Git 字节存在差异，作为历史单独运行保留。固定 Git 与本轮复跑是主报告的定量来源。A02 R2 的历史资料用于识别旧版本来源。A02 最终独立 R4 证据在同批只读接入，ZIP 的 external/A02-R4-8030d6a7 关联 A02 原验收报告、数据及原始日志，包括 A02 的异常尝试。 [A02 回执](evidence/a02_readback.json) · [A02 独立报告](https://github.com/yfei7131-source/-AI-agent-/blob/8030d6a7fff246c78ee049c19720a3d16fbe780f/research/P02-VERIFY-A02-R4/evidence/FINAL_SECURITY_REPORT.md) [A02 R2 固定参考](https://github.com/yfei7131-source/-AI-agent-/commit/fa57f4fcc3c306d068d1bb58262f0c3acaf1b6e3)
