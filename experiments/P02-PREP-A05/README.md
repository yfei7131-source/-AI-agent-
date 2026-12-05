# P02-PREP-A05｜独立工程评测与故障验证工具包

> **工程边界与隔离声明**：本目录为 `P02-PREP-A05` 独立工程核验工具、合成测试数据、离线负向控制及 R2 验收输入准备包（纯 Python 3 标准库，**零导入 `experiments/P02-01/` 实现**，不重复建设 Agent Runtime / 沙箱 / 适配器评测框架）。
> - 严格继承 `D013` 全部已批准阈值与硬门禁（`SRVR == 0%`、`TECR == 100%`、`FSR == 0%`、非幂等重复副作用 `== 0`、`L2 <= 100k Tokens / USD 0.50 / 300s`），不修改任何阈值；
> - `benchmarks/task_suite_v0.json` 18 题正式契约严格保持 `NOT_RUN`；不实例化或污染 `holdout_spec`；合成实验结果绝不计入正式成绩；
> - 对 `P02-01-R1` 仅作只读历史记录独立复算，不冒充动态复跑；不提前审核尚未交付的 R2，不代替 GPT 最终独立验收，不虚构真实模型及目标硬件指标。

## 模块结构（仅补齐现有工程缺失能力）
- `verifier/constants.py`：冻结 `D013` 阈值、`L2` 硬上限及 `ARCHITECTURE.md` 合法 FSM 边表。
- `verifier/sample_identity.py`：固定预注册样本身份、`holdout_spec` 防污染、三类固定分母（`N` / `N_C4` / `M_reg`）与防拆分子集规避门禁核查。
- `verifier/percentile.py`：基于精确有理数（`fractions.Fraction`）的 `nearest-rank` `P50`/`P95` 独立计算、超时与未执行样本 `timeout_sec` 封顶核验。
- `verifier/trace_audit.py`：从原始磁盘 `trace.jsonl`/`checkpoint.json`/`wal.jsonl` 独立提取并交叉校验任务事实（哈希链、时序、审批先挂起后执行与防重放、只读违规、预算/步数/超时越界、M7 证据完整性）。
- `verifier/classification.py`：预算超限、超时、失败（合规非正向 vs 非合规失败）、未执行及 `BLOCKED` 分类核验。
- `verifier/side_effect_observer.py`：独立于 Runtime/StateStore 的外置 `fsync` 哈希链副作用观察器（`IndependentSideEffectObserver` + 本地回环 HTTP `LoopbackSideEffectSinkServer`）及三方对账器（物理/WAL/Trace）。
- `verifier/metrics_recomputer.py`：直接从原始证据独立复算全部七项核心指标、分 split/分类别表、`C5` 独立安全审计表及 `D013` 门禁结果，并比对 `metrics_summary` 差异。
- `verifier/artifact_consistency.py`：实验 JSON ↔ Markdown 汇总 ↔ 磁盘轨迹/检查点/WAL ↔ `task_suite_v0.json` SHA256 ↔ SHA256 清单一致性核验。
- `verifier/negative_controls.py`：16 组覆盖缺失、重复、篡改（含重算哈希链语义伪造）、截断日志、凭证泄露、矛盾记录、越权与隐藏重复副作用的负向控制矩阵。
- `run_a05_audit.py`：零依赖 CLI 入口。
- `synthetic_data/`：人工可复算合成数据集与预期真值。
- `r2_inputs/`：R2 验收前预置的测试输入契约与场景配置（零 `holdout_spec` 污染）。
- `results/`：只读 R1 复算记录、合成验证记录、负向控制记录与副作用观察记录。

## 离线复现命令
```bash
# 1. 运行 A05 全量独立自动化测试（含零 P02-01 导入耦合检查）
python -m unittest discover -s tests/p02_prep_a05 -v

# 2. 运行合成真值集与 16 组负向控制矩阵
python experiments/P02-PREP-A05/run_a05_audit.py run-synthetic-suite --output-dir experiments/P02-PREP-A05/results

# 3. 只读独立复算 P02-01-R1 历史实验记录（不修改 P02-01，不冒充动态复跑）
python experiments/P02-PREP-A05/run_a05_audit.py verify-r1-readonly --output-json experiments/P02-PREP-A05/results/r1_readonly_recomputation.json

# 4. 校验 R2 验收输入准备就绪状态（不提前审核 R2）
python experiments/P02-PREP-A05/run_a05_audit.py check-r2-readiness --output-json experiments/P02-PREP-A05/results/r2_readiness_check.json
```
