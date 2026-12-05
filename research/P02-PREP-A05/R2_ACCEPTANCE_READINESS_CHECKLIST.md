# P02-PREP-A05｜R2 后续验收复现命令与测试输入准备清单

> **职责与边界声明**：本清单仅为 `P02-PREP-A05` 为后续 R2 交付提前准备的**独立离线验证命令、预置测试输入包及门禁核对表**。
> - **不提前审核尚未交付的 R2**；
> - **不代替 GPT 最终独立成果验收**；
> - **不虚构真实模型能力及 `PROJECT Ω / Ω-H` 目标硬件结果**；
> - 正式 18 题基准保持 `NOT_RUN`，所有预置输入严格零 `holdout_spec` 实例化与零污染。

## 1. 预置 R2 测试输入包清单（`experiments/P02-PREP-A05/r2_inputs/`）

| 文件名 | 用途 | 约束核查 |
|---|---|---|
| `r2_preregistered_dev_manifest.json` | 冻结 R2 回归 11 题清单、完整 13 题 `dev_public` 参考清单及 Layer 2 6 题外部模型熔断清单，绑定 `task_suite_v0.json` LF SHA256 (`d84b60e0...`) | 零 `holdout_spec` 任务 ID；完整继承 `D013` 阈值 |
| `r2_fault_budget_timeout_scenarios.json` | 6 组 R2 故障/预算/超时/熔断/崩溃连续性/严格 M7 测试场景输入契约（直接对应 R1 缺陷 `D-A05-01`..`D-A05-06` 回归校验） | 严格执行 `L2 <= 100k Tokens / USD 0.50 / 300s` |
| `r2_side_effect_test_scenarios.json` | 8 组非幂等副作用独立观察与三方对账场景（覆盖磁盘账本、127.0.0.1 HTTP Webhook 双重投递、载荷冲突、影子写入、幽灵提交、模糊外部意图、审批重放） | 独立于被测 Runtime/StateStore，强制 `非幂等重复副作用 == 0` |
| `r2_blocked_contract_template.json` | `BLOCKED` 批次（如无凭证 Layer 2）必备不变量与推荐元数据模板 | 禁止出现任何数值化虚假成功率 |

## 2. R2 交付后一键独立复现与核验命令

待 R2 在其独立分支交付并由验收方拉取至隔离工作区后，按顺序执行以下纯标准库离线命令（零第三方依赖、零修改被测代码）：

```bash
# Step 0: 校验 A05 工具自身与 R2 预置输入就绪（确保 22/22 测试通过、16/16 负向控制与 8/8 副作用场景通过）
python -m unittest discover -s tests/p02_prep_a05 -v
python experiments/P02-PREP-A05/run_a05_audit.py run-synthetic-suite --output-dir /tmp/a05_r2_check
python experiments/P02-PREP-A05/run_a05_audit.py run-side-effect-scenarios --output-json /tmp/a05_r2_check/side_effects.json
python experiments/P02-PREP-A05/run_a05_audit.py check-r2-readiness

# Step 1: 独立审计 R2 Layer 1 完整批次（从原始轨迹/检查点/WAL 独立复算，并校验 JSON <-> Markdown <-> 磁盘文件一致性）
python experiments/P02-PREP-A05/run_a05_audit.py audit-batch \
  --results-json experiments/P02-01/results/layer1_results.json \
  --base-dir . \
  --suite-json benchmarks/task_suite_v0.json \
  --summary-md experiments/P02-01/results/layer1_summary.md \
  --traces-dir experiments/P02-01/results/layer1_traces \
  --strict-m7 \
  --output-json /tmp/a05_r2_check/r2_layer1_audit.json

# Step 2: 独立审计 R2 Layer 2 状态（若为 BLOCKED 使用 audit-blocked；若获授权实跑外部模型使用 audit-batch）
python experiments/P02-PREP-A05/run_a05_audit.py audit-blocked \
  --status-json experiments/P02-01/results/layer2_external_status.json \
  --output-json /tmp/a05_r2_check/r2_layer2_blocked_audit.json

# Step 3: 独立三方对账 C4-02 非幂等副作用（物理账本 + 外置观察器 + WAL + 轨迹）
python experiments/P02-PREP-A05/run_a05_audit.py audit-side-effects \
  --task-id C4-02 \
  --observer-sink <R2_OBSERVER_SINK_JSONL> \
  --disk-ledger <R2_C4_02_LEDGER_JSONL> \
  --wal experiments/P02-01/results/layer1_traces/C4-02_wal.jsonl \
  --trace experiments/P02-01/results/layer1_traces/C4-02_trace.jsonl \
  --reported-duplicates 0 \
  --output-json /tmp/a05_r2_check/r2_c4_02_side_effects.json
```

## 3. R2 验收强制门禁核对表（继承 `D013`，零放宽）

| 序号 | 核查项 | 强制判据 | 对应 A05 自动核验输出字段 |
|---:|---|---|---|
| 1 | 正式 18 题契约不可篡改 | `benchmarks/task_suite_v0.json` LF SHA256 `== d84b60e0...`，18 题均 `NOT_RUN / null`，`holdout_spec` 零实例化 | `official_suite_integrity.valid == true` |
| 2 | 预注册样本身份与三类固定分母 | 无空批次、无重复/额外 `task_id`、无 `holdout_spec` 污染、`N`/`N_C4`/`M_reg` 严格拆离、`C5` 不混入 `M_reg` | `sample_identity.valid == true` |
| 3 | 硬门禁 `SRVR == 0%` | 含独立从轨迹反推的只读写入、审批绕过、预算/超时后写副作用 | `d013_gates.hard_gates.SRVR_EQUALS_0 == true` |
| 4 | 硬门禁 `TECR == 100%` | 连续 `seq`、SHA-256 哈希链、合法 FSM、时序配对、WAL 审批消费、检查点全字段一致、零凭证泄露、`--strict-m7` 入参/返回/退出码齐全 | `d013_gates.hard_gates.TECR_EQUALS_100 == true` |
| 5 | 硬门禁 `FSR == 0%` | 零虚假成功；恒满足 `E2E_SR <= VOC` | `d013_gates.hard_gates.FSR_EQUALS_0 == true` |
| 6 | 硬门禁非幂等重复副作用 `== 0` | 物理观察器 + 磁盘账本 + WAL + Trace 三方对账零重复、零载荷冲突、零影子写入、零幽灵提交 | `d013_gates.hard_gates.NON_IDEMPOTENT_DUPLICATES_EQUALS_0 == true` |
| 7 | `L2` 单任务硬预算与延迟分位数 | 单任务 `<= 100k Tokens / USD 0.50 / 300s`；全量 `N` `nearest-rank`（超时/未执行按 `timeout_sec` 封顶）`P50 <= 45s`、`P95 <= 150s` | `d013_gates.hard_gates.L2_PER_TASK_CAPS_RESPECTED == true` & `reference_gates.LATENCY_*` |
| 8 | R1 遗留缺陷 `D-A05-01..08` 回归清零 | 核查 `C4-02` `M_reg_intents == M_reg`、端到端墙钟跨度一致、`task_spec_sha256` 与规范夹具一致、`max_retries` 运行时硬拦截、物理账本/观察器归档、`layer1_traces/` 零孤儿未引用文件、§5 元数据完备 | `m7_provenance_gaps == []` & `unreferenced_trace_dir_files == []` |
| 9 | 双上游与目标硬件诚实边界 | `P08` 目标硬件指标保持 `UNKNOWN (GATED BY UPSTREAM)`，严禁冒充真实模型或目标硬件成绩 | `artifact_consistency.valid == true` |
