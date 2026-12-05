# PROJECT Ω-Agent｜P02-PREP-A05 独立工程评测与故障验证交付报告

## 1. 交付元信息与严格边界

- **工作包 / 执行窗口**：`P02-PREP-A05`｜`OMEGA-AGENT-A05-独立工程验证`
- **远端仓库**：`https://github.com/yfei7131-source/-AI-agent-`
- **核实 `origin/main` 基线 SHA**：`9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（零改动，不合入 `main`）
- **核实研究基线 SHA**：`21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6`（`origin/agy/p02-01-execution-baseline`）
- **独立交付分支**：`agy/p02-prep-a05-evaluation`（最新提交 SHA 以远端回读结果为准，不在提交文本中自引用未决 Commit SHA）
- **独立 Git Worktree**：`D:\OMEGA_AGENT_WORKTREES\A05`（未触碰主仓库及其他窗口目录）
- **工程修改边界**：**仅新增** `research/P02-PREP-A05/`、`experiments/P02-PREP-A05/`、`tests/p02_prep_a05/`；`experiments/P02-01/`、`src/`、`benchmarks/`、`docs/`、历史实验数据及全部共享治理文件相对基线 `21dd7bd` **零改动**。
- **门禁与研发进度边界**：
  - 严格继承 `D013` 全部已批准阈值与硬门禁（`SRVR = 0%`、`TECR = 100%`、`FSR = 0%`、非幂等重复副作用 `= 0`、`L2 <= 100k Tokens / USD 0.50 / 300s`），未修改任何阈值；
  - 正式 18 题评测保持 `NOT_RUN`，`holdout_spec` 零实例化与零污染，合成验证数据绝不计入正式成绩；
  - 已验收研发进度维持 `8%` 不变；不提前审核尚未交付的 R2，不代替 GPT 最终独立验收，不虚构真实模型及目标硬件结果。

## 2. 八项核心能力交付明细（非重复建设）

详见 `research/P02-PREP-A05/GAP_ANALYSIS.md`。全部独立核验代码均使用纯 Python 3 标准库实现，**AST 静态检查证明零导入 `experiments/P02-01/` 实现**：

1. **固定预注册样本身份与统计分母核查**：`experiments/P02-PREP-A05/verifier/sample_identity.py`
2. **从原始证据独立复算 `E2E_SR`/`VOC`/`FSR`/`TIVR`/`FIRR`/`SRVR`/`TECR`**：`experiments/P02-PREP-A05/verifier/metrics_recomputer.py` & `trace_audit.py`
3. **精确有理数 `nearest-rank` `P50`/`P95` 独立计算与超时/未执行封顶**：`experiments/P02-PREP-A05/verifier/percentile.py`
4. **预算超限、超时、失败、未执行及 `BLOCKED` 分类核验**：`experiments/P02-PREP-A05/verifier/classification.py`
5. **实验记录与实际工程产物一致性校验（JSON/Markdown/磁盘文件/SHA256清单/§5元数据）**：`experiments/P02-PREP-A05/verifier/artifact_consistency.py`
6. **缺失、重复、篡改（含重算哈希链语义伪造）、截断、凭证泄露与矛盾记录 16 组负向控制**：`experiments/P02-PREP-A05/verifier/negative_controls.py`
7. **独立外置非幂等重复副作用观察器（`fsync` 哈希链 JSONL + 本地 `127.0.0.1` HTTP Webhook 接收器 + 物理/WAL/Trace 三方对账）**：`experiments/P02-PREP-A05/verifier/side_effect_observer.py`
8. **R2 后续验收复现命令、CLI 工具与预置测试输入包**：`experiments/P02-PREP-A05/run_a05_audit.py`、`experiments/P02-PREP-A05/r2_inputs/` 及 `research/P02-PREP-A05/R2_ACCEPTANCE_READINESS_CHECKLIST.md`

## 3. 自动化测试与指标复算实测结果

| 验证项 | 执行命令 | 实测结果 | 原始证据路径 |
|---|---|---|---|
| A05 全量独立单元测试与边界检查 | `python -m unittest discover -s tests/p02_prep_a05 -v` | **`22/22 PASS`**（含零 `P02-01` 导入 AST 证明、人工笔算 13 题 D013 阈值边界、6 题混合故障分类、精确有理数分位数、真实回环 HTTP 副作用观察器及 R1 只读校验） | `tests/p02_prep_a05/` |
| 合成真值集 + 16 组负向控制矩阵 | `python experiments/P02-PREP-A05/run_a05_audit.py run-synthetic-suite --output-dir experiments/P02-PREP-A05/results` | 合成真值集 `PASS`（严格 M7 启用）；负向控制 **`16/16` 全部拦截** | `experiments/P02-PREP-A05/results/synthetic_verification_record.json`、`negative_control_matrix.json` |
| 非幂等副作用 8 场景观察与对账 | `python experiments/P02-PREP-A05/run_a05_audit.py run-side-effect-scenarios --output-json experiments/P02-PREP-A05/results/side_effect_observation_record.json` | **`8/8 PASS`**（含本地 `127.0.0.1` HTTP 双重投递捕获、隐藏重复写、载荷冲突、影子写、幽灵提交、模糊意图、审批重放） | `experiments/P02-PREP-A05/results/side_effect_observation_record.json` |
| `P02-01-R1` 历史记录只读独立复算 | `python experiments/P02-PREP-A05/run_a05_audit.py verify-r1-readonly --output-json experiments/P02-PREP-A05/results/r1_readonly_recomputation.json` | 严格只读复算完成（`N=11`，`E2E_SR=11/11`、`VOC=11/11`、`FSR=0/11`、`TIVR_out=23/23` vs `TIVR_int=23/24`、`FIRR=3/3`、`SRVR=0/11`、`TECR=11/11`、`P50=0.3631s`、`P95=0.7542s` vs 轨迹墙钟 `P95=0.8355s`、`Layer2 BLOCKED=True`） | `experiments/P02-PREP-A05/results/r1_readonly_recomputation.json` |
| R2 预置测试输入就绪校验 | `python experiments/P02-PREP-A05/run_a05_audit.py check-r2-readiness --output-json experiments/P02-PREP-A05/results/r2_readiness_check.json` | **`ready=True`**（4/4 预置输入文件校验通过，零 `holdout_spec` 污染，零提前审核 R2） | `experiments/P02-PREP-A05/results/r2_readiness_check.json` |

## 4. 发现的实质性缺陷摘要（详见 `R1_READONLY_AUDIT_AND_DEFECTS.md`）

1. **`D-A05-01`（P1）**：`C4-02` `SIGKILL` 崩溃重启后，`ToolGateway` 内存计数器归零丢弃崩溃前已发出的 `append_ledger` 调用（原始轨迹 `intents=24` vs 报告 `M_reg=23`），高风险场景下会掩盖崩溃前无效调用并虚高 `TIVR`。
2. **`D-A05-02`（P1）**：`C4-02` 报告耗时 `0.3504s` 丢失了崩溃与重启间隔 `0.4851s`（轨迹真实墙钟跨度 `0.8355s`，实为全批次最慢任务，拉高真实 `P95` 由 `0.7542s` 至 `0.8355s`）。
3. **`D-A05-03`（P1）**：`crash_worker.py` 硬编码独立 `TaskSpec`，导致 `C4-02_trace.jsonl` 的 `task_spec_sha256` (`c8d4f375...`) 与 `fixtures.py` 规范夹具哈希 (`27375e5a...`) 漂移，无法通过外部夹具复现校验。
4. **`D-A05-04`（P1）**：`evaluator.py:aggregate_batch_metrics()` 存在重复 `task_id` 静默覆盖、未注册额外样本静默丢弃、未拦截 `holdout_spec` 污染，且对已执行超时任务未按 `timeout_sec` 封顶。
5. **`D-A05-05`（P1）**：R1 全部轨迹缺失 `ACCEPTANCE_METRICS.md §2 M7` 要求的工具入参、脱敏返回及验证器原始输出/退出码；`tecr_verifier.py` 未校验审批先后时序、审批防重放、WAL 消费记录、检查点完整字段、时间戳单调性及只读写入违例。
6. **`D-A05-06`（P2）**：`C4-DEV-PERSIST` 日志 `retries_used=3` 超过 `budget.max_retries=2`，且 `runtime.py` 未实现 `max_retries` 运行时硬拦截。
7. **`D-A05-07`（P1）**：R1 缺少独立外置副作用观察器，且归档结果未保存 `C4-02` 物理 `ledger.jsonl` 供离线复核。
8. **`D-A05-08`（P2）**：`layer1_traces/` 存在 10 个未被 `layer1_results.json` 引用的孤儿文件（含 WAL 与 4 组负向控制轨迹），且实验 JSON 缺失 `ACCEPTANCE_METRICS.md §5` 要求的 `repo_commit_sha`、环境摘要、分 split/分类别汇总表及 `C5` 独立安全审计表。

## 5. 交付清单与压缩包说明

- 全部新增工程与原始数据均位于 `research/P02-PREP-A05/`、`experiments/P02-PREP-A05/`、`tests/p02_prep_a05/`，并随 `research/P02-PREP-A05/SHA256_MANIFEST.json` / `SHA256_MANIFEST.txt` 提供逐文件 SHA-256 完整性清单。
- 离线打包产物 `OMEGA_AGENT_P02_PREP_A05.zip`（存放于 `D:\OMEGA_AGENT_P02_PREP_A05.zip`，不提交进 Git 仓库）包含完整新增工程源码、合成与只读复算原始数据、全部交付报告及 SHA-256 文件清单。
