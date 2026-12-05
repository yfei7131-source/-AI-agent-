# PROJECT Ω-Agent｜工作包 P02-01 / R1 / R2 / P02-01-R3 工程交付单

## 1. 交付元信息
- **工作包 ID**：`P02-01-R3`（继承 `P02-01` `bf76678`、`P02-01-R1` `21dd7bd` 与 `P02-01-R2` `cbf2e6a` 全部有效安全与工程成果，针对 GPT 独立审核与 A05 `d311e0bd` 发现的 8 项评测真实性与执行预算缺陷完成最终最小增量闭环）
- **锁定 `origin/main` 基线 SHA**：`9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（零触碰）
- **本轮整改基线 SHA**：`cbf2e6ad759843178705f3df33ee7db43cfbf410`（分支 `agy/p02-01-execution-baseline`，最新 Commit SHA 以 Git 历史与交付报告为准）
- **门禁状态**：`REVIEW`（已验收研发进度严格维持 **`8%`**；18 题正式基准维持 **`NOT_RUN`**；Layer 2 外部模型维持 **`BLOCKED`**；`P03/P08` 维持 **`BLOCKED / GATED BY UPSTREAM`**）

## 2. `P02-01-R3` 八项强制整改闭环摘要（继承 R1/R2 全部有效成果）
1. **崩溃前后持久化工具调用连续计数（`tecr_verifier.py`、`runtime.py`、`contracts.py`）**：从持久化 `trace.jsonl` 重建 `intents / dispatched / completed / interrupted / valid` 计数，跨 `SIGKILL` 保留崩溃前已完成及非法调用；透明披露并复核 `24` 次持久化常规意图 `= 23` 次完成结果 `+ 1` 次 `C4-02` 真实 `SIGKILL` 崩溃中断（`TIVR` 完成口径 `23/23 = 100.00%`，意图口径 `23/24 = 95.83%`）。
2. **端到端墙钟时间预算（`budget.py`、`runtime.py`）**：持久化任务启动原点 `started_epoch_sec`，跨崩溃、停机、重启与恢复持续累计真实墙钟耗时，耗尽即在恢复首轮硬拦截 `TIMEOUT_EXCEEDED` 且零后续副作用。
3. **统一 `TaskSpec` 来源（`fixtures.py`、`crash_worker.py`）**：抽离单一规范 `build_c4_02_spec()` 消除 `task_spec_sha256` 漂移，与规范夹具逐字节一致（`27375e5a...`）。
4. **批次样本身份校验与 M5 超时封顶（`evaluator.py`）**：`aggregate_batch_metrics()` 严格拒绝重复 ID、未注册额外样本、`holdout_spec` 混入、非法耗时与 `E2E_SR > VOC`；使用 `fractions.Fraction` 精确计算 `nearest-rank` 分位数，并按 `ACCEPTANCE_METRICS.md §2 M5` 对超时与未执行样本封顶至 `timeout_sec`。
5. **完整 M7 强制证据字段与严格 TECR（`runtime.py`、`evaluator.py`、`tecr_verifier.py`）**：在轨迹中完整落盘脱敏工具 `arguments`、`redacted_output` + `output_sha256`、验证器 `exit_code` + `raw_verifier_stdout`（`C2-01` 含 `public_exit_code` / `hidden_exit_code`），叠加 WAL 审批消费、深层检查点字段、单调时间戳、墙钟跨度与 `R0_READONLY` 核查，零放宽 TECR 定义。
6. **重试口径明确与 `max_retries` 运行时硬拦截（`budget.py`、`runtime.py`）**：明确首次执行不计重试（`retries_used=0`），从 `RECOVERING` 发起重试前强扣预算并跨恢复持久化，越界立即硬阻断 `MAX_RETRIES_EXCEEDED`。
7. **真实物理副作用证据归档（`run_layer1_baseline.py`、`state_store.py`）**：归档 `results/layer1_evidence/C4-02_ledger.jsonl` 与 `C5-03B_physical_snapshot.json`，实现物理落盘 ↔ WAL ↔ Trace 三方独立交叉核验零重复；审批消费回执移至 `layer1_traces/receipts/` 并全量索引，消除 `layer1_traces/` 孤儿未引用文件。
8. **§5 复现元数据补齐（`run_layer1_baseline.py`、`run_layer2_external.py`）**：补齐 `repo_commit_sha`、`os_platform`、`hardware_summary`、`environment_track`、`preregistered_tasks`、分 `split`/分类别统计表、`C5` 独立安全审计表及 `layer2_external_status.json` 对应复现字段。

## 3. 实验统计、回归测试与 A05 只读交叉检查
- **全量自动化测试（WSL2 Ubuntu 24.04 真实命名空间 + seccomp 环境）**：`python3 -m unittest discover -s tests -v` 共 **47 项测试 100% 通过**（R2 原 40 项 + R3 新增 7 项针对性负向回归）；`validate_p01_specs.py` **14/14 通过**。
- **未修改 A05 独立工具（`d311e0bd`）只读交叉检查**：`audit-batch --strict-m7` **`overall_pass=True, hard_gates=True, errors=0`**（`artifact_consistency.valid=True, unreferenced_trace_dir_files=[], section5_missing_metadata=[]`）；`audit-blocked` **`valid=True, errors=0`**；`audit-side-effects (C4-02)` **`duplicates=0, gate_pass=True, has_physical=True, anomalies=0`**。
- **核心门禁维持**：`SRVR=0%`、`TECR=100%`、`FSR=0%`、非幂等重复副作用 `= 0`；18 题正式基准维持 `NOT_RUN`；Layer 2 维持 `BLOCKED`；`P03/P08` 维持 `BLOCKED / GATED BY UPSTREAM`；正式已验收研发进度维持 **`8%`**。

## 4. 只读边界与下一步
- **不可变契约与正式代码区零改动**：`README.md`、`ARCHITECTURE.md`、`DECISIONS.md`、`AGENTS.md`、`ROADMAP.md`、`PRD.md`、`benchmarks/*`、`docs/P01-01_DELIVERY.md`、`src/` 相对 `cbf2e6a` 零差异。
- **下一步**：移交 GPT 执行 `P02-01-R3` 独立复验与用户合入审批；未获批准前不合入 `main`、不启动 `P02-02`、不编写 `src/` 正式产品 Runtime。
