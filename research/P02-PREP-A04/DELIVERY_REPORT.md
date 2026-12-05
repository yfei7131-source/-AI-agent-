# PROJECT Ω-Agent｜工作包 P02-PREP-A04 工程交付报告

## 1. 交付元信息
- **工作包 ID**：`P02-PREP-A04`（工具上下文与状态管理实验｜执行窗口 `OMEGA-AGENT-A04-工具与记忆`）
- **GitHub 仓库**：`https://github.com/yfei7131-source/-AI-agent-`
- **锁定 `origin/main` 基线 SHA**：`9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（零改动，严禁自行合入 `main`）
- **锁定研究基线 SHA**：`21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6`（`origin/agy/p02-01-execution-baseline`，零改动）
- **独立交付分支**：`agy/p02-prep-a04-context`
- **独立 Git Worktree**：`D:\OMEGA_AGENT_WORKTREES\A04`（未触碰其他窗口目录及主仓工作区）
- **最新提交 Commit SHA**：以 Git 历史及交付打包回读结果为准（不在本文件内自引用当前 commit）
- **阶段与门禁状态**：`REVIEW`（属于 `P02` 并行研究准备；**不提前启动 `P06`，不增加正式已验收研发进度 [维持 `8%`]，不修改 `P02-01`、`src/`、正式评测契约与共享治理文件**；`benchmarks/task_suite_v0.json` 18 题正式基准维持 **`NOT_RUN`**；`P03`/`P08` 双上游与目标硬件指标维持 **`BLOCKED / UNKNOWN (GATED BY UPSTREAM)`**）

---

## 2. 严格变更范围核对（仅限三处允许新增目录）

本工作包**零修改任何既有文件**，全部新增文件严格限定于以下三处授权目录：
1. **`research/P02-PREP-A04/`**（纯文档，零脚本代码）：
   - `research/P02-PREP-A04/CONTEXT_AND_STATE_RESEARCH_REPORT.md`（核心研究报告、A/B/C 实测对照、八项验证结论、最简有效方案收益/开销/失效条件及 `P06` 延后准入边界）
   - `research/P02-PREP-A04/CANDIDATE_INTERFACES.md`（面向 `P04/P05` 的候选接口契约与 `P06` 扩展钩子）
   - `research/P02-PREP-A04/DELIVERY_REPORT.md`（本交付报告）
2. **`experiments/P02-PREP-A04/`**（纯 Python 3 标准库实验代码与原始对照结果）：
   - `experiments/P02-PREP-A04/README.md`
   - `experiments/P02-PREP-A04/run_experiments.py`
   - `experiments/P02-PREP-A04/context_lab/__init__.py`
   - `experiments/P02-PREP-A04/context_lab/contracts.py`
   - `experiments/P02-PREP-A04/context_lab/isolation.py`
   - `experiments/P02-PREP-A04/context_lab/evidence_store.py`
   - `experiments/P02-PREP-A04/context_lab/mechanisms.py`
   - `experiments/P02-PREP-A04/context_lab/datasets.py`
   - `experiments/P02-PREP-A04/context_lab/harness.py`
   - `experiments/P02-PREP-A04/results/ablation_and_comparison_raw.json`
   - `experiments/P02-PREP-A04/results/scenario_metrics.csv`
   - `experiments/P02-PREP-A04/results/experiment_summary.md`
3. **`tests/p02_prep_a04/`**（零依赖自动化测试，覆盖全部 8 项验证及对抗/负向控制）：
   - `tests/p02_prep_a04/__init__.py`
   - `tests/p02_prep_a04/test_context_mechanisms.py`

---

## 3. 可运行入口与离线复现命令

- **实测环境**：Python `3.14.6`（零第三方依赖），`Windows-11-10.0.26200-SP0`，外部付费模型调用次数 `= 0`，花费 `= USD 0.00`。
- **复现命令**（在独立 worktree `D:\OMEGA_AGENT_WORKTREES\A04` 根目录执行）：

```powershell
# 1. 运行固定条件 A/B/C 对照实验与 SCEN-05 / SCEN-06 专项实验，生成原始 JSON/CSV/摘要
python experiments/P02-PREP-A04/run_experiments.py

# 2. 运行全部 9 项自动化验证与负向/对抗控制测试（覆盖验证项 V1-V8 + 失效边界）
python -m unittest discover -s tests/p02_prep_a04 -v

# 3. 核查变更范围严格限定于三处授权目录且未改动任何既有文件
git status --short
git diff --stat 21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6
```

---

## 4. 核心实测结果摘要（严格区分 UTF-8 字节与真实 Token）

- **自动化测试**：`python -m unittest discover -s tests/p02_prep_a04 -v` — **9/9 PASS（100%，耗时 ~0.95s）**。
- **固定条件四场景对照（`SCEN-01`–`SCEN-04`）**：
  - **`A_FULL_HISTORY`**：单步峰值 `241,345 B`、累计 `8,682,519 B`、快照 `748,198 B`、`54/59` 步超 32 KB、事实保留 `100.0%`、引用正确率 `0.0%`、重复调用 `9`、隔离 `0/4`、恢复正确率 `100.0%`（无篡改校验）。
  - **`B_SLIDING_WINDOW_W6`**（对齐 `P02-01` `observations[-6:]`）：单步峰值 `208,162 B`、累计 `7,132,157 B`、快照 `530,955 B`、`54/59` 步超 32 KB、事实保留降至 `82.6%`、引用正确率 `0.0%`、重复调用**恶化至 `15`**（+66.7%）、隔离 `0/4`、恢复正确率降至 `87.5%`。
  - **`B_SLIDING_WINDOW_W4`**：单步峰值 `207,629 B`、累计 `5,344,792 B`、快照 `349,451 B`、`45/59` 步超 32 KB、事实保留降至 `73.9%`、重复调用 `15`、隔离 `0/4`、恢复正确率降至 `62.5%`。
  - **`C_STRUCTURED_COMPACT`**（推荐精简方案）：单步峰值 **`15,232 B`**（较 A `-93.69%`）、累计 **`640,554 B`**（较 A `-92.62%`、较 B-W6 `-91.02%`）、快照 **`82,819 B`**（较 A `-88.93%`）、超 32 KB 步数 **`0/59`**、约束与结构化关键事实保留 **`100.0%`**、证据引用正确率 **`100.0%`**、重复调用 **`0`**（`-100%`）、陈旧读 **`0`**、按需检索均值 **`0.5048 ms`**、控制/数据隔离 **`4/4` PASS**、中断恢复正确率 **`100.0%`**（冷恢复 `36.74 ms`，含全量 SHA-256 防篡改 fail-closed 核验）。
- **专项实验**：
  - `SCEN-05` 跨任务隔离：3 个交错任务跨任务泄露 `0`、跨任务缓存污染 `False`、对抗探针拦截 `3/3`。
  - `SCEN-06` 失效边界探测：明确证实未提取自由文本在纯压缩下保留 `False`（经按需检索 `9.45 ms` 恢复为 `True`）；4 KB 窄预算下 45 条固定事实触发 fail-closed `PINNED_BUDGET_OVERFLOW`；100% 写抖动负载下缓存命中 `0` 且陈旧读 `0`。

---

## 5. 残余风险、限制与下一步

### 残余风险与边界限制
1. **非真实 Token 与非真实模型推理**：本实验全部体积以 UTF-8 字节计量，且由确定性脚本驱动；真实外部 LLM（Layer 2）及上游 `PROJECT Ω` 的真实分词压缩比、主动按需检索准确率与端到端任务成功率影响当前为 **`NOT_RUN / UNKNOWN`**。
2. **规则提取器覆盖范围有限**：对于非结构化自由文本，确定性提取无法替代模型按需查询，因此生产落地时必须将“受控压缩”与“按需证据检索接口”成对交付。
3. **间接磁盘副作用失效**：对于可能隐式写入沙箱文件的工具（如 `run_unittest`），在 `P04/P05` 正式接口中须按保守策略标记 `may_mutate=True` 或校验文件 `mtime/size`，防止跨步读缓存滞后。

### 下一步
1. 将独立分支 `agy/p02-prep-a04-context` 增量提交与离线交付包 `OMEGA_AGENT_P02_PREP_A04.zip` 移交独立审核与用户评审；
2. 严禁自行合入 `main`；待 `P02` 并行研究各窗口汇总评审完成后，将本报告推荐的精简版机制 C 候选接口纳入 `P04` 正式架构设计评审，再由 `P05` 落地至 `src/`。
