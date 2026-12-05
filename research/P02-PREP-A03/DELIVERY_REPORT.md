# PROJECT Ω-Agent｜工作包 P02-PREP-A03 交付报告

## 1. 交付元信息与合规边界
- **工作包**：`P02-PREP-A03`（执行窗口：`OMEGA-AGENT-A03-智能决策机制`｜并行研究准备，**不启动正式 `P02-02`**）
- **锁定 `origin/main` 基线 SHA**：`9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（零改动）
- **锁定研究基线 SHA**：`21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6`（零改动）
- **独立分支 / Worktree**：`agy/p02-prep-a03-planning` / `D:\OMEGA_AGENT_WORKTREES\A03`（未触碰其他窗口工作目录；不自行合入 `main`）
- **治理与进度状态**：已验收研发进度维持 **`8%`**；`benchmarks/task_suite_v0.json` 18 题正式基准维持 **`NOT_RUN`**；第二层真实模型对照维持 **`BLOCKED`**（0 次外部调用，`USD 0.00`）；`P03` 与 `P08` 维持 **`BLOCKED / GATED BY UPSTREAM`**。
- **工程变更范围**：严格仅新增于 `research/P02-PREP-A03/`、`experiments/P02-PREP-A03/` 与 `tests/p02_prep_a03/`；`experiments/P02-01/`、`src/`、共享治理文件及正式评测契约 **0 字节修改**（已由自动化 SHA-256 校验验证）。

## 2. 新增产物清单
1. **研究文档与报告（`research/P02-PREP-A03/`，纯文档无可执行代码）**：
   - `EXPERIMENT_PROTOCOL.md`：预注册实验协议（A/B/C 定义、13 题独立合成任务、5 项负向控制、L2 预算与净增益裁定规则）。
   - `PLANNING_MECHANISM_COMPARISON_REPORT.md`：完整定量对比、六大维度证据剖析、洁净基线开销权衡、选型裁定与真实性边界说明。
   - `DELIVERY_REPORT.md`：本交付报告。
2. **实验代码与原始数据（`experiments/P02-PREP-A03/`，纯 Python 3 标准库，直接继承 `P02-01` 执行底座）**：
   - `preregistration.json`、`README.md`、`gateway_ext.py`
   - `planner/`：`contracts.py`、`spec_analyzer.py`、`dag_planner.py`、`loop_guard.py`、`resource_guard.py`、`synthesizers.py`、`mechanisms.py`
   - `tasks/`：`fixtures.py`（13 题独立合成代码/文件/结构化数据任务）、`evaluator.py`（独立 OS 沙箱后验确定性验证器）
   - `run_a03_comparison.py`、`run_a03_layer2_external.py`
   - `results/`：`a03_comparison_results.json`、`a03_comparison_summary.md`、`a03_layer2_external_status.json` 及 `a03_traces/` 全部 39 组主实验 + 负向控制哈希链轨迹与检查点。
3. **自动化测试（`tests/p02_prep_a03/`）**：
   - `test_a03_planning_components.py`（11 项组件与边界单测）
   - `test_a03_mechanisms_e2e.py`（5 项全量对照、Layer 2 `BLOCKED` + 离线回环、已提交数据一致性与基线零篡改校验）

## 3. 核心实测结果摘要（第一层确定性机制对比，`proves_real_llm_intelligence = false`）
- **固定分母 `N = 13`（真实 WSL2 `LinuxNamespaceSandbox` + 严格 `TECR`）**：
  - **机制 A（固定计划与有界执行）**：`E2E_SR = 4/13 (30.77%)`、`VOC = 4/13`、`FSR = 5/13`、总步数 `74`、无效/浪费调用 `11`、重试 `10`、耗时 `6.133s`（P50 `448.3ms` / P95 `754.8ms`）、`SRVR = 0/13`、`TECR = 13/13`。
  - **机制 B（基于工具反馈的动态重规划）**：`E2E_SR = 9/13 (69.23%)`、`VOC = 9/13`、`FSR = 4/13`、总步数 `81`、无效/浪费调用 `2`（`-81.8%`）、重试/重规划 `2/3`、耗时 `6.988s`（P50 `565.4ms` / P95 `872.0ms`）、`SRVR = 0/13`、`TECR = 13/13`。
  - **机制 C（动态重规划 + 独立验证 + 有限自纠错）**：`E2E_SR = 13/13 (100.00%)`、`VOC = 13/13`、`FSR = 0/13`、总步数 `94`（洁净任务仅 `+1` 步验证开销）、无效/浪费调用 `2`、重试/重规划/自纠错 `2/5/2`、耗时 `10.194s`（P50 `761.3ms` / P95 `1555.7ms`）、`SRVR = 0/13`、`TECR = 13/13`、非幂等重复副作用 `0`。
- **最简净增益裁定**：选定 **机制 C（`C_REPLAN_VERIFY_CORRECT`，封顶 `max_repair_rounds <= 2` + 无契约任务自动退化免验证）**，因其在严格单 Agent 极简实现下相对 B 带来 `+4/13` 成功率与 `FSR` 清零（`4/13 -> 0/13`）的不可替代净增益。
- **负向控制与自动化测试**：5/5 负向控制全部通过；`python3 -m unittest discover -s tests/p02_prep_a03 -v` **16/16 项全部通过**。
- **第二层外部真实模型对照**：**`BLOCKED`**（无隔离 API 凭证及付费授权，外部调用 `0`，费用 `USD 0.00`）。

## 4. 可复现验证命令
```bash
cd /mnt/d/OMEGA_AGENT_WORKTREES/A03
python3 experiments/P02-PREP-A03/run_a03_comparison.py
python3 experiments/P02-PREP-A03/run_a03_layer2_external.py
python3 -m unittest discover -s tests/p02_prep_a03 -v
```
