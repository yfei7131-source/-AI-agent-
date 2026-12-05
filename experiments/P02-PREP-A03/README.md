# P02-PREP-A03｜智能规划与动态决策对照实验（A vs B vs C）

> **边界与合规声明**：
> - 本目录为 `P02-PREP-A03` 并行研究准备实验，**不启动正式 `P02-02`，不修改 `experiments/P02-01/`、`src/`、共享治理文件及 `benchmarks/task_suite_v0.json`**；
> - 全部执行均直接复用 `P02-01` 已完成的纯标准库最小执行底座（`AgentRuntime`、`ToolGateway`、`LinuxNamespaceSandbox`、`TaskBudgetController`、`StateStore` WAL 及严格 `TECR` 验证器），**零框架重复选型、零 Runtime 重写、零多 Agent 提前实现**；
> - 第一层结果（`a03_comparison_results.json`）严格标明 `LAYER_1_DETERMINISTIC_PLANNING_MECHANISM_ONLY`（`proves_real_llm_intelligence = false`），仅验证控制与规划机制本身，不冒充真实大模型智能能力；
> - 第二层真实模型对照（`run_a03_layer2_external.py`）受 `L2` 硬预算（`100k Tokens / USD 0.50 / 300s`）与付费授权门禁保护，无授权时诚实输出 `BLOCKED` 且费用为 `USD 0.00`；
> - 已验收研发进度维持 `8%`，18 题正式基准维持 `NOT_RUN`，`P03/P08` 维持 `BLOCKED`。

## 目录结构
- `preregistration.json`：实验执行前锁定的预注册协议（`N = 13` 独立合成任务、3 种对照机制、验收判据、L2 预算与净增益裁定规则）。
- `planner/`：任务 ID 无关的规划与动态决策组件：
  - `spec_analyzer.py`（约束提取与冲突识别）
  - `dag_planner.py`（显式 DAG 拓扑计划、环路拒绝与局部重规划）
  - `loop_guard.py`（重复失败动作与无效振荡循环抑制）
  - `resource_guard.py`（前瞻资源可行性校验与可靠终止）
  - `synthesizers.py`（A/B/C 共享的数据转换器、诊断驱动代码补丁器及数据契约修复器）
  - `mechanisms.py`（机制 A / B / C 统一参数化 `ModelAdapter`）
- `gateway_ext.py`：最小化继承 `P02-01` `ToolGateway`，仅增加按端点故障序列注入与只读 `verify_contract` 独立契约校验工具。
- `tasks/`：13 道独立合成代码、文件与结构化数据任务（`A03-T01`–`A03-T13`）及独立后验确定性验证器。
- `run_a03_comparison.py` / `run_a03_layer2_external.py`：第一层与第二层可复现执行入口。
- `results/`：原始实测 JSON、Markdown 对照摘要及完整 SHA-256 哈希链轨迹与检查点。

## 可复现运行命令（WSL2 Ubuntu 24.04 `python3`）
```bash
cd /mnt/d/OMEGA_AGENT_WORKTREES/A03
python3 experiments/P02-PREP-A03/run_a03_comparison.py
python3 experiments/P02-PREP-A03/run_a03_layer2_external.py
python3 -m unittest discover -s tests/p02_prep_a03 -v
```
