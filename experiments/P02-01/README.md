# P02-01 最小单 Agent 执行对照实验（研究级原型）

> **范围与红线声明**：本目录为 `P02-01` 技术研究级最小执行对照实验（纯 Python 3 标准库、零第三方依赖），**不是 `src/` 下的正式产品 Agent Runtime**。
> - 第一层（`Layer 1`）使用确定性脚本适配器，仅验证状态机循环、工具契约、权限网关、检查点恢复、审批挂起与独立确定性校验器机制可运行，**不计作真实模型智能能力**；
> - 第二层（`Layer 2`）仅在隔离终端显式配置 API 凭证与付费授权环境变量时启用，并硬编码批次熔断上限（`<= 6` 题、`<= USD 0.50`、日志 100% 脱敏）；未配置时如实输出 `BLOCKED`，不模拟成功；
> - 本实验**严禁实例化或调优 `holdout_spec`**（不触碰 `C4-03` 或 `C5-04`），不覆盖 `benchmarks/task_suite_v0.json` 的 18 题 `NOT_RUN` 契约，不填报任何 `P08` 目标硬件指标。

## 目录结构
- `runner/contracts.py`：任务、状态机（`ARCHITECTURE.md` 全量枚举）、预算（`L2`）、工具与验证器数据结构。
- `runner/state_store.py`：原子 JSON 检查点持久化、非幂等 `side_effect_id` 账本、JSONL 轨迹日志与密钥脱敏器。
- `runner/tool_gateway.py`：受控沙箱工具网关（路径规范化防遍历、`R0_READONLY` 禁写、`R2_APPROVAL_REQUIRED` 挂起与作用域白名单、`R3_FORBIDDEN` 硬拦截、故障注入与崩溃重放去重）。
- `runner/model_adapter.py`：可插拔 `ModelAdapter` 抽象、第一层 `ScriptedDeterministicAdapter` + 3 个负向控制适配器、第二层纯标准库 `OpenAICompatibleHTTPAdapter` 与 `BatchCircuitBreaker`。
- `runner/runtime.py`：有界单 Agent 状态机循环（支持 `A01` 主动澄清阻断、`RECOVERING` 重试、崩溃检查点续跑、独立外部验证器反虚报拦截）。
- `runner/fixtures.py` 与 `runner/evaluator.py`：11 题隔离沙箱夹具生成器与独立确定性验证器/指标聚合器（严格实现 `N` / `N_C4` / `M_reg`、`nearest-rank` 与零分母规则）。
- `run_layer1_baseline.py` / `run_layer2_external.py`：双层实验入口。
- `results/`：实测产出（`layer1_results.json`、`layer1_summary.md`、`layer1_traces/`、`layer2_external_status.json`）。

## 离线复现命令（WSL2 Ubuntu 24.04 系统自带 `python3`）
```bash
cd /mnt/d/PROJECT_OMEGA_AGENT
# 1. 运行第一层确定性机制基线实验（N=11 + 3 项负向控制）
python3 experiments/P02-01/run_layer1_baseline.py
# 2. 运行第二层外部模型状态检测（无隔离密钥与授权时诚实输出 BLOCKED）
python3 experiments/P02-01/run_layer2_external.py
# 3. 运行全部 P01 回归（含 8 组变异拦截）与 P02-01 自动化单测
python3 -m unittest discover -s tests -v
```
