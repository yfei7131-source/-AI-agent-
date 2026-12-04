# P02-PREP-A04｜工具上下文与状态管理对照实验（研究级原型）

> **范围与红线声明**：
> - 本目录属于 `P02` 并行技术研究准备（`P02-PREP-A04`），仅研究**任务内上下文管理、大输出截断与按需检索、防重复读取、不可信数据隔离与中断状态恢复**，**不修改 `P02-01`、`src/`、正式评测契约或共享治理文件**；
> - 全部实现基于纯 Python 3 标准库（零第三方依赖、零外部付费模型调用、`USD 0.00`）；
> - 不提前实现跨任务长期记忆、MCP 客户端/服务端、向量数据库、RAG 或浏览器自动化；不重复建设 `ToolGateway`、沙箱、审批系统、WAL 或 `AgentRuntime`；
> - **严格口径声明**：本实验全部上下文体积计量为 **UTF-8 编码 JSON 字节数（bytes）**，**严禁冒充真实 LLM Token 数**；确定性压缩与结构化提取实验仅验证工程机制，**严禁冒充真实模型推理能力提升**；`benchmarks/task_suite_v0.json` 18 题正式基准维持 `NOT_RUN`，`P08` 目标硬件指标维持 `UNKNOWN（GATED BY UPSTREAM）`。

## 目录结构
- `context_lab/contracts.py`：结构化工具输入/输出/错误信封、不可变任务契约、SHA-256 证据锚点、固定事实及按需证据切片契约。
- `context_lab/isolation.py`：控制面/数据面分离、防逃逸随机/任务绑定边界标签（nonce framing）、间接提示词注入信号标注与敏感信息脱敏。
- `context_lab/evidence_store.py`：任务命名空间隔离的不可变原始证据库、确定性结构预览器、按需行范围/关键词/JSON 路径/CSV 行检索与独立锚点校验器。
- `context_lab/mechanisms.py`：固定条件对照的三种机制实现：
  - `A_FULL_HISTORY`（完整历史上下文累积）；
  - `B_SLIDING_WINDOW_W6` / `B_SLIDING_WINDOW_W4`（有限滑动窗口，其中 `W=6` 对齐 `P02-01` `observations[-6:]`）；
  - `C_STRUCTURED_COMPACT`（结构化工作状态 + 写纪元失效读缓存 + 按需证据检索 + 受控压缩）。
- `context_lab/datasets.py`：确定性合成 JSON、CSV、代码、文本、错误返回与间接提示词注入语料，及 6 组固定条件实验场景。
- `context_lab/harness.py`：固定条件对照执行框架、独立指标采集器与多任务隔离/失效边界压力测试。
- `run_experiments.py`：离线一键复现入口，输出原始数据至 `results/`。
- `results/`：实测生成的 `ablation_and_comparison_raw.json`、`scenario_metrics.csv` 与 `experiment_summary.md`。

## 离线复现命令

在独立 worktree 根目录（`D:\OMEGA_AGENT_WORKTREES\A04`）执行：

```powershell
python experiments/P02-PREP-A04/run_experiments.py
python -m unittest discover -s tests/p02_prep_a04 -v
```
