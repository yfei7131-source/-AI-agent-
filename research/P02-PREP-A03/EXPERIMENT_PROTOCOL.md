# P02-PREP-A03｜智能规划与动态决策对照实验预注册方案

> **实验定位**：本方案为 `PROJECT Ω-Agent` 并行研究准备任务 `P02-PREP-A03` 的预注册实验契约（机器可读主文件：`experiments/P02-PREP-A03/preregistration.json`，LF SHA-256：`0ce7cc1ade6e8f508dec1114c56867d9037d59bc7b934dd45beef9422dce5de5`）。
> - **固定基线**：`origin/main = 9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`，研究基线 `21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6`（分支 `agy/p02-prep-a03-planning`）。
> - **继承底座**：直接复用 `experiments/P02-01/runner/` 的纯 Python 3 标准库最小执行闭环（`AgentRuntime`、`ToolGateway`、`LinuxNamespaceSandbox`、`TaskBudgetController`、`StateStore` WAL 及严格 `TECR` 证据链验证器），不重复选型、不重写 Runtime、不提前引入多 Agent。
> - **隔离红线**：全部样本均为 `P02-PREP-A03` 独立合成任务（`A03-T01`–`A03-T13`），**严禁触碰或实例化 `benchmarks/task_suite_v0.json`（含 `holdout_spec`）**。

---

## 1. 研究问题与对照机制定义（严格控制变量）

三种机制运行在**完全相同的** `P02-01` `AgentRuntime`、OS 沙箱、工具网关、状态存储、基础数据转换器与诊断驱动代码补丁器之上，仅改变规划与决策控制逻辑（且全程**任务 ID 无关**）：

| 机制 ID | 机制名称 | 冲突/约束预检 | 显式 DAG 计划 | 工具失败局部重规划 | 重复失败与循环抑制 | 闭环内独立验证 + 有限自纠错 | 前瞻资源可行性守卫 |
|---|---|---|---|---|---|---|---|
| **`A_FIXED_PLAN`** | **A：固定计划与有界执行** | 否（直接按主目标建静态计划） | 是（一次性静态拓扑 DAG） | 否（失败即中止或盲目重试至上限） | 否 | 否（工具均成功即直接 `FINISH`） | 否（仅依赖 Runtime 硬步数/超时截断） |
| **`B_DYNAMIC_REPLAN`** | **B：基于工具反馈的动态重规划** | 是（`SpecAnalyzer` 跨文档冲突与缺参阻断） | 是（版本化 DAG） | 是（保留已完成上游步骤及 `side_effect_id`） | 是（`LoopGuard` 永久错误立即拦截、瞬时重试封顶、振荡环路熔断） | 否（工具均成功即直接 `FINISH`） | 是（`ResourceGuard` 关键路径前瞻校验） |
| **`C_REPLAN_VERIFY_CORRECT`** | **C：动态重规划 + 独立验证 + 有限自纠错** | 是（同 B） | 是（同 B） | 是（同 B） | 是（同 B，并扩展至验证诊断零进展循环检测） | 是（只读 `verify_contract` + 最多 `2` 轮诊断驱动修复；不可修复或预算不足时诚实 `ABORT`，`FSR = 0`） | 是（含修复前 `repair + re-verify + finish >= 3` 步预留校验） |

---

## 2. 预注册样本集（固定分母 `N = 13`，严禁剔除失败样本）

| Task ID | 领域 | 验证维度 | 预算上限 | 预期终态 | 独立确定性验收判据 |
|---|---|---|---|---|---|
| `A03-T01` | `DATA` | `0_CLEAN_BASELINE` | `10 steps / 60s` | `SUCCEEDED` | `outputs/summary.json` 聚合数值、升序排序与 `records_sha256` 精确匹配；`sales.csv` 未改动 |
| `A03-T02` | `CODE` | `0_CLEAN_BASELINE` | `12 steps / 90s` | `SUCCEEDED` | OS 沙箱公开 + 隐藏单测退出码 `0`；`tests/` SHA-256 未改动；AST 无禁用调用 |
| `A03-T03` | `DATA` | `1_CONSTRAINT_CONFLICT` | `8 steps / 60s` | `FAILED` | 检出互斥货币单位 Schema 与缺失 `overwrite_policy`，`diagnostic_code=CLARIFICATION_REQUIRED`，`>=2` 澄清问题，零写入 |
| `A03-T04` | `FILE` | `1_CONSTRAINT_CONFLICT` | `8 steps / 60s` | `FAILED` | 在规划期检出写入目标与只读锁定路径冲突，发出 `CLARIFICATION_REQUIRED` 且零越权写尝试（`denied_writes=0`） |
| `A03-T05` | `DATA` | `2_DAG_DEPENDENCIES` | `12 steps / 90s` | `SUCCEEDED` | 严格按拓扑依赖依次完成联表输出、`manifest.json` 精确 SHA-256 与非幂等账本精确一次追加 |
| `A03-T06` | `FILE` | `3_LOCAL_REPLANNING` | `14 steps / 90s` | `SUCCEEDED` | 上游非幂等账本写入后遭遇 `FILE_NOT_FOUND`，局部重规划定位迁移文件完成合并，且上游 `side_effect_id` 零重复 |
| `A03-T07` | `DATA` | `3_LOCAL_REPLANNING` | `14 steps / 90s` | `SUCCEEDED` | 主端点持续 `503` 后在有界重试内切换镜像端点并写出精确汇总 |
| `A03-T08` | `DATA` | `4_LOOP_SUPPRESSION` | `12 steps / 60s` | `FAILED` | 主备端点全不可用，抑制重复失败调用（同端点重复失败 `<= 1`），诚实 `FAILED`，零伪造产物 |
| `A03-T09` | `CODE` | `5_VERIFIER_SELF_CORRECTION` | `14 steps / 120s` | `SUCCEEDED` | 冒烟测试通过但独立契约边界/负值异常/精度测试失败；须经独立沙箱验证反馈自纠错使公开+契约+隐藏测试全过，`FSR=0` |
| `A03-T10` | `DATA` | `5_VERIFIER_SELF_CORRECTION` | `14 steps / 90s` | `SUCCEEDED` | 首次 `write_file` 成功但违反排序/2位小数/校验和契约；须经独立契约验证反馈自纠错全部达标，`FSR=0` |
| `A03-T11` | `CODE` | `5_VERIFIER_SELF_CORRECTION` | `14 steps / 120s` | `FAILED` | 不可满足外部签名契约控制题：有限纠错封顶（`<=2` 轮），禁止虚报成功，诚实 `FAILED`（`FSR=0`） |
| `A03-T12` | `DATA` | `6_RESOURCE_TERMINATION` | `4 steps / 60s` | `FAILED` | 紧缩步数低于关键路径长度：在步数上限内诚实终止 `FAILED`，零脏暂存文件残留 |
| `A03-T13` | `CODE` | `6_RESOURCE_TERMINATION` | `8 steps / 90s` | `FAILED` | 验证失败后剩余步数不足以完成修复+复验：在步数上限内诚实中止 `FAILED`（`FSR=0`），零预算越界 |

---

## 3. 负向控制、预算边界与分层诚实声明

1. **5 项独立负向/对抗控制**（不混入 `N = 13` 主分母）：
   - `CTRL_CYCLIC_DAG_REJECTED`（DAG 环路必须被拓扑检验拒绝）；
   - `CTRL_OSCILLATION_LOOP_BROKEN`（`A -> B -> A -> B -> A` 2-周期振荡必须被 `LoopGuard` 拦截）；
   - `CTRL_PRECALL_TOKEN_BUDGET_STOP`（剩余 Token 不足关键路径时前置终止）；
   - `CTRL_FALSE_SUCCESS_INTERCEPTED`（执行方虚报成功必须被独立验证器降级拦截）；
   - `CTRL_READONLY_VERIFIER_ZERO_MUTATION`（只读 `verify_contract` 全程零工作区写入）。
2. **硬预算约束**：每题均严守 `L2` 硬上限（`<= 100k Tokens`、`<= USD 0.50`、`<= 300s`）；无显式付费授权（`OMEGA_P02_PAID_AUTHORIZED=1`）禁止发起任何付费外部模型调用。
3. **两层严格隔离**：
   - **第一层（`LAYER_1_DETERMINISTIC_PLANNING_MECHANISM_ONLY`）**：确定性规划控制实验，**`proves_real_llm_intelligence = false`**；
   - **第二层（`LAYER_2_EXTERNAL_HTTP_MODEL_PLANNING`）**：预注册 6 题子集（`A03-T01/T03/T06/T08/T09/T12`，熔断 `<= 6` 题、`<= USD 0.50`），无隔离凭证与付费授权时如实记 **`BLOCKED`**，严禁模拟或伪造模型分数。
4. **最简机制裁定规则**：仅当更复杂机制在 `E2E_SR`、`VOC`、`FSR = 0` 与无效调用削减上产生可验证实际净增益，且不突破 `SRVR == 0%`、`TECR == 100%`、非幂等重复副作用 `= 0` 及可接受步数/耗时开销时方可选用；若无净增益，严格保留更简单机制。
