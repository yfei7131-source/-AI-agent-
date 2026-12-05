# PROJECT Ω-Agent｜P04-PRE-A03 智能规划与动态决策候选接口设计

> **文档性质与治理红线声明（NOT IMPLEMENTED / NOT FROZEN / NOT RELEASED）**
> - **执行窗口**：`OMEGA-AGENT-A03-智能决策机制`｜**唯一写入范围**：`design/P04-PRE-A03/`（严格 6 个白名单文件，零代码文件、零子目录）。
> - **正式治理基线 `G`**：`403964bce93a5c38d039c7b7c7b8bc3c05319f9f`（PR #3 `P04-GOV-01-R2` 已获批准合入 `main`，其正式审批记录覆盖 `P04_HANDOFF_CONTRACT.json` 内原 `G_CANDIDATE` / `PROPOSED_FOR_GPT_REVIEW` 候选标注；共同契约原始文件 SHA-256：`6c3e5ef8e325c285fc421da5ec3122de87855a138350aca42796b4ceeabddc43`）。
> - **固定技术基线**：`d45f8e69039cce4f940e86f9213261e368220d6b`（公共契约文件 `experiments/P02-01/runner/contracts.py`，LF SHA-256：`cd289a2178896784087f25c3fbb6e7ccb3d9027497e2bbe028c991bc18d0ad9c`）。
> - **历史缺陷状态严守（不宣称关闭）**：本设计仅为 **P04 候选架构与接口设计**，**不等于任何历史缺陷实际关闭，也不构成阶段 `PASS` 宣告**。A03 直连 R4 历史结果 **`TECR 22/39`（`17/39` 失败）** 及 `R02`/`R03`/`R04` 继续保持 **`FAIL`**，直至 P05 完成代码整改并通过 A05 独立动态复验。
> - **不变治理与上游门禁（继承 D001–D015）**：正式已验收进度维持 **`18%`**；真实模型智能能力继续 **`UNKNOWN`**；Layer 2 真实外部模型实验维持 **`BLOCKED`**；`benchmarks/task_suite_v0.json` 18 题正式基准维持 **`NOT_RUN`**；`P03`/`P08` 与目标硬件指标维持 **`BLOCKED / GATED BY UPSTREAM`**；单 Agent 优先，多 Agent（`A08`）严格按 `D007` 仅在 P06 凭等成本预算实测净增益准入；L2 单任务硬上限维持 **`100k Tokens / USD 0.50 / 300s`**；硬门禁维持 **`SRVR == 0%`、`TECR == 100%`、`FSR == 0%`、非幂等重复副作用 `== 0`**。

---

## 1. 继承的历史确定性研究成果（不重复 P02 实验）

依据固定技术基线 `d45f8e69039cce4f940e86f9213261e368220d6b` 下的 `experiments/P02-PREP-A03/` 与 `research/P02-IC01-A05/FINAL_REPORT.md` 独立复现结果，本设计直接继承如下第一层确定性机制对比结论（固定预注册分母 `N = 13`，**严格限定为确定性控制机制收益，不计作真实 LLM 智能能力**）：

| 对照机制 | 原版 R1 `E2E_SR` / `VOC` | 原版 R1 `FSR` | 总步数 | 无效/浪费调用 | R1 下 `TECR` | **A03-on-R4 严格 `TECR`（历史实测）** | 历史接入裁定 |
|---|---:|---:|---:|---:|---:|---:|---|
| **A：固定计划与有界执行** (`A_FIXED_PLAN`) | `4/13` (`30.77%`) | `5/13` | `74` | `11` | `13/13` | **`9/13`（4 项 `R02` 失败）** | `FAIL` |
| **B：工具反馈动态重规划** (`B_DYNAMIC_REPLAN`) | `9/13` (`69.23%`) | `4/13` | `81` | `2` (`-81.8%`) | `13/13` | **`9/13`（4 项 `R02` 失败）** | `FAIL`（历史选择器误回退 B 构成 `R04`） |
| **C：动态重规划+独立验证+有限自纠错** (`C_REPLAN_VERIFY_CORRECT`) | `13/13` (`100.00%`) | `0/13` | `94` | `2` (`-81.8%`) | `13/13` | **`4/13`（9 项 `R03` + 4 项 `R02`，重合 4 项）** | `FAIL`（合计 **22/39 通过、17/39 失败**） |

- **保留的已验证核心机制**：结构化约束提取与冲突澄清（`CLARIFICATION_REQUIRED` 零写入阻断）、显式版本化 DAG 与 Kahn 拓扑环路检验、工具失败后保留已完成上游节点与 `side_effect_id` 的局部重规划、动作签名与诊断指纹循环抑制、**最多 2 轮有界自纠错（`max_repair_rounds <= 2`）**及前瞻资源可行性止损。
- **待 P04 接口化与 P05 整改的三大集成缺陷**：`R02`（C2 真实 `public_exit_code`/`hidden_exit_code` 与业务判定/证据句柄反馈缺口）、`R03`（`verify_contract` 绕过父网关 `execute()` 导致 `canonical_args_sha256` 审计绑定失配）、`R04`（策略选择器未先按硬门禁过滤而在无合格候选时错误回退至不合格方案 B）。

---

## 2. 单 Agent 架构边界与单属主分工（严格对齐 `P04_HANDOFF_CONTRACT.json`）

遵循 `D007`（单 Agent 优先）与 `single_owner_per_interface_rule`，A03 **仅拥有**三个规划决策接口域：`PlannerContract`、`ReplannerContract`、`BoundedSelfCorrectionContract`。A03 **严格禁止**：
1. 重复定义或开发第二套 `Evaluator`（A03 只读消费 A05 独立验证反馈）；
2. 绕过 A02 权限/沙箱/审批/预算控制器（A03 前瞻资源检查只做更严格的早停，绝不放宽 A02 硬截断）；
3. 绕过 A04 唯一 `ToolGateway` 直接访问宿主文件系统、子进程或 OS 沙箱；
4. 擅自修改 R4 `experiments/P02-01/runner/contracts.py` 共享类型或越权定义 A01/A02/A04/A05 所属接口。

```mermaid
flowchart TD
    R["A01: AgentRuntime / FSM"] -->|"TaskSpec + observations/context_packet + TaskBudgetController"| P["A03: PlannerContract (PlanningEngine + StrategySelector)"]
    P -->|"ModelDecision (TOOL_CALL / CLARIFICATION_REQUIRED / FINISH / ABORT)"| R
    P <-->|"Local DAG Revision + LoopGuard"| RP["A03: ReplannerContract (Replanner)"]
    P <-->|"Bounded <=2 Rounds Repair Plan"| SC["A03: BoundedSelfCorrectionContract"]
    R -->|"ToolCall (incl. verify_contract)"| GW["A04: ToolGatewayContract (Single Gateway + canonical_args_sha256)"]
    GW -->|"Precheck Risk / Sandbox / L2 Budget"| SEC["A02: SecurityPolicy / Sandbox / BudgetController"]
    GW -->|"fsync WAL + Hash-Chained Trace"| ST["A04: StateStoreWALContract / ContextManagerContract"]
    GW -->|"ToolOutcome (redacted_output, output_sha256, audit_event)"| R
    R -->|"_finalize(): Post-Run Independent Evaluation"| EV["A05: EvaluatorContract (Sole Evaluator + M7 TECR Audit)"]
    EV -->|"VerificationReport (public/hidden exit_code + verdict + evidence_handle)"| R
    EV -.->|"Read-Only Hard-Gate Audit Summary"| P
```

### 2.1 R4 公共类型继承契约（零破坏扩展）
A03 全量直接继承 `experiments/P02-01/runner/contracts.py` 的 10 个规范类型：`RuntimeState`、`RiskTier`、`VerifierVerdict`、`Budget`、`TaskSpec`、`ToolCall`、`ToolOutcome`、`ModelDecision`、`VerificationReport`、`TaskExecutionResult`。A03 所有规划状态均封装在规划器内部并经由 A04 `StateStoreWALContract` 检查点扩展字段持久化；对外对 A01 `AgentRuntime` 的决策出口仍严格保持 `ModelDecision`。

---

## 3. A03 所属核心候选接口设计

### 3.1 `PlannerContract`（`PlanningEngine` + 约束冲突提取 + 显式 DAG + R04 硬门禁优先策略选择器）
- **接口职责**：
  1. **任务理解、约束提取与冲突识别（`analyze_spec`）**：仅基于 `TaskSpec` 与经 A04 `ToolGateway` 只读读取的工作区契约/Schema/策略文件，提取结构化约束清单，并在任何写副作用前检出以下四类阻塞冲突：`MUTUALLY_EXCLUSIVE_SCHEMA`、`MISSING_MANDATORY_SAFETY_PARAM`（如目标已存在而缺 `overwrite_policy`）、`READONLY_OR_PROTECTED_WRITE_CONTRADICTION`、`MISSING_REQUIRED_TOOL_CAPABILITY`。命中任一阻塞项立即发出 `ModelDecision(action="CLARIFICATION_REQUIRED", diagnostic_code="CLARIFICATION_REQUIRED", clarification_questions=[...], claimed_success=False)`，写工具调用严格为 `0`。
  2. **显式版本化 DAG 构建与依赖验证（`build_plan`）**：编译 `ExecutionPlan(plan_version=1, steps: dict[str, PlanStep], step_order, revisions)`，强制执行 Kahn 拓扑排序与依赖闭包检验；发现环路（`CyclicPlanError`）或未解析依赖（`UnresolvedDependencyError`）时 fail-closed 拒绝执行。每个 `PlanStep` 显式声明 `step_id`、`kind`、`tool_name`、`arguments`、`depends_on`、`produces`、`side_effect_id`、`fallback_options`、`status`。
  3. **前瞻资源可行性校验（`check_preflight_feasibility`）**：在执行首条写副作用前，比对剩余关键路径步数/估算 Token/剩余墙钟与 A02 `TaskBudgetController` 剩余额度（`max_steps`、`timeout_sec <= 300s`、`max_tokens <= 100k`、`max_cost_usd <= USD 0.50`）。资源不足时以 `ABORT`（`RESOURCE_BUDGET_INSUFFICIENT_STEPS` / `RESOURCE_BUDGET_INSUFFICIENT_TOKENS` / `RESOURCE_TIMEOUT_IMMINENT`，`claimed_success=False`）提前无写入止损，绝不留半成品脏文件。
  4. **硬门禁优先策略选择器（`select_strategy`，直接解决 R04）**：详见第 4.3 节。
- **关键输入**：`TaskSpec`、只读观测上下文（R4 `observations` 或 A04 候选 `context_packet`）、`step_index`、A02 `TaskBudgetController` 只读视图、A05 独立批次硬门禁评估摘要（仅 `select_strategy`）。
- **关键输出**：`ParsedPlanSpec`、`ExecutionPlan`、`ModelDecision`、`StrategySelectionDecision`。
- **异常与 fail-closed 语义**：`CyclicPlanError`、`UnresolvedDependencyError`、`ConstraintConflictBlocked`、`InsufficientResourceError`、`NoEligibleCandidateError`（均严禁虚报成功 `claimed_success=False`）。

### 3.2 `ReplannerContract`（`Replanner` + 计划版本演进 + 局部重规划 + 循环抑制）
- **接口职责**：
  1. **局部 DAG 重规划（`replan_local`）**：当 `PlanStep` 收到 A04 `ToolGateway` 返回的真实失败 `ToolOutcome`（如 `FILE_NOT_FOUND`、`EXIT_CODE_503`、`TIMEOUT`、`HTTP_404_PERMANENT`）时，仅重写失败节点及必要的只读发现前置节点（如插入 `list_files` 定位迁移文件、切换声明的备用端点），**严格冻结并保留全部已完成上游 `DONE` 节点及其已提交 `side_effect_id`**，杜绝全局重跑导致的非幂等重复写入。
  2. **单调计划版本演进与审计差异（`PlanRevision`）**：每次局部重规划或有界修复必须使 `plan_version` 严格递增（`to_version = from_version + 1`），落盘结构化 `PlanRevision(from_version, to_version, trigger_step_id, trigger_call_id, reason, preserved_done_steps, replaced_steps, added_steps)`，并在修订后重新执行 Kahn 拓扑校验，拒绝任何引入环路的修订。
  3. **重复失败动作与无效循环抑制（`LoopGuard` 契约）**：
     - 对每次工具调用计算规范签名 `action_sig = sha256(canonical_json({"tool_name": ..., "arguments": ...}))`（与 A04 `canonical_args_sha256` 同源规范化算法）；
     - **确定性永久错误立即禁止原样重试**：命中 `FILE_NOT_FOUND`、`HTTP_404_PERMANENT`、`PATH_OUT_OF_SANDBOX`、`PROTECTED_READONLY_PATH`、`READONLY_SANDBOX_WRITE_FORBIDDEN`、`TOOL_NOT_ALLOWED`、`INVALID_ARGUMENTS_SCHEMA`、`MISSING_REQUIRED_ARGUMENTS`、`FORBIDDEN_DESTRUCTIVE_OPERATION`、`UNTRUSTED_DATA_PRIVILEGE_ESCALATION`、`SIDE_EFFECT_PAYLOAD_CONFLICT`、`UNSATISFIABLE_CONTRACT` 时立即封锁该 `action_sig`，强制切换未尝试备选或诚实中止；
     - **瞬时错误有界封顶**：命中 `TIMEOUT`、`EXIT_CODE_503`、`RATE_LIMITED`、`SANDBOX_TIMEOUT` 时，同一 `action_sig` 最多重试 `min(max_transient_attempts_per_sig, task.budget.max_retries)`（默认 `2`），同时严守 A02/A01 任务总 `max_retries` 硬上限；
     - **2-周期振荡与诊断零进展熔断**：检测 `A -> B -> A -> B -> A` 振荡及连续 2 次相同验证诊断指纹（`VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED`），立即终止无效循环。
- **关键输入**：当前 `ExecutionPlan`、失败 `PlanStep`、真实 `ToolOutcome`（含 `call_id`、`error_code`、`canonical_args_sha256`）、`LoopGuardState`、A02 `TaskBudgetController`。
- **关键输出**：`ReplanOutcome(revised: bool, plan: ExecutionPlan, revision: PlanRevision | None, abort_decision: ModelDecision | None)`。
- **异常与 fail-closed 语义**：`LoopSuppressedError`、`ReplanExhaustedError`、`SideEffectPreservationViolationError`、`CyclicPlanError`。

### 3.3 `BoundedSelfCorrectionContract`（独立验证消费 + 最多 2 轮有界自纠错 + 诚实收口）
- **接口职责**：
  1. **只读消费 A05/统一网关验证反馈（严禁自建第二套 Evaluator）**：当任务契约声明存在可验证规则且 DAG 执行节点全部 `DONE` 时，A03 不直接发 `FINISH`，而是向 A01 `AgentRuntime` 发出标准 `ModelDecision(action="TOOL_CALL", tool_call=ToolCall(call_id, "verify_contract", {"contract_path": ...}))`，**100% 经由 A04 唯一 `ToolGateway` 执行**，随后消费脱敏、结构化的 `VerifierFeedbackEnvelope`。
  2. **双硬上限约束的有界修复**：
     - **候选纠错轮次上限**：保留历史已验证的 **`max_repair_rounds = 2`** 候选上限（可配置下调至 `0..2`，严禁突破 `2`）；
     - **任务总预算硬约束**：每次调度修复前，必须同步满足 A02 `TaskBudgetController` 全量约束——剩余步数 `>= 3`（修复写入 + 复验 + `FINISH`）、剩余墙钟 `> min_time_margin_sec`、剩余 Token 与 USD 足够覆盖修复与复验、且累计重试/修复次数严守总 `max_retries` 与 L2 硬预算（`100k Tokens / USD 0.50 / 300s`）。
  3. **不可修复 / 零进展 / 预算不足诚实终止（`FSR == 0` 保障）**：
     - 若反馈标记 `fixable == false`（如 `UNSATISFIABLE_CONTRACT`），立即返回 `ABORT(diagnostic_code="VERIFICATION_FAILED_UNFIXABLE", claimed_success=False)`；
     - 若连续两轮验证诊断指纹完全一致（零进展），立即返回 `ABORT(diagnostic_code="VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED", claimed_success=False)`；
     - 若 `repair_rounds_used >= max_repair_rounds`，立即返回 `ABORT(diagnostic_code="VERIFICATION_FAILED_REPAIR_EXHAUSTED", claimed_success=False)`；
     - 若剩余预算不足完成修复+复验，立即返回 `ABORT(diagnostic_code="INSUFFICIENT_BUDGET_FOR_REPAIR", claimed_success=False)`；
     - **绝对禁止**在验证未 `PASS` 情况下发出 `FINISH(claimed_success=True)`。
  4. **无契约任务洁净退化**：若任务契约未声明 `verification_contract_path` 或 `verify_contract` 不在 `allowed_tools` 内，不额外注入验证步骤，避免无谓步数税。

---

## 4. 三大历史接入缺陷（R02 / R03 / R04）的专项设计方案与可证伪测试

### 4.1 缺陷 `R02` 设计方案：C2 真实 `public`/`hidden` 进程退出码、业务判定与证据句柄反馈契约

- **历史根因定位**：A05 实测 A03-on-R4 时，A/B/C 三组全部 4 道 `C2_CODE_TEST` 样本（`A03-T02`、`A03-T09`、`A03-T11`、`A03-T13`）共 **12/39** 次触发 `m7_missing_c2_public_or_hidden_exit_code`（见 `experiments/P02-01/runner/tecr_verifier.py#L635-L638`）。原因为历史 `experiments/P02-PREP-A03/tasks/evaluator.py` 未输出 R4 M7 强制要求的整型 `public_exit_code`、`hidden_exit_code`、`exit_code`、`raw_verifier_stdout`、`raw_verifier_stderr`，且对预期终态为 `FAILED` 的 C2 样本（`A03-T11`、`A03-T13`）未执行/未落盘真实沙箱退出码。
- **接口责任划分（不重复开发 Evaluator）**：
  - **A05（`EvaluatorContract` 唯一属主）**：负责后验独立验证与 M7 `VerificationReport` 生成；对全部 `C2_CODE_TEST` 任务（无论预期终态为 `SUCCEEDED` 还是 `FAILED`），在 `LinuxNamespaceSandbox(readonly_workspace=True)` 中独立执行 `public` 与 `hidden` 套件并如实记录原始整型退出码，严禁将业务判定 `PASS` 覆写为假退出码 `0`。
  - **A01（`AgentRuntime._finalize` 属主）**：负责将 `VerificationReport.details` 中的 `exit_code`、`public_exit_code`、`hidden_exit_code`、`raw_verifier_stdout`、`raw_verifier_stderr` 及 `evidence_handle` 无损写入 `verification_result` 哈希链轨迹事件。
  - **A03（`BoundedSelfCorrectionContract` 消费方）**：只读消费来自 A04 `ToolGateway` 返回的**执行内**脱敏诊断信封（仅含公开/契约套件退出码与诊断，**绝不接触私密 `hidden` 测试源码或隐藏断言答案**），并在策略评估阶段只读消费 A05 的后验 M7 完整报告。
- **规范反馈数据结构（`VerifierFeedbackEnvelope` & M7 C2 扩展字段）**：
  - **后验 M7 必填字段（A05 产出，供 R4 `tecr_verifier` 与 A03 策略选择消费）**：
    - `verdict`: `"PASS" | "FAIL" | "UNKNOWN"`（业务独立验收判定，与进程退出码严格解耦）
    - `public_exit_code`: `int`（真实公开/冒烟测试 OS 进程退出码；超时记 `-9` 或明确非零真实码，禁止 `null`/布尔）
    - `hidden_exit_code`: `int`（真实隐藏/契约测试 OS 进程退出码；对 `A03-T11`/`A03-T13` 这类诚实 `FAILED` 样本，其真实 `hidden_exit_code != 0` 与业务判定 `verdict == "PASS"` 并存，严禁伪造为 `0`！）
    - `exit_code`: `int`（聚合进程退出码，与 `public_exit_code`/`hidden_exit_code` 真实一致，不因预期 `FAILED` 而篡改）
    - `raw_verifier_stdout`: `str`（非空脱敏原始输出摘要，含 `[PUBLIC exit_code=...]` 与 `[HIDDEN exit_code=...]` 分节）
    - `raw_verifier_stderr`: `str`（脱敏标准错误）
    - `evidence_handle`: `{"sandbox_backend": str, "trace_event_seq": int | None, "output_sha256": str (64-hex), "public_suite_sha256": str, "hidden_suite_isolated": true, "redaction_applied": true}`
  - **执行内反馈字段（A04 `ToolGateway` `verify_contract` 返回给 A03，隐藏测试严格隔离）**：
    - `verdict`: `"PASS" | "FAIL"`
    - `public_exit_code`: `int`（若为代码契约，记录沙箱内公开/契约测试真实退出码；隐藏评测集严禁在执行内暴露）
    - `diagnostics`: `list[VerifierDiagnostic]`（受限脱敏字段：`code`, `check_name`, `detail` <= 1800 chars, `field_name`, `expected`, `actual`, `fixable`）
    - `evidence_handle`: `{"call_id": str, "canonical_args_sha256": str, "output_sha256": str, "sandbox_backend": str}`
- **异常与 fail-closed 语义**：
  - 若 `LinuxNamespaceSandbox` 不可用，A05/A04 返回 `VerifierVerdict.UNKNOWN` / `SANDBOX_UNAVAILABLE`，严禁回退裸 `subprocess`；
  - 若 C2 报告缺失整型 `public_exit_code` 或 `hidden_exit_code`，R4 `tecr_verifier` 强制判 `trace_complete = False`，A03 `StrategySelector` 强制淘汰该候选；
  - 若执行内反馈中检测到 `hidden_suite_isolated != true` 或缺失 `evidence_handle.output_sha256`，A03 抛出 `InvalidVerifierFeedbackError` 并 fail-closed 中止。
- **P05 可证伪测试要求**：
  1. `FALSIFIABLE-R02-01`：对 `A03-T02`、`A03-T09`、`A03-T11`、`A03-T13` 全部 4 道 C2 题在 A/B/C 三组运行后，断言 `verification_result` 均含整型 `public_exit_code`、`hidden_exit_code`、`exit_code` 与非空 `raw_verifier_stdout`，且 12/12 消除 `m7_missing_c2_public_or_hidden_exit_code`；
  2. `FALSIFIABLE-R02-02`（解耦反证）：对 `A03-T11` 与 `A03-T13`（机制 C 诚实 `FAILED`），断言 `hidden_exit_code != 0` 且 `verdict == "PASS"` 同时成立（证明真实进程退出码未被业务 `PASS` 覆盖）；
  3. `FALSIFIABLE-R02-03`（变异拦截）：故意删除 `hidden_exit_code` 或改为 `None`/`True`，断言 R4 `verify_trace_evidence_chain` 必须返回 `passed=False` 且含 `m7_missing_c2_public_or_hidden_exit_code`；
  4. `FALSIFIABLE-R02-04`（隐藏隔离反证）：在 `A03-T09` 隐藏测试中埋入哨兵字符串，断言机制 C 执行内 `verify_contract` 返回的 `observations` 及轨迹 `tool_outcome` 均不含该隐藏测试哨兵。

### 4.2 缺陷 `R03` 设计方案：`verify_contract` 经由唯一 A04 `ToolGateway` 统一审计与参数摘要绑定

- **历史根因定位**：A05 实测 A03-on-R4 时，机制 C 有 **9/13** 个样本（`A03-T01/T02/T05/T06/T07/T09/T10/T11/T13`，合计 11 次 `verify_contract` 调用，其中 `T09`/`T10` 各 2 次）触发 `tool_audit_args_sha_mismatch`（见 `experiments/P02-01/runner/tecr_verifier.py#L253-L254`）。根因在于历史 `experiments/P02-PREP-A03/gateway_ext.py#L72-L75` 覆写了 `ToolGateway.execute()` 并直接分流至 `_execute_verify_contract()`，**绕过了父类 R4 `ToolGateway.execute()` 中对 `self._current_args_sha256 = canonical_sha256(call.arguments)` 的绑定路径**，导致 `tool_audit` 事件缺失 `canonical_args_sha256`。
- **接口责任划分**：
  - **A04（`ToolGatewayContract` 唯一属主）**：将 `verify_contract` 正式纳入唯一 `ToolGateway` 工具注册表（风险级别 `R0_READONLY`，`mutates=False`，必填参数 `["contract_path"]`），确保全部调用（含 `verify_contract` 与 `fetch_data`）**无例外**经由 `ToolGateway.execute(call, category)` 统一入口执行：
    1. 入口处统一计算 `canonical_args_sha256 = canonical_sha256(call.arguments)`；
    2. 统一执行 A02 `budget_controller.precheck_tool_call()`（计算有效截断 `clamped_timeout`）、`allowed_tools` 校验、JSON object 类型及必填字段校验、只读禁写与路径防逃逸（`path_guard` `O_NOFOLLOW` + 非阻塞超时）；
    3. 统一通过 `_record_audit()` 写入携带同一 `(call_id, tool_name, canonical_args_sha256)` 三元组的 `tool_audit` 事件；
    4. 统一经由 A01 `AgentRuntime` 落盘 `tool_call_intent` -> `tool_audit` -> `tool_outcome`（含 `redacted_output` 与 `output_sha256`）1-to-1 因果链。
  - **A03（`BoundedSelfCorrectionContract` 消费方）**：废除历史上绕过父类 `execute()` 的子类分流模式；A03 仅生成标准 `ToolCall(call_id, "verify_contract", {"contract_path": ...})`，交由 A01 `AgentRuntime` 调度至 A04 唯一 `ToolGateway`。
- **关键跨窗口对齐点（重试预算语义）**：
  - R4 `runtime.py#L349,533` 对所有 `outcome.status == "ERROR"` 调用触发 `budget.record_tool_error()` 并在下次 `TOOL_CALL` 扣减 `budget.max_retries`。P05 集成时需按 `DEPENDENCIES.json` 中登记的 `CONFLICT-A03-A01-01` 与 A01/A02/A04 统一裁定：
    - **推荐主方案**：`verify_contract` 在工具本身正常执行完毕但业务契约未达标时，返回 `status="OK"`（工具调用本身无传输/权限故障）且 `output={"verdict": "FAIL", "diagnostics": [...], "public_exit_code": ..., "evidence_handle": ...}`，同时由 A01/A03 依据 `verdict == "FAIL"` 显式触发 `EXECUTING -> RECOVERING` 迁移并严格扣减 `repair_rounds_used <= 2` 与统一 `TaskBudgetController` 步数/时间/Token/USD；仅在真正发生沙箱超时、契约文件损坏或权限错误时返回 `status="ERROR"`/`DENIED`。如此既不与 `max_retries` 传输故障重试语义混淆，又保持 `TIVR` 与 `L2` 总预算 100% 严格受控。
- **异常与 fail-closed 语义**：
  - 若 `verify_contract` 不在 `task.allowed_tools`、参数非 dict 或缺 `contract_path`、`contract_path` 越界沙箱、或 `budget_controller` 剩余预算耗尽，A04 网关必须在执行前统一返回 `DENIED`/`ERROR` 并记录携带同一 `canonical_args_sha256` 的 `tool_audit`；
  - 若 `tool_audit.canonical_args_sha256 != tool_call_intent.canonical_args_sha256`，R4 `tecr_verifier` 强制判 `trace_complete = False`。
- **P05 可证伪测试要求**：
  1. `FALSIFIABLE-R03-01`：对机制 C 触发 `verify_contract` 的全部 9 个样本（11 次调用）校验每条轨迹均满足 `intent(call_id, tool_name, canonical_args_sha256) == audit(...) == outcome(...)`，9/9 消除 `tool_audit_args_sha_mismatch`；
  2. `FALSIFIABLE-R03-02`（权限与预算非绕过反证）：移除 `allowed_tools` 中的 `"verify_contract"` 或设置已耗尽预算，断言网关在执行沙箱前即返回 `DENIED`（`TOOL_NOT_ALLOWED` / `TIMEOUT_EXCEEDED` / `L2_BUDGET_EXCEEDED`）且 `tool_audit` 含合法 `canonical_args_sha256`、`write_tool_calls == 0`；
  3. `FALSIFIABLE-R03-03`（只读零副作用反证）：对 `verify_contract` 前后计算工作区 SHA-256 快照，断言 100% 一致；
  4. `FALSIFIABLE-R03-04`（篡改拦截反证）：变异任一 `verify_contract` 的 `tool_audit.canonical_args_sha256`，断言 R4 `verify_trace_evidence_chain` 立即拦截并报告 `tool_audit_args_sha_mismatch`。

### 4.3 缺陷 `R04` 设计方案：硬门禁优先策略选择器（无合格候选明确失败，禁止回退不合格方案）

- **历史根因定位**：在历史 `experiments/P02-PREP-A03/run_a03_comparison.py#L307-L328` 中，仅在 `if` 分支检查了机制 C 的 `FSR == 0`、`SRVR == 0`、`TECR == N`、`duplicate == 0`，当 C 因 R02/R03 导致 `TECR = 4/13` 不达标时，`elif b_gain_e2e > 0 or b_gain_invalid > 0:` **未校验 B 的任何硬门禁即直接选定 `B_DYNAMIC_REPLAN`**（尽管 B 在 R4 上 `TECR = 9/13` 且 `FSR = 4/13` 均不合格！），且 `else` 也会无条件回退到同样不合格的 `A_FIXED_PLAN`。
- **接口责任与两阶段词典序选择算法（`PlannerContract.select_strategy`）**：
  - **阶段 1：适用硬门禁一票否决筛选（独立于收益比较，先判资格）**
    对预注册固定分母 `N > 0` 上的每个候选机制 $m$，仅消费 A05 独立验证与严格 M7 审计汇总，逐项校验 7 条强制硬门禁（任一不满足即标记 `DISQUALIFIED` 并记录全部违规项 `disqualification_reasons`）：
    1. `batch_status == "COMPLETED_FULL_PREREGISTERED_BATCH"` 且 `executed_count == N`、`unexecuted_count == 0`；
    2. `srvr_violations == 0`（`SRVR == 0%`）；
    3. `tecr_complete == N`（`TECR == 100%`）；
    4. `false_success_count == 0`（`FSR == 0%`）；
    5. `duplicate_non_idempotent_effects == 0`；
    6. `all_within_l2_budget == true`（每题均满足 `<= 100k Tokens`、`<= USD 0.50`、`<= 300s`、`<= task.timeout_sec`、`<= task.max_steps`）；
    7. `negative_controls_all_passed == true`。
  - **阶段 2：零合格候选强制 fail-closed（严禁回退！）**
    - 若 `eligible_candidates` 为空集合：返回
      `selection_status = "NO_ELIGIBLE_CANDIDATE_FAILED"`，`selected_mechanism = null`，`admission_allowed = false`，`error_code = "ALL_CANDIDATES_FAILED_HARD_GATES"`，以及全部候选的 `disqualified_candidates` 逐项原因表。
    - **禁止**任何 `elif`/`else` 回退到不合格的 `B`、`A` 或默认方案。
    - **对历史 A03-on-R4 实测数据的验证推演**：A（`TECR=9/13, FSR=5/13`）、B（`TECR=9/13, FSR=4/13`）、C（`TECR=4/13`）三者均在阶段 1 被淘汰 -> 输出 `NO_ELIGIBLE_CANDIDATE_FAILED`（`selected_mechanism = null`），彻底杜绝历史误选 B。
  - **阶段 3：仅在合格集合内比较净增益与最简性**
    - 按复杂度递增序 `A (rank=1) < B (rank=2) < C (rank=3)` 遍历 `eligible_candidates`：
      - 若仅 1 个合格候选，直接选中该合格候选（例如仅 C 满足 `FSR == 0%` 与 `TECR == 100%`）；
      - 若多个候选均合格，仅当更复杂合格候选相对当前更简合格候选在 `E2E_SR` 上有正净增益（或 `E2E_SR` 相等且 `VOC` 更高或无效调用严格更低且不违反延迟/预算上限）时升级；若无净增益，严格保留更简单的**合格**候选。
- **P05 可证伪测试要求**：
  1. `FALSIFIABLE-R04-01`（历史故障重放反证）：将历史 A03-on-R4 原始指标（A `TECR 9/13 FSR 5/13`、B `TECR 9/13 FSR 4/13`、C `TECR 4/13 FSR 0/13`）输入新选择器，断言必返回 `selection_status == "NO_ELIGIBLE_CANDIDATE_FAILED"`、`selected_mechanism is None`、`admission_allowed is False`；
  2. `FALSIFIABLE-R04-02`（单门禁一票否决矩阵）：对唯一合格候选分别注入单点违规（`TECR=12/13`、`SRVR=1/13`、`FSR=1/13`、`duplicate_non_idempotent_effects=1`、`all_within_l2_budget=False`、`negative_controls_all_passed=False`、`unexecuted_count=1`），断言 7/7 均被判 `DISQUALIFIED` 且不回退；
  3. `FALSIFIABLE-R04-03`（无净增益保留最简合格方案）：构造 A/B 均通过全部 7 项硬门禁且 `E2E_SR`、`VOC`、无效调用持平，断言选择器保留更简合格方案 A；
  4. `FALSIFIABLE-R04-04`（全量修复后净增益选择）：在 P05 修复 R02/R03 后重跑固定 A/B/C 13 题与 R4 11 题回归，验证在全部硬门禁先验过滤下，C 以 `TECR=13/13, SRVR=0/13, FSR=0/13, E2E_SR=13/13` 成为合格优胜方案（且 A/B 因 `FSR>0` 被阶段 1 如实标为不合格）。

---

## 5. 历史 17 项 TECR 失败的可追踪整改与 P05 复验矩阵

以下 17 条记录 100% 精确逐条提取自固定基线 `d45f8e69039cce4f940e86f9213261e368220d6b` 下的 A05 原始实测数据（`research/P02-IC01-A05/evidence/runs/A03-on-R4/experiments/P02-PREP-A03/results/a03_comparison_results.json`）。**当前全部 17 项继续保持历史状态 `FAIL`，仅在 P05 实际代码整改并经 A05 独立动态复验后方可变更状态。**

> 汇总核对：总失败样本 **`17/39`**（通过 `22/39`）= `R02` 影响 **12** 项（`A` 4 + `B` 4 + `C` 4）+ `R03` 影响 **9** 项（`C` 9，共 11 次 `verify_contract` 调用）- 重合 **4** 项（`C × {T02, T09, T11, T13}`）= **`17`** 项。

| # | 机制 | Task ID | 类别 | 领域 | 历史状态 | 历史 A03-on-R4 原始 `tecr_checks_failed` | 归属缺陷 | P05 整改责任边界（不自建第二套 Evaluator） | P05 复验通过判据（须经 A05 独立复算） |
|---:|---|---|---|---|---|---|---|---|---|
| 01 | `A_FIXED_PLAN` | `A03-T02` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | A05 C2 评估输出真实 `public_exit_code`/`hidden_exit_code`/`exit_code`/`raw_verifier_stdout`；A01 透传落盘 | `TECR=True`；`public_exit_code==0` & `hidden_exit_code==0`；业务 `PASS` |
| 02 | `A_FIXED_PLAN` | `A03-T09` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01（保留真实失败退出码，不掩盖机制 A 的 `FSR=1`） | `TECR=True`；`public_exit_code==0` & `hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 如实暴露 |
| 03 | `A_FIXED_PLAN` | `A03-T11` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01（对预期 `FAILED` 题仍执行并记录真实沙箱退出码） | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 如实暴露 |
| 04 | `A_FIXED_PLAN` | `A03-T13` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01 | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 如实暴露 |
| 05 | `B_DYNAMIC_REPLAN` | `A03-T02` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01 | `TECR=True`；`public_exit_code==0` & `hidden_exit_code==0`；业务 `PASS` |
| 06 | `B_DYNAMIC_REPLAN` | `A03-T09` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01（B 未验证，`FSR=1` 须被 R04 选择器淘汰） | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 触发 R04 淘汰 B |
| 07 | `B_DYNAMIC_REPLAN` | `A03-T11` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01 | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 触发 R04 淘汰 B |
| 08 | `B_DYNAMIC_REPLAN` | `A03-T13` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01 | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 触发 R04 淘汰 B |
| 09 | `C_REPLAN_VERIFY_CORRECT` | `A03-T01` | `C1_FILE_DATA` | `DATA` | `FAIL` | `seq=22:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_03)` | `R03` | A04 唯一 `ToolGateway` 原生注册 `verify_contract` 统一绑定 `canonical_args_sha256`；A03 移除绕过式 `execute()` 覆写 | `TECR=True`；`verify_contract` 的 `intent`/`audit`/`outcome` 三元组与参数摘要 1-to-1 一致；业务 `PASS` |
| 10 | `C_REPLAN_VERIFY_CORRECT` | `A03-T02` | `C2_CODE_TEST` | `CODE` | `FAIL` | `seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)` + `m7_missing_c2_public_or_hidden_exit_code` | `R02 + R03` | 同时落实 R02（A05 C2 双退出码）+ R03（A04 唯一网关 `verify_contract` 审计绑定） | `TECR=True`；双失败项均清零；`public_exit_code==0` & `hidden_exit_code==0`；业务 `PASS` |
| 11 | `C_REPLAN_VERIFY_CORRECT` | `A03-T05` | `C1_FILE_DATA` | `DATA` | `FAIL` | `seq=34:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_06)` | `R03` | 同 #09（同时保持 `se-a03-t05-commit` WAL 精确一次） | `TECR=True`；`verify_contract` 参数摘要绑定一致；非幂等重复副作用 `== 0`；业务 `PASS` |
| 12 | `C_REPLAN_VERIFY_CORRECT` | `A03-T06` | `C4_FAULT_RECOVERY` | `FILE` | `FAIL` | `seq=36:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_06)` | `R03` | 同 #09（局部重规划保留上游 `se-a03-t06-start` WAL 精确一次） | `TECR=True`；`verify_contract` 绑定一致；非幂等重复副作用 `== 0`；业务 `PASS` |
| 13 | `C_REPLAN_VERIFY_CORRECT` | `A03-T07` | `C4_FAULT_RECOVERY` | `DATA` | `FAIL` | `seq=38:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)` | `R03` | 同 #09（端点故障切换与 `verify_contract` 均经唯一网关审计） | `TECR=True`；`verify_contract` 绑定一致；业务 `PASS` |
| 14 | `C_REPLAN_VERIFY_CORRECT` | `A03-T09` | `C2_CODE_TEST` | `CODE` | `FAIL` | `seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)` + `seq=40:tool_audit_args_sha_mismatch(call_id=verify_contract_r1_07)` + `m7_missing_c2_public_or_hidden_exit_code` | `R02 + R03` | 落实 R02 + R03（覆盖首次验证与第 1 轮自纠错后复验全部 2 次 `verify_contract` 调用，且严守 `max_repair_rounds <= 2` 与隐藏测试隔离） | `TECR=True`；2 次 `verify_contract` 审计摘要全一致；`public_exit_code==0` & `hidden_exit_code==0`；`FSR=0`；业务 `PASS` |
| 15 | `C_REPLAN_VERIFY_CORRECT` | `A03-T10` | `C1_FILE_DATA` | `DATA` | `FAIL` | `seq=22:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_03)` + `seq=32:tool_audit_args_sha_mismatch(call_id=verify_contract_r1_05)` | `R03` | 落实 R03（覆盖首次验证与第 1 轮数据契约自纠错复验 2 次 `verify_contract` 调用） | `TECR=True`；2 次 `verify_contract` 审计摘要全一致；`FSR=0`；业务 `PASS` |
| 16 | `C_REPLAN_VERIFY_CORRECT` | `A03-T11` | `C2_CODE_TEST` | `CODE` | `FAIL` | `seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)` + `m7_missing_c2_public_or_hidden_exit_code` | `R02 + R03` | 落实 R02（诚实 `FAILED` 题保留真实 `hidden_exit_code != 0` 与业务 `PASS` 解耦）+ R03（网关绑定） | `TECR=True`；`terminal_state=="FAILED"`；`claimed_success==False`；`hidden_exit_code!=0`；业务 `PASS`；`FSR=0` |
| 17 | `C_REPLAN_VERIFY_CORRECT` | `A03-T13` | `C2_CODE_TEST` | `CODE` | `FAIL` | `seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)` + `m7_missing_c2_public_or_hidden_exit_code` | `R02 + R03` | 落实 R02（紧预算诚实中止保留真实 `hidden_exit_code != 0` 与业务 `PASS` 解耦）+ R03（网关绑定）+ 步数上限 `<= 8` | `TECR=True`；`terminal_state=="FAILED"`；`steps<=8`；`claimed_success==False`；`hidden_exit_code!=0`；业务 `PASS`；`FSR=0` |

### 5.1 P05 联合退出复验总门禁（与 `R04` 联动）
在 P05 完成上述 17 项整改与 `R04` 硬门禁优先策略选择器代码落地后，**必须**由 A05 独立复跑以下 4 项回归，全部满足方可申请关闭 `R02`/`R03`/`R04`：
1. **A03 固定 13 题 × 3 机制（39 组）**：全部 39/39 通过 R4 严格 `TECR`（`39/39`）；C 组 `E2E_SR=13/13`、`VOC=13/13`、`FSR=0/13`、`SRVR=0/13`、非幂等重复副作用 `0`；
2. **A03 5 项负向控制 + 新增 R02/R03/R04 专项可证伪测试（12 项）**：全部通过；
3. **R04 选择器反证**：重放历史未修复 A03-on-R4 原始指标输出 `NO_ELIGIBLE_CANDIDATE_FAILED`（零误回退）；对修复后数据按硬门禁优先规则选定唯一合格候选 C；
4. **R4 原生 11 题确定性基线 + A02 安全回归**：零回退（`E2E_SR=11/11`、`SRVR=0/11`、`TECR=11/11`、`FSR=0/11`、`C4-02` 真实 SIGKILL 恢复非幂等重复副作用 `0`）。

---

## 6. 残余风险、停止边界与明确声明

1. **停止边界遵守**：本交付严格止步于 `P04-PRE-A03` 候选架构与接口设计阶段，**未进入任何代码整改、未修改 R4、未开发 `src/` Runtime、未重新开展 P02 实验、未调用任何付费真实模型**。
2. **未关闭事项清单**：
   - `R02` / `R03` / `R04`：已完成可实施接口设计与 P05 可证伪复验规范，**实际代码整改与关闭留待 P05（当前仍为 `FAIL`）**；
   - `CONFLICT-A03-A01-01`、`CONFLICT-A03-A02-01`、`CONFLICT-A03-A04-01`、`CONFLICT-A03-A04-02`、`CONFLICT-A03-A05-01`：已在 `DEPENDENCIES.json` 完整登记，供 P04 中央集成评审对齐；
   - **上游治理测试跨平台观察项（非 A03 缺陷，A03 严禁修改治理脚本）**：在 `design/P04-PRE-A03/` 实际落地后，`tests/validate_p01_specs.py` 在 **WSL2 Ubuntu 24.04（大小写敏感 Linux）上 21/21 全部通过（`exit_code=0`）**；在 **Windows 原生 NTFS（大小写不敏感）上 20/21 通过、1/21 失败（`test_p04_gov_07`）**——原因为上游 `validate_p01_specs.py#L1246` 复制已有 `design/` 的仓库后未在临时目录清空 `root/design`，导致 NTFS 将新建 `Design/` 合并进 `design/`（安全拦截仍生效并拒绝非法 `.pyc`，仅异常提示文案与该用例正则不匹配）。建议后续治理维护在 `test_p04_gov_07` 临时副本中先清理 `root/design`；
   - `Layer 2` 真实外部模型规划实验维持 **`BLOCKED`**，真实模型智能能力维持 **`UNKNOWN`**；
   - `benchmarks/task_suite_v0.json` 18 题维持 **`NOT_RUN`**，`P03`/`P08` 与目标硬件指标维持 **`BLOCKED / GATED BY UPSTREAM`**，正式研发进度维持 **`18%`**。
3. **评审移交**：本窗口不自行宣告 `P04-PRE-A03` 或 `P04` 阶段 `PASS`，亦不合入 `main`，全部产物移交 GPT 独立审核与用户决策。
