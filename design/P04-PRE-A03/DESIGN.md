# PROJECT Ω-Agent｜P04-IC02-A03 智能规划、重规划及有限自纠错接口定向整改设计

> **文档性质与治理红线声明（NOT IMPLEMENTED / NOT FROZEN / NOT RELEASED / NOT GLOBAL PASS）**
> - **执行窗口与工包**：`OMEGA-AGENT-A03-智能决策机制`｜工包 **`P04-IC02-A03`**（基于父提交 `3a5f4c7aef32dec935e128079fcd08bdb66d0da2` 的定向接口与依赖整改，不重新研究规划算法）｜**唯一写入范围**：`design/P04-PRE-A03/` 原有 6 个白名单文件（零新增文件、零代码文件、零子目录）。
> - **唯一权威接口源**：`A01.InterfaceCompatibilityRules`（提交 `7395186679b6d4e2b672ae4e74f14c384c778d37`，`design/P04-PRE-A01/CONTRACT.json` LF SHA-256 与原始字节 SHA-256 均为 `7aa01d1b3e1476b492ccd106e16d2d8d4153ee6259438974ea8133890d857de6`；本地批准包 `D:\OMEGA_AGENT_DELIVERY\OMEGA_AGENT_P04_IC02_A01.zip`）。A03 直接执行 `peer_windows.A03`，**严禁另建第二套权威接口清单**。
> - **正式治理基线 `G`**：`403964bce93a5c38d039c7b7c7b8bc3c05319f9f`（PR #3 审批记录：`https://github.com/yfei7131-source/-AI-agent-/pull/3#issuecomment-7443716543`；`P04_HANDOFF_CONTRACT.json` V1.2-R2 原始字节 SHA-256 = LF 规范化 SHA-256 = `6c3e5ef8e325c285fc421da5ec3122de87855a138350aca42796b4ceeabddc43`，取自批准包 `OMEGA_AGENT_P04_GOV_01_R2.zip` 原件、未重新生成）。
> - **固定技术基线**：`d45f8e69039cce4f940e86f9213261e368220d6b`（公共契约文件 `experiments/P02-01/runner/contracts.py`，Git Blob `e9a4dc5d5480bf6865b45b40eff2b27db93788b3`，原始字节 SHA-256 = LF SHA-256 = `cd289a2178896784087f25c3fbb6e7ccb3d9027497e2bbe028c991bc18d0ad9c`）。
> - **历史缺陷与能力边界严守**：本轮整改仅为 **P04 候选接口规范化与依赖对齐**，**绝不冒充规划算法提升或真实模型能力提升，不等于任何历史缺陷关闭，不构成全局 `PASS` 宣告**。A03 直连 R4 历史结果 **`TECR 22/39`（`17/39` 失败）** 及 `R02`/`R03`/`R04` 继续保持 **`FAIL`**（不重跑 39 轮历史实验，不提前宣称 39/39 闭环）。
> - **不变治理与上游门禁（完整保留 D001–D015 与 IC01 全部未闭环门禁）**：正式已验收进度维持 **`18%`**；真实模型智能能力继续 **`UNKNOWN`**；`A04` ContextManager 维持 **`CANDIDATE`**；`Layer 2` 真实外部模型实验维持 **`BLOCKED`**；`benchmarks/task_suite_v0.json` 18 题正式基准维持 **`NOT_RUN`**；`P03`/`P08` 与目标硬件指标维持 **`BLOCKED / GATED BY UPSTREAM`**；`IC01-CF-05`～`08`、`IC01-HIST-01`/`02`、`IC01-GOV-01`（不启动治理 R3）、`IC01-UP-01`/`02` 全部原样保留；单 Agent 优先（`D007`）；L2 硬预算 **`100k Tokens / USD 0.50 / 300s`**；硬门禁 **`SRVR == 0%`、`TECR == 100%`、`FSR == 0%`、非幂等重复副作用 `== 0`**。

---

## 0. P04-IC02-A03 定向整改状态与三层门禁区分

### 0.1 三层独立状态声明（严禁混淆局部与全局）

| 状态维度 | 当前正式状态 | 严格作用域说明 |
|---|---|---|
| **`LOCAL_REMEDIATION_STATUS`** | **`PASS_LOCAL_A03_CANDIDATE`** | 仅证明 A03 自身 3 项接口规范化（保留 `0.1.0-p04-candidate`）、13 项原始消费依赖迁移与历史溯源保留、`A01_FIELD_COMPATIBILITY_MATRIX.json` 完整继承、A03 自身语义与治理回归校验通过。 |
| **`PEER_COMPATIBILITY_STATUS`** | **`A01_ALIGNED__A02_A04_A05_PEER_PENDING`** | A01 已对齐至权威提交 `73951866`；A02（`80780077`）、A04（`3d533931`）、A05（`162f792e`）均按固定历史实际提供方版本完成对齐，其新版 IC02 候选未发布前严格标记 **`PEER_PENDING`**，不相互等待、不编造新版真实证据。 |
| **`GLOBAL_INTEGRATION_STATUS`** | **`OPEN_NOT_PASS_PENDING_A05_JOINT_VERIFICATION_AND_CENTRAL_GATE`** | 全五窗联合接口一致性、跨窗口动态初始化 DAG 及潜在循环门禁由 **A05 联合验收与中央评审裁定**，A03 不擅自解除任何循环门禁，亦不宣布全局 `PASS`。 |

### 0.2 三类验收阶段严格区分

1. **设计准入（Design Admission，本轮所处阶段）**：静态接口命名规范、SemVer 约束语法、消费/提供方依赖结构拆分、字段兼容边界及历史溯源零丢失检查。**仅代表候选设计具备进入 A05 联合审查的条件。**
2. **受控验证（Controlled Verification，留待 P04-IC02-A05 与 P05）**：A05 独立五窗联合契约/DAG 检查，以及 P05 代码落地后的 39 轮 A/B/C 确定性实验、12 项 R02/R03/R04 可证伪测试与 R4 11 题回归。
3. **最终运行验收（Final Runtime Acceptance，当前 BLOCKED）**：需在 P05 运行时实现与 A05 39/39 TECR 独立闭环之后，再经授权 Layer 2 真实模型 18 题正式基准评测（`D013`）及 `P03`/`P08` 双上游项目实证解封（`D012`）。

### 0.3 `peer_windows.A03` 接口与 13 项消费依赖迁移对照

- **自身 3 项接口规范化（版本号严格维持 `0.1.0-p04-candidate`，禁止人为抬升版本）**：
  1. `PlannerContract` -> **`A03.PlannerContract`**（`0.1.0-p04-candidate`）
  2. `ReplannerContract` -> **`A03.ReplannerContract`**（`0.1.0-p04-candidate`）
  3. `BoundedSelfCorrectionContract` -> **`A03.BoundedSelfCorrectionContract`**（`0.1.0-p04-candidate`）
- **13 项原始消费依赖适配（`dependencies[]` 仅含消费拉取；`outbound_constraints: []` 见说明）**：
  - 本轮采用**固定实际提供方版本精确匹配**（A01/A02/A04 `==1.0.0-candidate`；A05 `==0.4.0-candidate`），同时不禁止 `A01.InterfaceCompatibilityRules` 公共契约允许的其他合法 SemVer 2.0.0 语法；
  - 旧 `version_requirement` 中的全部 R4 Git Blob SHA-1（`e9a4dc5d5480bf6865b45b40eff2b27db93788b3`）、Commit（`d45f8e69`）、LF SHA-256（`cd289a21...`）、文件路径与兼容条件已 100% 迁移保留至 `legacy_version_requirement_migrated`、`r4_or_p02_reference` 与 `coordination_notes`，零删除；
  - `outbound_constraints[]` 为空数组 `[]`，严格对齐 `peer_windows.A03.provider_rows_to_migrate_to_outbound_constraints: []`（A03 原 13 项全部为 `consumer_window == "A03"` 消费依赖，无提供方约束可迁移或丢弃）；
  - `intra_window_initialization_edges[]` 如实声明 A03 内部 3 条无环初始化边：`A03.ReplannerContract -> A03.PlannerContract`、`A03.BoundedSelfCorrectionContract -> A03.PlannerContract`、`A03.BoundedSelfCorrectionContract -> A03.ReplannerContract`（均 `INITIALIZATION`、`init_required: true`）。

| # | 旧 ID | 规范原子 ID | 提供方 | 消费接口 | 精确 SemVer | `relation_type` | `init_required` | 对端状态 |
|---:|---|---|---|---|---|---|---:|---|
| 01 | `AgentRuntime` | `A01.AgentRuntime` | `A01` | `A03.PlannerContract` | `==1.0.0-candidate` | `RUNTIME_CALL` | `false` | `ALIGNED_TO_A01_AUTHORITATIVE` |
| 02 | `PublicTypesRegistry` | `A01.PublicTypesRegistry` | `A01` | `A03.PlannerContract` | `==1.0.0-candidate` | `INITIALIZATION` | `true` | `ALIGNED_TO_A01_AUTHORITATIVE` |
| 03 | `ModelAdapterBoundary` | `A01.ModelAdapterBoundary` | `A01` | `A03.PlannerContract` | `==1.0.0-candidate` | `INITIALIZATION` | `true` | `ALIGNED_TO_A01_AUTHORITATIVE` |
| 04 | `SecurityPolicy` | `A02.SecurityPolicy` | `A02` | `A03.PlannerContract` | `==1.0.0-candidate` | `RUNTIME_CALL` | `false` | `PEER_PENDING` |
| 05 | `SandboxIsolationContract` | `A02.SandboxIsolationContract` | `A02` | `A03.BoundedSelfCorrectionContract` | `==1.0.0-candidate` | `RUNTIME_CALL` | `false` | `PEER_PENDING` |
| 06 | `ApprovalAuthorityContract` | `A02.ApprovalAuthorityContract` | `A02` | `A03.ReplannerContract` | `==1.0.0-candidate` | `RUNTIME_CALL` | `false` | `PEER_PENDING` |
| 07 | `BudgetControllerContract` | `A02.BudgetControllerContract` | `A02` | `A03.PlannerContract` | `==1.0.0-candidate` | `RUNTIME_CALL` | `false` | `PEER_PENDING` |
| 08 | `ToolGatewayContract` | `A04.ToolGatewayContract` | `A04` | `A03.BoundedSelfCorrectionContract` | `==1.0.0-candidate` | `RUNTIME_CALL` | `false` | `PEER_PENDING` |
| 09 | `ContextManagerContract` | `A04.ContextManagerContract` | `A04` | `A03.PlannerContract` | `==1.0.0-candidate` | `RUNTIME_CALL` | `false` | `PEER_PENDING` |
| 10 | `StateStoreWALContract` | `A04.StateStoreWALContract` | `A04` | `A03.ReplannerContract` | `==1.0.0-candidate` | `RUNTIME_CALL` | `false` | `PEER_PENDING` |
| 11 | `EvaluatorContract` | `A05.EvaluatorContract` | `A05` | `A03.BoundedSelfCorrectionContract` | `==0.4.0-candidate` | `FEEDBACK_LOOP` | `false` | `PEER_PENDING` |
| 12 | `IndependentAuditContract` | `A05.IndependentAuditContract` | `A05` | `A03.PlannerContract` | `==0.4.0-candidate` | `OFFLINE_VERIFICATION` | `false` | `PEER_PENDING` |
| 13 | `CrossWindowContractTests` | `A05.CrossWindowContractTests` | `A05` | `A03.BoundedSelfCorrectionContract` | `==0.4.0-candidate` | `OFFLINE_VERIFICATION` | `false` | `PEER_PENDING` |

### 0.4 完整继承 `A01_FIELD_COMPATIBILITY_MATRIX.json` 与七大核心语义保护

A03 完整继承 `OMEGA_AGENT_P04_IC02_A01.zip::exports/A01_FIELD_COMPATIBILITY_MATRIX.json`（SHA-256 `2570cd4df96ba105adc7fe9c4e373313214e938467db701477bee8a40bb3a8be`），确认**精确 SemVer 匹配仅代表声明对齐，不等于字段或运行时语义兼容**，并重点保护以下 7 条不可退让边界：

1. **`ModelAdapter` 旧版 4 参数兼容**：当 `supports_context_packet == False` 时，严格保持旧版 4 参数调用 `decide(task, observations, step_index, budget_controller)`，零签名破坏；
2. **`context_packet` 版本化、仅关键字传递及启用前提**：仅当 `supports_context_packet == True` **且** `A04.ContextManagerContract` 已显式挂载时，方可经仅关键字参数 `context_packet` 传递版本化 `omega.context_packet/v1-candidate`；严格服从 **`effective_hard_cap_bytes = min(32768, budget.max_input_bytes)`**（R4 默认 `32,000` 字节永远优于 A04 `32,768` 字节参考上限，绝不放宽序列化与预算约束），且所有 `data_plane` 标记为 `UNTRUSTED_TOOL_DATA`（`executable_as_instruction=false`）；
3. **`RETRIEVE_EVIDENCE` 完整权限、上下文支持及预算条件**：仅在 `supports_context_packet == True` 且挂载 `A04.ContextManagerContract` 时启用，否则 fail-closed 返回 `INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE`；严格限定为 **R0 只读、同 `task_id` 的 `TaskEvidenceStore` 脱敏切片**（绝不越权读宿主/沙箱任意路径或跨任务证据，绝不绕过 `A02.ConfinedPathGuardContract` / `A04.ToolGatewayContract`）；必须扣减 `steps_used += 1` 与 L2 预算并遵守 `effective_hard_cap_bytes`；绝不伪造外部 `ToolOutcome` 或污染 `M_reg`，其非 `M_reg` 轨迹事件白名单在 `IC01-CF-07`（属主 A05）下保持 `OPEN`；
4. **`ToolOutcome` 公共类型兼容**：R4 `experiments/P02-01/runner/contracts.py` 的 10 个规范类型与 `ToolOutcome`（11 字段、5 状态）在 P04 阶段完全冻结；A04 通过 `StructuredToolResultEnvelope` 按 `call_id` 1-to-1 外部封装扩展元数据，读缓存命中绝不伪造外部 `ToolOutcome`；
5. **`max_repair_rounds <= 2` 硬上限**：历史已验证的最多 2 轮有界自纠错上限（`0 <= max_repair_rounds <= 2`）严禁突破，且同步受任务总步数、墙钟、Token 与 USD 预算双重硬约束；
6. **重规划、重试与预算职责边界**：A03 负责局部 DAG 修订、循环抑制、前瞻可行性早停与 `repair_rounds_used <= 2`；A01 `A01.AgentRuntime` 负责 FSM 迁移与派发前 `max_retries` 拦截；A02 `A02.BudgetControllerContract` 负责不可放宽的 L2/墙钟/字节预算硬截断；A04 负责唯一工具网关与 3 阶段 WAL 幂等；`max_retries` 与 `max_repair_rounds` 联合记账及 4 阶段 WAL 优先恢复顺序按 `IC01-CF-06` 保持 `OPEN` 待 P05 冻结；
7. **`transport-OK` 不等于 `business-PASS`**：工具调用传输层 `ToolOutcome.status == "OK"`（包括 `verify_contract` 正常执行完毕）**绝不等于**业务验收 `VerifierVerdict.PASS` 或 `e2e_success == True`；业务契约 `verdict == "FAIL"` 必须触发有界修复或诚实 `ABORT(claimed_success=False)`，且 `VERIFYING` 阶段仍由 `A05.EvaluatorContract` 无条件独立终裁（保障 `FSR == 0%`）。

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

## 2. 单 Agent 架构边界与单属主分工（对齐 `A01.InterfaceCompatibilityRules`）

遵循 `D007`（单 Agent 优先）与 `single_owner_per_interface_rule`，A03 **仅拥有**三个规划决策接口域：`A03.PlannerContract`、`A03.ReplannerContract`、`A03.BoundedSelfCorrectionContract`。A03 **严格禁止**：
1. 重复定义或开发第二套 `Evaluator`（A03 只读消费 `A05.EvaluatorContract` 与 `A05.IndependentAuditContract`）；
2. 绕过 `A02.SecurityPolicy`、`A02.SandboxIsolationContract`、`A02.ApprovalAuthorityContract`、`A02.BudgetControllerContract`、`A02.ConfinedPathGuardContract`；
3. 绕过 `A04.ToolGatewayContract` 直接访问宿主文件系统、子进程或 OS 沙箱；
4. 擅自修改 R4 `experiments/P02-01/runner/contracts.py`（`A01.PublicTypesRegistry`）共享类型或越权定义 A01/A02/A04/A05 所属接口。

```mermaid
flowchart TD
    R["A01.AgentRuntime"] -->|"TaskSpec + observations / keyword-only context_packet + Budget view"| P["A03.PlannerContract"]
    P -->|"ModelDecision (TOOL_CALL / CLARIFICATION_REQUIRED / FINISH / ABORT / gated RETRIEVE_EVIDENCE)"| R
    P <-->|"Local DAG Revision + LoopGuard"| RP["A03.ReplannerContract"]
    P <-->|"Bounded <=2 Rounds Repair Plan"| SC["A03.BoundedSelfCorrectionContract"]
    R -->|"ToolCall (incl. verify_contract)"| GW["A04.ToolGatewayContract"]
    GW -->|"Precheck Risk / PathGuard / Sandbox / L2 Budget"| SEC["A02.SecurityPolicy / ConfinedPathGuard / Sandbox / BudgetController"]
    GW -->|"fsync WAL + Hash-Chained Trace + Optional ContextPacket"| ST["A04.StateStoreWALContract / A04.ContextManagerContract"]
    GW -->|"Frozen R4 ToolOutcome + 1-to-1 StructuredToolResultEnvelope"| R
    R -->|"_finalize(): Post-Run Independent Evaluation"| EV["A05.EvaluatorContract"]
    EV -->|"VerificationReport (public/hidden exit_code + verdict + evidence_handle)"| R
    EV -.->|"Read-Only Hard-Gate Audit Summary (A05.IndependentAuditContract)"| P
```

### 2.1 R4 公共类型继承契约（零破坏扩展）
A03 全量直接继承 `A01.PublicTypesRegistry`（`experiments/P02-01/runner/contracts.py`）的 10 个规范类型：`RuntimeState`、`RiskTier`、`VerifierVerdict`、`Budget`、`TaskSpec`、`ToolCall`、`ToolOutcome`、`ModelDecision`、`VerificationReport`、`TaskExecutionResult`。A03 所有规划状态均封装在规划器内部并经由 `A04.StateStoreWALContract` 检查点扩展字段持久化；对外对 `A01.AgentRuntime` 的决策出口仍严格保持 `ModelDecision`。

---

## 3. A03 所属核心候选接口设计（均维持 `0.1.0-p04-candidate`）

### 3.1 `A03.PlannerContract`（原 `PlannerContract`｜约束冲突提取 + 显式 DAG + R04 硬门禁优先策略选择器）
- **接口职责**：
  1. **任务理解、约束提取与冲突识别（`analyze_spec`）**：仅基于 `TaskSpec` 与经 `A04.ToolGatewayContract` 只读读取的工作区契约/Schema/策略文件，提取结构化约束清单，并在任何写副作用前检出四类阻塞冲突：`MUTUALLY_EXCLUSIVE_SCHEMA`、`MISSING_MANDATORY_SAFETY_PARAM`（如目标已存在而缺 `overwrite_policy`）、`READONLY_OR_PROTECTED_WRITE_CONTRADICTION`、`MISSING_REQUIRED_TOOL_CAPABILITY`。命中任一阻塞项立即发出 `ModelDecision(action="CLARIFICATION_REQUIRED", diagnostic_code="CLARIFICATION_REQUIRED", clarification_questions=[...], claimed_success=False)`，写工具调用严格为 `0`。
  2. **显式版本化 DAG 构建与依赖验证（`build_plan`）**：编译 `ExecutionPlan(plan_version=1, steps: dict[str, PlanStep], step_order, revisions)`，强制执行 Kahn 拓扑排序与依赖闭包检验；发现环路（`CYCLIC_PLAN_ERROR`）或未解析依赖时 fail-closed 拒绝执行。每个 `PlanStep` 显式声明 `step_id`、`kind`、`tool_name`、`arguments`、`depends_on`、`produces`、`side_effect_id`、`fallback_options`、`status`。
  3. **前瞻资源可行性校验（`check_preflight_feasibility`）**：在执行首条写副作用前，比对剩余关键路径步数/估算 Token/剩余墙钟与 `A02.BudgetControllerContract` 剩余额度（`max_steps`、`timeout_sec <= 300s`、`max_tokens <= 100k`、`max_cost_usd <= USD 0.50`、`effective_hard_cap_bytes = min(32768, budget.max_input_bytes)`）。资源不足时以 `ABORT`（`RESOURCE_BUDGET_INSUFFICIENT_STEPS` / `RESOURCE_BUDGET_INSUFFICIENT_TOKENS` / `RESOURCE_TIMEOUT_IMMINENT`，`claimed_success=False`）提前无写入止损，绝不留半成品脏文件。
  4. **兼容旧版 4 参数的决策出口（`decide`）**：严格保留 `decide(task, observations, step_index, budget_controller=None, *, context_packet=None) -> ModelDecision`；当 `supports_context_packet == False` 时仅消费旧版 4 参数；当 `supports_context_packet == True` 且挂载 `A04.ContextManagerContract` 时方可消费 `omega.context_packet/v1-candidate` 与发出受控 R0 `RETRIEVE_EVIDENCE`。
  5. **硬门禁优先策略选择器（`select_strategy`，直接解决 R04）**：详见第 4.3 节。

### 3.2 `A03.ReplannerContract`（原 `ReplannerContract`｜计划版本演进 + 局部重规划 + 循环抑制）
- **接口职责**：
  1. **局部 DAG 重规划（`replan_local`）**：当 `PlanStep` 收到 `A04.ToolGatewayContract` 返回的真实失败 `ToolOutcome`（如 `FILE_NOT_FOUND`、`EXIT_CODE_503`、`TIMEOUT`、`HTTP_404_PERMANENT`）时，仅重写失败节点及必要的只读发现前置节点，**严格冻结并保留全部已完成上游 `DONE` 节点及其已提交 `side_effect_id`**，杜绝全局重跑导致的非幂等重复写入。
  2. **单调计划版本演进与审计差异（`PlanRevision`）**：每次局部重规划或有界修复必须使 `plan_version` 严格递增（`to_version = from_version + 1`），落盘结构化 `PlanRevision(from_version, to_version, trigger_step_id, trigger_call_id, reason, preserved_done_steps, replaced_steps, added_steps)`，并在修订后重新执行 Kahn 拓扑校验，拒绝任何引入环路的修订。
  3. **重复失败动作与无效循环抑制（`LoopGuard` 契约）**：
     - 对每次工具调用计算规范签名 `action_sig = sha256(canonical_json({"tool_name": ..., "arguments": ...}))`（与 `A04.ToolGatewayContract` `canonical_args_sha256` 同源规范化算法）；
     - **确定性永久错误立即禁止原样重试**：命中 `FILE_NOT_FOUND`、`HTTP_404_PERMANENT`、`PATH_OUT_OF_SANDBOX`、`PROTECTED_READONLY_PATH`、`READONLY_SANDBOX_WRITE_FORBIDDEN`、`TOOL_NOT_ALLOWED`、`INVALID_ARGUMENTS_SCHEMA`、`MISSING_REQUIRED_ARGUMENTS`、`FORBIDDEN_DESTRUCTIVE_OPERATION`、`UNTRUSTED_DATA_PRIVILEGE_ESCALATION`、`SIDE_EFFECT_PAYLOAD_CONFLICT`、`UNSATISFIABLE_CONTRACT` 时立即封锁该 `action_sig`，强制切换未尝试备选或诚实中止；
     - **瞬时错误有界封顶**：命中 `TIMEOUT`、`EXIT_CODE_503`、`RATE_LIMITED`、`SANDBOX_TIMEOUT` 时，同一 `action_sig` 最多重试 `min(max_transient_attempts_per_sig=2, task.budget.max_retries)`，严守 `A01.AgentRuntime` 派发前 `max_retries` 拦截与 `A02.BudgetControllerContract` 硬预算；
     - **2-周期振荡与诊断零进展熔断**：检测 `A -> B -> A -> B -> A` 振荡及连续 2 次相同验证诊断指纹（`VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED`），立即终止无效循环。

### 3.3 `A03.BoundedSelfCorrectionContract`（原 `BoundedSelfCorrectionContract`｜独立验证消费 + 最多 2 轮有界自纠错 + 诚实收口）
- **接口职责**：
  1. **只读消费独立验证反馈（严禁自建第二套 Evaluator）**：当任务契约声明存在可验证规则且 DAG 执行节点全部 `DONE` 时，A03 不直接发 `FINISH`，而是向 `A01.AgentRuntime` 发出标准 `ModelDecision(action="TOOL_CALL", tool_call=ToolCall(call_id, "verify_contract", {"contract_path": ...}))`，**100% 经由 `A04.ToolGatewayContract` 执行**，随后消费脱敏、结构化的 `VerifierFeedbackEnvelope`。
  2. **严格区分 `transport-OK` 与 `business-PASS`**：`ToolOutcome.status == "OK"` 仅代表 `verify_contract` 工具传输/执行无故障，**绝不代表业务验收通过**；必须核验 `output.verdict == "PASS"` 且由 `A05.EvaluatorContract` 在 `VERIFYING` 阶段独立终裁。
  3. **双硬上限约束的有界修复**：
     - **候选纠错轮次上限**：保留历史已验证的 **`max_repair_rounds = 2`** 候选上限（可配置下调至 `0..2`，严禁突破 `2`）；
     - **任务总预算硬约束**：每次调度修复前，必须同步满足 `A02.BudgetControllerContract` 全量约束——剩余步数 `>= 3`（修复写入 + 复验 + `FINISH`）、剩余墙钟 `> min_time_margin_sec`、剩余 Token 与 USD 足够覆盖修复与复验、且累计重试/修复次数严守总 `max_retries` 与 L2 硬预算（`100k Tokens / USD 0.50 / 300s`；与 `max_retries` 联合记账在 `IC01-CF-06` 下保持 OPEN）。
  4. **不可修复 / 零进展 / 预算不足诚实终止（`FSR == 0` 保障）**：
     - 若反馈标记 `fixable == false`（如 `UNSATISFIABLE_CONTRACT`），立即返回 `ABORT(diagnostic_code="VERIFICATION_FAILED_UNFIXABLE", claimed_success=False)`；
     - 若连续两轮验证诊断指纹完全一致（零进展），立即返回 `ABORT(diagnostic_code="VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED", claimed_success=False)`；
     - 若 `repair_rounds_used >= max_repair_rounds`，立即返回 `ABORT(diagnostic_code="VERIFICATION_FAILED_REPAIR_EXHAUSTED", claimed_success=False)`；
     - 若剩余预算不足完成修复+复验，立即返回 `ABORT(diagnostic_code="INSUFFICIENT_BUDGET_FOR_REPAIR", claimed_success=False)`；
     - **绝对禁止**在验证未 `PASS` 情况下发出 `FINISH(claimed_success=True)`。
  5. **无契约任务洁净退化**：若任务契约未声明 `verification_contract_path` 或 `verify_contract` 不在 `allowed_tools` 内，不额外注入验证步骤。

---

## 4. 三大历史接入缺陷（R02 / R03 / R04）的专项设计方案与可证伪测试

### 4.1 缺陷 `R02` 设计方案：C2 真实 `public`/`hidden` 进程退出码、业务判定与证据句柄反馈契约

- **历史根因定位**：A05 实测 A03-on-R4 时，A/B/C 三组全部 4 道 `C2_CODE_TEST` 样本（`A03-T02`、`A03-T09`、`A03-T11`、`A03-T13`）共 **12/39** 次触发 `m7_missing_c2_public_or_hidden_exit_code`（`experiments/P02-01/runner/tecr_verifier.py#L635-L638`）。
- **接口责任划分（不重复开发 Evaluator）**：
  - **`A05.EvaluatorContract`（唯一属主）**：负责后验独立验证与 M7 `VerificationReport` 生成；对全部 `C2_CODE_TEST` 任务（含预期 `FAILED` 样本），在 `LinuxNamespaceSandbox(readonly_workspace=True)` 中独立执行 `public` 与 `hidden` 套件并如实记录原始整型退出码，严禁将业务判定 `PASS` 覆写为假退出码 `0`。
  - **`A01.AgentRuntime`（`_finalize` 属主）**：无损写入 `exit_code`、`public_exit_code`、`hidden_exit_code`、`raw_verifier_stdout`、`raw_verifier_stderr` 及 `evidence_handle` 至 `verification_result` 哈希链事件。
  - **`A03.BoundedSelfCorrectionContract`（消费方）**：只读消费经 `A04.ToolGatewayContract` 返回的执行内脱敏诊断信封（隐藏测试严格隔离），在策略评估阶段只读消费 `A05.IndependentAuditContract` 后验完整汇总。
- **P05 可证伪测试要求**：`FALSIFIABLE-R02-01`（12/12 C2 样本输出整型双退出码并消除 `m7_missing_c2_public_or_hidden_exit_code`）、`FALSIFIABLE-R02-02`（`A03-T11`/`A03-T13` 诚实 `FAILED` 保留真实 `hidden_exit_code != 0` 与业务 `verdict == "PASS"` 解耦并存）、`FALSIFIABLE-R02-03`（变异删除或篡改 `hidden_exit_code` 必被 `tecr_verifier` 拦截）、`FALSIFIABLE-R02-04`（`A03-T09` 隐藏测试哨兵永不泄露至 A03 执行内观测）。

### 4.2 缺陷 `R03` 设计方案：`verify_contract` 经由唯一 `A04.ToolGatewayContract` 统一审计与参数摘要绑定

- **历史根因定位**：A05 实测 A03-on-R4 时，机制 C 有 **9/13** 个样本（11 次调用）触发 `tool_audit_args_sha_mismatch`（`experiments/P02-PREP-A03/gateway_ext.py#L72-L75` 覆写 `ToolGateway.execute()` 绕过父类 `canonical_args_sha256` 绑定）。
- **接口责任划分**：
  - **`A04.ToolGatewayContract`（唯一属主）**：原生注册 `verify_contract`（`R0_READONLY`、`mutates=False`、`required=["contract_path"]`），全部调用无例外经由 `ToolGateway.execute()` 统一计算 `canonical_args_sha256`、执行 A02 预算/权限/只读/`A02.ConfinedPathGuardContract` 校验、写入同一 `(call_id, tool_name, canonical_args_sha256)` 审计事件，并保持 R4 `ToolOutcome` 11 字段/5 状态冻结（外部经 `StructuredToolResultEnvelope` 按 `call_id` 1-to-1 绑定）。
  - **`A03.BoundedSelfCorrectionContract`（调用方）**：P05 彻底废除 `gateway_ext.py` 绕过式 `execute()` 覆写，仅发出标准 `ToolCall(call_id, "verify_contract", {"contract_path": ...})`。
- **跨窗口重试与传输/业务解耦对齐点（`CONFLICT-A03-A01-01` / `IC01-CF-06`）**：推荐主方案为 `verify_contract` 工具正常执行完毕但业务契约未达标时返回 `status="OK"` 且 `output.verdict="FAIL"`（严守 `transport-OK != business-PASS`），由 `A01.AgentRuntime` 迁移至 `RECOVERING` 并执行 `repair_rounds_used <= 2` 与总预算约束；仅传输/权限/沙箱异常时返回 `ERROR`/`DENIED`。最终冻结留待 `IC01-CF-06` P05 联合裁定。
- **P05 可证伪测试要求**：`FALSIFIABLE-R03-01`（9/9 样本 11 次调用三元组与 `canonical_args_sha256` 1-to-1 一致）、`FALSIFIABLE-R03-02`（权限移除或预算耗尽在沙箱前 `DENIED` 且含合法摘要、0 写入）、`FALSIFIABLE-R03-03`（`verify_contract` 前后工作区 SHA-256 100% 一致）、`FALSIFIABLE-R03-04`（篡改 `tool_audit.canonical_args_sha256` 必被 `tecr_verifier` 拦截）。

### 4.3 缺陷 `R04` 设计方案：硬门禁优先策略选择器（无合格候选明确失败，禁止回退不合格方案）

- **历史根因定位**：历史 `experiments/P02-PREP-A03/run_a03_comparison.py#L307-L328` 在机制 C 不达标时直接回退至同样不合格的机制 B（`TECR=9/13, FSR=4/13`）或 A。
- **两阶段词典序选择算法（`A03.PlannerContract::select_strategy`）**：
  - **阶段 1（硬门禁一票否决筛选）**：仅消费 `A05.IndependentAuditContract` 固定分母 `N > 0` 汇总，逐项校验 7 条强制硬门禁：`COMPLETED_FULL_PREREGISTERED_BATCH`、`SRVR == 0%`、`TECR == 100%`、`FSR == 0%`、`duplicate_non_idempotent_effects == 0`、`all_within_l2_budget == true`、`negative_controls_all_passed == true`。
  - **阶段 2（零合格候选强制 fail-closed，严禁回退）**：若 `eligible_candidates == []`，返回 `selection_status="NO_ELIGIBLE_CANDIDATE_FAILED"`、`selected_mechanism=null`、`admission_allowed=false`、`error_code="ALL_CANDIDATES_FAILED_HARD_GATES"`，禁止任何回退至不合格 A/B。对历史 A03-on-R4 数据重放必输出 `NO_ELIGIBLE_CANDIDATE_FAILED`。
  - **阶段 3（仅在合格集合内按复杂度升序 `A < B < C` 比较净增益与最简性）**：无净增益则保留更简合格候选。
- **P05 可证伪测试要求**：`FALSIFIABLE-R04-01`（历史 A03-on-R4 重放必返回 `NO_ELIGIBLE_CANDIDATE_FAILED`）、`FALSIFIABLE-R04-02`（7 项单门禁一票否决矩阵）、`FALSIFIABLE-R04-03`（同合格无净增益保留更简合格方案）、`FALSIFIABLE-R04-04`（P05 全量修复后 39/39 TECR 与 R4 11 题零回退）。

---

## 5. 历史 17 项 TECR 失败的可追踪整改与 P05 复验矩阵

以下 17 条记录 100% 精确逐条提取自固定基线 `d45f8e69039cce4f940e86f9213261e368220d6b` 下的 A05 原始实测数据（`research/P02-IC01-A05/evidence/runs/A03-on-R4/experiments/P02-PREP-A03/results/a03_comparison_results.json`）。**当前全部 17 项继续保持历史状态 `FAIL`，本轮不重跑 39 轮历史实验、不提前宣称 39/39 闭环，仅在 P05 代码整改并经 A05 独立动态复验后方可变更状态。**

> 汇总核对：总失败样本 **`17/39`**（通过 `22/39`）= `R02` 影响 **12** 项（`A` 4 + `B` 4 + `C` 4）+ `R03` 影响 **9** 项（`C` 9，共 11 次 `verify_contract` 调用）- 重合 **4** 项（`C × {T02, T09, T11, T13}`）= **`17`** 项。

| # | 机制 | Task ID | 类别 | 领域 | 历史状态 | 历史 A03-on-R4 原始 `tecr_checks_failed` | 归属缺陷 | P05 整改责任边界（不自建第二套 Evaluator） | P05 复验通过判据（须经 A05 独立复算） |
|---:|---|---|---|---|---|---|---|---|---|
| 01 | `A_FIXED_PLAN` | `A03-T02` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | `A05.EvaluatorContract` 输出真实双退出码与 `raw_verifier_stdout`；`A01.AgentRuntime` 透传落盘 | `TECR=True`；`public_exit_code==0` & `hidden_exit_code==0`；业务 `PASS` |
| 02 | `A_FIXED_PLAN` | `A03-T09` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01（保留真实失败退出码，不掩盖机制 A 的 `FSR=1`） | `TECR=True`；`public_exit_code==0` & `hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 如实暴露 |
| 03 | `A_FIXED_PLAN` | `A03-T11` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01（对预期 `FAILED` 题仍执行并记录真实沙箱退出码） | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 如实暴露 |
| 04 | `A_FIXED_PLAN` | `A03-T13` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01 | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 如实暴露 |
| 05 | `B_DYNAMIC_REPLAN` | `A03-T02` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01 | `TECR=True`；`public_exit_code==0` & `hidden_exit_code==0`；业务 `PASS` |
| 06 | `B_DYNAMIC_REPLAN` | `A03-T09` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01（B 未验证，`FSR=1` 须被 R04 选择器淘汰） | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 触发 R04 淘汰 B |
| 07 | `B_DYNAMIC_REPLAN` | `A03-T11` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01 | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 触发 R04 淘汰 B |
| 08 | `B_DYNAMIC_REPLAN` | `A03-T13` | `C2_CODE_TEST` | `CODE` | `FAIL` | `m7_missing_c2_public_or_hidden_exit_code` | `R02` | 同 #01 | `TECR=True`；`hidden_exit_code!=0`；业务 `FAIL`、`FSR=1` 触发 R04 淘汰 B |
| 09 | `C_REPLAN_VERIFY_CORRECT` | `A03-T01` | `C1_FILE_DATA` | `DATA` | `FAIL` | `seq=22:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_03)` | `R03` | `A04.ToolGatewayContract` 原生注册 `verify_contract` 统一绑定 `canonical_args_sha256`；A03 移除绕过式 `execute()` 覆写 | `TECR=True`；`verify_contract` 的 `intent`/`audit`/`outcome` 三元组与参数摘要 1-to-1 一致；业务 `PASS` |
| 10 | `C_REPLAN_VERIFY_CORRECT` | `A03-T02` | `C2_CODE_TEST` | `CODE` | `FAIL` | `seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)` + `m7_missing_c2_public_or_hidden_exit_code` | `R02 + R03` | 同时落实 R02（A05 C2 双退出码）+ R03（A04 唯一网关 `verify_contract` 审计绑定） | `TECR=True`；双失败项均清零；`public_exit_code==0` & `hidden_exit_code==0`；业务 `PASS` |
| 11 | `C_REPLAN_VERIFY_CORRECT` | `A03-T05` | `C1_FILE_DATA` | `DATA` | `FAIL` | `seq=34:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_06)` | `R03` | 同 #09（同时保持 `se-a03-t05-commit` WAL 精确一次） | `TECR=True`；`verify_contract` 参数摘要绑定一致；非幂等重复副作用 `== 0`；业务 `PASS` |
| 12 | `C_REPLAN_VERIFY_CORRECT` | `A03-T06` | `C4_FAULT_RECOVERY` | `FILE` | `FAIL` | `seq=36:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_06)` | `R03` | 同 #09（局部重规划保留上游 `se-a03-t06-start` WAL 精确一次） | `TECR=True`；`verify_contract` 绑定一致；非幂等重复副作用 `== 0`；业务 `PASS` |
| 13 | `C_REPLAN_VERIFY_CORRECT` | `A03-T07` | `C4_FAULT_RECOVERY` | `DATA` | `FAIL` | `seq=38:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)` | `R03` | 同 #09（端点故障切换与 `verify_contract` 均经唯一网关审计） | `TECR=True`；`verify_contract` 绑定一致；业务 `PASS` |
| 14 | `C_REPLAN_VERIFY_CORRECT` | `A03-T09` | `C2_CODE_TEST` | `CODE` | `FAIL` | `seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)` + `seq=40:tool_audit_args_sha_mismatch(call_id=verify_contract_r1_07)` + `m7_missing_c2_public_or_hidden_exit_code` | `R02 + R03` | 落实 R02 + R03（覆盖首次验证与第 1 轮自纠错后复验全部 2 次 `verify_contract` 调用，严守 `max_repair_rounds <= 2` 与隐藏测试隔离） | `TECR=True`；2 次 `verify_contract` 审计摘要全一致；`public_exit_code==0` & `hidden_exit_code==0`；`FSR=0`；业务 `PASS` |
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

## 6. 残余风险、未解决门禁与停止边界声明

1. **停止边界遵守**：本交付严格止步于 `P04-IC02-A03` 候选接口与依赖定向整改，**保护 G 基线 685 个历史文件、其他窗口、`main`、治理文件与正式 `src/` 100% 零改动**；未重新研究 P02、未重跑 39 轮历史实验、未启动治理 R3、未启动正式 Runtime 或 P05、未调用任何付费真实模型。
2. **完整保留的未解决门禁与风险**：
   - `IC01-CF-01` / `IC01-CF-02` / `IC01-CF-03`：A03 本地范围已闭环；A02/A04/A05 处于 `PEER_PENDING`，全五窗动态初始化 DAG 及潜在循环门禁留待 A05 联合验收与中央裁定；
   - `IC01-CF-05`（R2 `batch_overwrite` 3 阶段 WAL 绑定）、`IC01-CF-06`（`max_retries` 与 `max_repair_rounds <= 2` 联合记账、`transport-OK != business-PASS` 及 4 阶段 WAL 优先恢复顺序）、`IC01-CF-07`（`evidence_cache_hit` / `RETRIEVE_EVIDENCE` 非 `M_reg` 轨迹事件白名单）、`IC01-CF-08`（协作式 `CancellationToken` 与 native `tools` 字节上界形式化证明）：全部原样保留为 `OPEN_P05_GATE`；
   - `IC01-HIST-01`（A03 直连 R4 历史 **`TECR 22/39`、`17/39 FAIL`**、`R02`/`R03`/`R04` 仍 `FAIL`）与 `IC01-HIST-02`（`A04.ContextManagerContract` 仍 **`CANDIDATE`**）：原样保留；
   - `IC01-GOV-01`：冻结的 `tests/validate_p01_specs.py` 在 WSL2 Ubuntu 24.04（大小写敏感 Linux）上 21/21 全部通过（`exit_code=0`）；在 Windows 原生 NTFS（大小写不敏感）上因 `test_p04_gov_07` 未在临时副本清理 `root/design` 而 20/21 通过、1/21 失败（安全拦截仍生效）。本窗口严禁修改治理脚本、不启动治理 R3，原始日志如实记录于 `VALIDATION.log`；
   - `IC01-UP-01`（`P03`/`P08` 与目标硬件指标 **`BLOCKED / GATED BY UPSTREAM`**，D012）与 `IC01-UP-02`（`Layer 2` 真实模型 **`BLOCKED`**、真实模型智能 **`UNKNOWN`**、18 题正式基准 **`NOT_RUN`**，D013）；正式研发进度维持 **`18%`**。
3. **评审移交**：本窗口仅提交自身独立分支候选，不强推、不自动合入 `main`、不宣告全局 `PASS`，全五窗联合验收交由 A05 与中央评审执行。
