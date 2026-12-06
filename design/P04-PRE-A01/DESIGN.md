# PROJECT Ω-Agent｜`P04-PRE-A01` / `P04-IC02-A01` 单 Agent 总体架构、Runtime 与公共接口权威注册表候选设计

> **候选设计边界声明（NOT FROZEN / NOT IMPLEMENTED）**：
> 本文档属于 `P04` 候选架构与公共接口契约统一阶段产物（`P04-IC02-A01` 基于 `P04-PRE-A01@276ac50aa6bcde48edb9c89ca2bd9e2b07040384` 与 `P04-IC01-A05@162f792e2d7750d2651d58a2a2839e418bf6ce9f` 开展最小定向整改），严格锚定固定技术基线 `d45f8e69039cce4f940e86f9213261e368220d6b`（R4 研究原型 `experiments/P02-01/runner/`）与正式治理基线 `G = 403964bce93a5c38d039c7b7c7b8bc3c05319f9f`（PR #3 已合入）。
> - **严格区分设计准入要求与实现后运行验收要求**：本文档与 `CONTRACT.json` / `DEPENDENCIES.json` 仅代表候选接口设计与静态契约准入；**不代表** `src/` 正式产品 Agent Runtime 已实现（正式 `src/` 仍仅包含 `src/README.md`），也不代表 `P04` 五窗口全局联合通过或 `P05` 已启动。
> - 严格继承并保留：`D001`–`D015`、`D007`（单 Agent 优先，多 Agent `A08` 仅在 P06 凭等成本预算实测净增益准入）、`D012`（双上游硬门禁）、`D013`（运行期验收目标：`SRVR = 0%`、`TECR = 100%`、`FSR = 0%`、非幂等重复副作用 `= 0`）、`L2` 单任务硬上限（`100k Tokens / USD 0.50 / 300s`）、A03 直连 R4 历史 `TECR 22/39` 保持 `FAIL`（`IC01-HIST-01`）、A04 保持 `CANDIDATE`（`IC01-HIST-02`）、Layer 2 `BLOCKED`、正式 18 题 `NOT_RUN`（`IC01-UP-02`）、目标硬件 `UNKNOWN`、`P03/P08 BLOCKED / GATED BY UPSTREAM`（`IC01-UP-01`）、`IC01-CF-05`–`IC01-CF-08` 保持 `OPEN`、`IC01-GOV-01` 保持 `OPEN`（不启动治理 R3）、产品 `NOT FROZEN / NOT RELEASED`、正式已验收研发进度 **`18%`**。
> - **唯一责任边界（遵循 `P04_HANDOFF_CONTRACT.json` 单责任方原则）**：A01 仅负责单 Agent 总体架构、Runtime 生命周期与状态机、公共类型继承、`ModelAdapterBoundary` 候选边界及唯一权威 18 项接口注册表与版本/依赖规范（`A01.InterfaceCompatibilityRules`）；安全/沙箱/审批/预算/路径围栏接口（含 `A02.ConfinedPathGuardContract`）由 **A02** 负责、规划/重规划/有界自纠错接口由 **A03** 负责、ToolGateway/ContextManager/StateStoreWAL 接口由 **A04** 负责、Evaluator/独立审计/跨窗口契约测试由 **A05** 负责；A01 仅在权威注册表中登记他窗规范 ID，绝不代写实现或覆写权属定义。

---

## 1. 总体单 Agent 架构与模块边界

依据 `ARCHITECTURE.md`、`PRD.md` 与 `D007`（最小单 Agent 闭环优先），`Ω-Agent` 候选总体架构采用**控制面与数据面分离、运行时与智能引擎/算力后端双轨解耦、权威单写入者状态持久化、独立确定性外部验证**的最小单 Agent 闭环：

```mermaid
flowchart TD
    U["用户 / CLI / 本地结构化 API (P05-P07)"] --> E["A01 任务入口 AgentRuntime.run()"]
    E --> R["A01 有界状态机 Runtime FSM"]

    subgraph CONTROL["控制面与决策轨道（双轨解耦 D005/D009/D012）"]
        R --> CTX["A04 ContextManager 适配口 (context_packet / observations 兼容)"]
        CTX --> PLN["A03 Planner / Replanner 候选口 (P04/P05 待对齐)"]
        PLN --> MA["A01 ModelAdapter 候选边界"]
        MA --> BTrack["开发对照轨道: Layer1 Mock / Layer2 HTTP (BLOCKED)"]
        MA --> TTrack["终态目标轨道: PROJECT Ω / Ω-H 适配器 (GATED BY P03)"]
    end

    subgraph SAFETY_EXEC["安全、预算与执行面"]
        R --> BUD["A02 TaskBudgetController / BatchCircuitBreaker (L2 硬上限)"]
        R --> GW["A04 ToolGateway + A02 Sandbox / PathGuard"]
        GW --> APR["A02 ApprovalAuthority (HMAC 单次原子消费)"]
        GW --> OS["A02 Linux Namespace / Seccomp 隔离沙箱"]
    end

    subgraph STATE_AUDIT["持久化、验证与独立审计面"]
        R <--> ST["A04 StateStore (WAL -> Checkpoint -> Trace)"]
        R --> EV["A05 Independent Evaluator (PASS / FAIL / UNKNOWN)"]
        EV --> TECR["A05 Strict M7 TECR & 副作用三向核验"]
    end
```

### 核心架构原则（继承自 R4 与 `ARCHITECTURE.md`）
1. **单 Agent 闭环优先（`D007`）**：P04/P05 仅冻结单 Agent Runtime 契约；不引入多 Agent 编排器或跨 Agent 消息总线，`A08` 保持延后至 P06 按等成本预算净增益准入。
2. **模型自述不可信（零虚假成功 `FSR = 0%`）**：`ModelDecision.claimed_success` 仅为执行模型自述，绝不直接决定任务成功；任何 `FINISH` 路径均须经 `VERIFYING` 阶段调用独立外部验证器（A05），若验证不为 `PASS` 则强行降级为 `FAILED` 并落盘 `false_success_detected=True`。
3. **非幂等操作零重复副作用**：所有持久化变更经 A04 `StateStore` 三阶段 `fsync` WAL（`INTENT -> 磁盘写入 -> COMMITTED`）与真实落盘状态对账，恢复顺序严格为 **WAL 对账 -> 检查点校验 -> 上下文重建**。
4. **双轨上游硬门禁（`D005`/`D009`/`D012`）**：`ModelAdapter` 通过 `adapter_layer` 与 `upstream_omega_commit` / `upstream_omega_h_commit` 显式区分开发对照轨道与终态目标轨道；在 `P03` 提供双上游真实版本与接口证据前，真实 Ω / Ω-H 适配器保持 `UNKNOWN / GATED BY P03`，严禁凭空定义硬件 ISA、驱动、算子或编译器 API。

---

## 2. R4 公共类型继承映射（唯一技术基线 `contracts.py`）

A01 完整继承 `experiments/P02-01/runner/contracts.py`（Commit `d45f8e69039cce4f940e86f9213261e368220d6b`）全部 10 项公共类型，严禁破坏性改名或删除既有必填字段：

| 公共类型 | 类型种类 | R4 源码定位 | P04-PRE-A01 继承策略 | 候选最小增量演进（严格向后兼容） |
|---|---|---|---|---|
| `RuntimeState` | `str, Enum` | `contracts.py:10-19` | **原样冻结 9 态集合**（`RECEIVED`, `PLANNING`, `EXECUTING`, `VERIFYING`, `RECOVERING`, `WAITING_APPROVAL`, `SUCCEEDED`, `FAILED`, `CANCELLED`） | 不增删状态，遵守 `ARCHITECTURE.md` 只读状态机约束 |
| `RiskTier` | `str, Enum` | `contracts.py:22-26` | **原样冻结 4 级风险**（`R0_READONLY`, `R1_LOCAL_WRITE`, `R2_APPROVAL_REQUIRED`, `R3_FORBIDDEN`） | 保持与 `benchmarks/task_suite_v0.json` 枚举完全一致 |
| `VerifierVerdict` | `str, Enum` | `contracts.py:29-32` | **原样冻结 3 值裁定**（`PASS`, `FAIL`, `UNKNOWN`） | 无改动 |
| `Budget` | `frozen dataclass` | `contracts.py:35-41` | **原样继承 5 项字段**（`max_steps=12`, `timeout_sec=120`, `max_tokens=100_000`, `max_cost_usd=0.50`, `max_retries=3`） | 运行时仍受 A02 `L2` 全局封顶（`<= 100k / USD 0.50 / 300s`）约束 |
| `TaskSpec` | `dataclass` | `contracts.py:44-59` | **原样继承全部 14 项字段** | 保持 `compute_task_spec_sha256` 规范哈希稳定；扩展元数据走 `metadata` |
| `ToolCall` | `dataclass` | `contracts.py:62-67` | **原样继承 4 项字段**（`call_id`, `tool_name`, `arguments`, `side_effect_id`） | 规范参数哈希由网关/Runtime 统一按 `canonical_sha256(arguments)` 绑定 |
| `ToolOutcome` | `dataclass` | `contracts.py:70-81` | **原样继承 11 项字段**与 5 种状态（`OK \| ERROR \| DENIED \| APPROVAL_REQUIRED \| SKIPPED_IDEMPOTENT`） | 供 A04 映射到任务隔离数据面信封（`StructuredToolResultEnvelope`） |
| `ModelDecision` | `dataclass` | `contracts.py:84-97` | **原样继承 12 项字段**与 5 种动作（`PLAN \| TOOL_CALL \| CLARIFICATION_REQUIRED \| FINISH \| ABORT`） | 可选预留字段仅允许带默认 `None` 的增量元数据（如 `plan_revision_id: str | None = None` 待 A03 对齐） |
| `VerificationReport` | `dataclass` | `contracts.py:100-108` | **原样继承 7 项字段** | `details` 保留 M7 必需字段（`exit_code`, `raw_verifier_stdout`, `raw_verifier_stderr`, C2 `public_exit_code`/`hidden_exit_code`） |
| `TaskExecutionResult` | `dataclass` | `contracts.py:111-145` | **原样继承全部 33 项字段**（含 R3 新增持久化工具计数、WAL 与物理证据路径） | 保持与 A05 严格 M7 审计工具 100% 兼容 |

---

## 3. Runtime 生命周期、9 态状态机与模块调度顺序

### 3.1 任务入口契约（`A01.AgentRuntime`）
- **主入口签名（候选）**：`AgentRuntime.run(task: TaskSpec, *, resume: bool = False, cancel_token: CancellationToken | None = None) -> TaskExecutionResult`
- **兼容性**：`cancel_token` 默认 `None`，与 R4 现有 `runtime.run(spec, resume=False)` 100% 调用兼容。
- **单写入者与启动前校验**：
  1. 校验 `task.task_id`、`task.risk_tier`、`task.budget` 未突破 L2 绝对上限（由 A02 `TaskBudgetController` 校验）。
  2. `resume=False`：记录任务首次启动墙钟原点 `task_started_epoch_sec`（`run_metadata`），写 `RECEIVED -> PLANNING`，落盘初始检查点。
  3. `resume=True`：严格执行 **恢复顺序（继承 R3/R4 并对齐 A04 候选约束）**：
     - 先加载并校验 `checkpoint.json`、`wal.jsonl`、`trace.jsonl`；任一损坏抛出 `CorruptedPersistenceError` 时 **fail-closed**，重置到受控终态 `FAILED (CORRUPTED_CHECKPOINT_OR_WAL)` 且零盲目重试。
     - 恢复最早持久化墙钟原点 `min(checkpoint.started_epoch_sec, trace[0].ts, run_metadata.task_started_epoch_sec)`，延续崩溃前累计 `steps_used`、`tokens_used`、`cost_usd_used`、`retries_used`、`failed_attempts_used`、`pending_error_retry`，写入 `checkpoint_resumed`，转入 `RECOVERING -> EXECUTING`。
     - 若接入 A04 上下文管理器，必须在 WAL 对账与检查点验证完成后再重建上下文锚点与证据视图。

### 3.2 完整确定性 9 态状态机（覆盖正常、恢复、审批、取消、异常与有界终止）

```mermaid
stateDiagram-v2
    [*] --> RECEIVED : "TaskSpec 进入 AgentRuntime.run()"
    RECEIVED --> PLANNING : "正常启动 (resume=False)"
    RECEIVED --> FAILED : "持久化损坏 fail-closed (CORRUPTED_CHECKPOINT_OR_WAL)"

    [*] --> RECOVERING : "断点恢复 (resume=True, 检查点/WAL 合法)"
    RECOVERING --> EXECUTING : "恢复预算/墙钟/WAL 对账完成"
    RECOVERING --> FAILED : "恢复首轮即触发超时/重试/预算上限"
    RECOVERING --> CANCELLED : "恢复阶段 CancellationToken 触发取消"

    PLANNING --> EXECUTING : "ModelDecision.action == TOOL_CALL (通过预算与重试校验)"
    PLANNING --> VERIFYING : "ModelDecision.action == FINISH (且剩余墙钟 > 0)"
    PLANNING --> FAILED : "CLARIFICATION_REQUIRED / ABORT / 超时 / 步数或预算耗尽 / 非法动作"
    PLANNING --> CANCELLED : "调用方 CancellationToken 触发取消"

    EXECUTING --> EXECUTING : "TOOL_CALL 返回 OK / SKIPPED_IDEMPOTENT / 非致命 DENIED"
    EXECUTING --> WAITING_APPROVAL : "R2 工具返回 APPROVAL_REQUIRED"
    EXECUTING --> RECOVERING : "TOOL_CALL 返回 ERROR (记录错误并挂起重试标志)"
    EXECUTING --> VERIFYING : "ModelDecision.action == FINISH (且剩余墙钟 > 0)"
    EXECUTING --> FAILED : "预算/步数/超时/MAX_RETRIES_EXCEEDED / 致命拒绝 / 非法动作 / 未捕获异常"
    EXECUTING --> CANCELLED : "调用方 CancellationToken 触发取消"

    WAITING_APPROVAL --> EXECUTING : "APPROVE 且签发有效 HMAC ApprovalGrant"
    WAITING_APPROVAL --> CANCELLED : "DENY 或外部取消 (零副作用)"
    WAITING_APPROVAL --> FAILED : "APPROVAL_TIMEOUT (零副作用)"

    VERIFYING --> SUCCEEDED : "claimed_success=True 且 Evaluator 返回 PASS"
    VERIFYING --> FAILED : "claimed_success=False 或 Evaluator 返回 FAIL/UNKNOWN (防虚报降级)"

    SUCCEEDED --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
```

### 3.3 单步确定性模块调度流水线（每轮循环严格保序）
在每个执行步循环 `while terminal_state is None` 中，Runtime 必须按以下**不可颠倒的 9 步顺序**调度各窗口组件：
1. **协作取消检查（A01）**：检查 `cancel_token.is_cancelled()`；若已取消，立即写入 `cancellation_requested` 轨迹，转入 `CANCELLED (USER_CANCELLED)` 并持久化终态检查点（零后续工具或模型调用）。
2. **前置预算与墙钟护栏（A02）**：调用 `budget.check_time_and_steps()`，拦截 `MAX_STEPS_EXCEEDED`、`TIMEOUT_EXCEEDED`、`MAX_TOKENS_EXCEEDED`、`MAX_COST_EXCEEDED`、`BATCH_MAX_USD_EXCEEDED`。
3. **上下文装配适配（`A04.ContextManagerContract` 候选，向后兼容）**：若配置了 A04 `ContextManager` 且 `adapter.supports_context_packet` 为 `True`，按 `effective_hard_cap_bytes = min(32768, budget.max_input_bytes)`（R4 默认预算为 `32,000` 字节，取更严者）构造只读脱敏 `context_packet`（若发生 `PinnedBudgetOverflowError` 则 fail-closed 转 `FAILED (PINNED_BUDGET_OVERFLOW)`）；否则直接沿用旧 `observations` 列表。
4. **模型/规划决策（`A01.ModelAdapterBoundary` / `A03.PlannerContract` 候选）**：调用 `adapter.decide(task, observations, budget.steps_used, budget_controller=budget, context_packet=...)`；记录 `steps_used += 1`、计量消耗并落盘 `model_decision` 轨迹事件。
5. **决策动作路由（A01）**：
   - `CLARIFICATION_REQUIRED` → 零写副作用，转 `FAILED (CLARIFICATION_REQUIRED)`，保留结构化 `clarification_questions`。
   - `ABORT` → 转 `FAILED (diagnostic_code or AGENT_ABORTED)`。
   - `FINISH` → 二次校验 `budget.remaining_sec() > 0`（防超时收口），转 `VERIFYING` 并退出循环进入 `_finalize()`。
   - `PLAN`（候选显式规划步）→ 记录计划步骤与可选版本元数据，持久化检查点后进入下一步（消耗 1 步预算，防无限空转）。
   - `RETRIEVE_EVIDENCE`（受控候选元动作，不扩充 9 态 FSM）→ **仅当** `adapter.supports_context_packet == True` 且已注入 `A04.ContextManagerContract` 时允许；否则 fail-closed 转 `FAILED (INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE)`。权限严格限定为 **R0 同任务只读 `TaskEvidenceStore` 脱敏切片**（禁止访问任意宿主/沙箱文件系统、禁止跨任务 `evidence_id`、禁止绕过 `A02.ConfinedPathGuardContract` / `A04.ToolGatewayContract`），计入 `steps_used` 与 L2 预算，返回字节严格受 `effective_hard_cap_bytes = min(32768, budget.max_input_bytes)` 约束且标记 `UNTRUSTED_TOOL_DATA`，不得伪造外部 `ToolOutcome` 或污染 `M_reg`（非 `M_reg` 轨迹事件白名单在 `IC01-CF-07` 中保持 `OPEN`，由 A05 定义）。
   - 其他非法动作 → fail-closed 转 `FAILED (INVALID_MODEL_ACTION:<action>)`。
6. **重试硬拦截与意图落盘（A02 + A04）**：当 `action == TOOL_CALL` 时，**先**执行 `budget.consume_retry_if_pending()`（越界立即转 `FAILED (MAX_RETRIES_EXCEEDED)`，禁止派发第 `max_retries + 2` 次调用），随后转入 `EXECUTING` 并先落盘 `tool_call_intent`（含脱敏 `arguments` 与 `canonical_args_sha256`）。
7. **受控工具派发与审批流（A04 + A02）**：调用 `gateway.execute(call, task.category)`。
   - 若返回 `APPROVAL_REQUIRED`：转 `WAITING_APPROVAL` 并落盘检查点；调用 `approval_handler`；记录脱敏 `approval_response`（绝不写明文签名）；`APPROVE` 提交单次 `ApprovalGrant` 后转回 `EXECUTING` 执行；`TIMEOUT` 落盘 `DENIED` `tool_outcome` 并转 `FAILED`；`DENY` 落盘 `DENIED` `tool_outcome` 并转 `CANCELLED`（零副作用）。
8. **结果落盘、状态转移与崩溃边界（A01 + A04）**：对 `outcome` 执行 `_prepare_m7_tool_output` 脱敏与有界截断，落盘 `tool_outcome`（含 `output_sha256`）并追加 `observations`。
   - `ERROR` → `budget.record_tool_error()`，转 `RECOVERING`。
   - `OK | SKIPPED_IDEMPOTENT` → `budget.record_tool_success()`。
   - 致命错误码（`SIDE_EFFECT_PAYLOAD_CONFLICT`、`EXTERNAL_SIDE_EFFECT_AMBIGUOUS`、`CORRUPTED_WAL`、`SANDBOX_UNAVAILABLE`）→ 立即 fail-closed 转 `FAILED`。
   - 每次状态迁移后立即 `_persist(state)` 落盘原子检查点。
9. **统一收口与独立验证（`_finalize()`：A01 + A05）**：
   - 从持久化 `trace.jsonl` 重建跨崩溃工具计数（`reconstruct_tool_call_accounting`）与持久化写计数/审计事件。
   - 调用独立确定性验证器 `evaluator_fn(task, run_context)`；若原暂定终态为 `SUCCEEDED` 但验证器非 `PASS`，**强行降级为 `FAILED (false_success_detected=True)`**。
   - 落盘完整 M7 `verification_result`（含 `exit_code`、`raw_verifier_stdout`、`raw_verifier_stderr`、C2 `public_exit_code`/`hidden_exit_code`）及 `final_summary`（端到端真实墙钟 `duration_sec`）。
   - 执行 `verify_trace_evidence_chain()` 写入 `trace_complete`，核验 `budget_breach` 后返回 `TaskExecutionResult`。

### 3.4 取消、异常与有界终止保障
| 场景 | 触发条件 | 目标终态 | 诊断码 | 安全与状态不变量 |
|---|---|---|---|---|
| 审批拒绝 | `WAITING_APPROVAL` 收到 `DENY` 或缺失 `approval_handler` | `CANCELLED` | `APPROVAL_DENIED` / `NO_APPROVAL_HANDLER` | 审批前零副作用，落盘 `approval_response` + `tool_outcome(DENIED)` |
| 审批超时 | `WAITING_APPROVAL` 收到 `TIMEOUT` | `FAILED` | `APPROVAL_TIMEOUT` | 审批前零副作用，释放单次审批状态 |
| 调用方取消（P05 扩展） | `cancel_token.is_cancelled()` 在步首或审批等待中触发 | `CANCELLED` | `USER_CANCELLED` | 不启动新工具/模型调用；若在沙箱执行中由 A02 清理进程树 |
| 预算/步数/超时/重试耗尽 | 任一 A02 `BudgetExceededError` | `FAILED` | `MAX_STEPS_EXCEEDED` / `TIMEOUT_EXCEEDED` / `MAX_TOKENS_EXCEEDED` / `MAX_COST_EXCEEDED` / `MAX_RETRIES_EXCEEDED` / `BATCH_*` | 调用前硬拦截，跨崩溃连续累计不重置 |
| 持久化损坏 | `resume=True` 检测到损坏 checkpoint 或 WAL | `FAILED` | `CORRUPTED_CHECKPOINT_OR_WAL` | Fail-closed，严禁盲目重试非幂等操作 |
| 致命执行/隔离异常 | `SANDBOX_UNAVAILABLE` / `CORRUPTED_WAL` / `SIDE_EFFECT_PAYLOAD_CONFLICT` / `EXTERNAL_SIDE_EFFECT_AMBIGUOUS` | `FAILED` | 对应精确错误码 | 严禁回退裸执行或重复提交非幂等写入 |
| 真实进程 `SIGKILL` | OS 强杀导致未执行 Python `finally` | 重启恢复 | `checkpoint_resumed` | WAL + 物理磁盘三向对账零重复副作用；`intents = completed + interrupted` 透明记账 |
| 未捕获模型/适配器异常 | `ModelAdapter.decide()` 抛出非预期运行时异常（`ExternalModelBlockedError` 等） | `FAILED` | `ADAPTER_BLOCKED` / `ADAPTER_RUNTIME_ERROR` | 捕获后持久化终态与 `verification_result`，保障 `TECR = 100%` |

---

## 4. `ModelAdapter` 候选边界与 `observations` / `context_packet` 双模式兼容

### 4.1 候选接口定义（`A01.ModelAdapterBoundary`）
- **基线兼容签名**：
  ```python
  class ModelAdapter(abc.ABC):
      adapter_layer: str
      model_id: str
      supports_context_packet: bool = False  # 候选能力声明，旧适配器默认 False

      @abc.abstractmethod
      def decide(
          self,
          task: TaskSpec,
          observations: list[dict[str, Any]],
          step_index: int,
          budget_controller: TaskBudgetController | None = None,
          *,
          context_packet: dict[str, Any] | None = None,
      ) -> ModelDecision: ...
  ```
- **A01 必要字段兼容边界（T02 收敛规则）**：
  1. **`ModelAdapter.decide` 与 `context_packet` 兼容**：未声明 `supports_context_packet = True` 的旧适配器严格沿用四参 `decide(task, observations, step_index, budget_controller=budget)`（确保 R4 确定性基线 100% 兼容）；启用 `supports_context_packet = True` 且挂载 `A04.ContextManagerContract` 时传入版本化 `context_packet`（`omega.context_packet/v1-candidate`，含 `to_legacy_observations()` 回退），`data_plane` 一律按 `UNTRUSTED_TOOL_DATA`（`executable_as_instruction=false`）隔离。
  2. **序列化与字节预算硬上限（保留 R4 32,000 字节约束）**：单步序列化载荷硬上限固定为 `effective_hard_cap_bytes = min(32768, budget.max_input_bytes)`。R4 `experiments/P02-01/runner/budget.py` 中 `ModelPricing.max_input_bytes` 默认值为 `32,000` 字节（模型档位 `24,000..64,000`），因此在默认配置下 `effective_hard_cap_bytes == 32,000`，确保更严的 A02 字节预算始终生效，绝不降低安全与序列化约束。
  3. **`RETRIEVE_EVIDENCE` 动作与权限边界**：仅作为受 `supports_context_packet=True` + 已挂载 `A04.ContextManagerContract` 双重门控的候选元动作开放，严格限定 R0 同任务只读 `TaskEvidenceStore` 脱敏切片，消耗 `steps_used` 与 L2 预算并受 `effective_hard_cap_bytes` 限制；未授权或未挂载时 fail-closed 拒绝；非 `M_reg` 轨迹事件规范由 A05 在 `IC01-CF-07` 中收敛。
  4. **`ToolOutcome` 与公共类型兼容**：R4 `experiments/P02-01/runner/contracts.py` 10 项公共类型与 `ToolOutcome`（11 项字段、5 种状态）在 P04 保持冻结；A04 扩展字段（`task_id`、`canonical_args_sha256`、`mutation_class`、`evidence_id`、`cache_hit`）在边界层通过 `StructuredToolResultEnvelope` 按 `call_id` 1-to-1 封装，只读缓存命中严禁伪造外部 `ToolOutcome`。
- **双轨上游演进占位（`D005`/`D009`/`D012`）**：
  - `LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY`：仅用于框架与安全机制验证，不代表真实模型智能。
  - `LAYER_2_EXTERNAL_HTTP_MODEL`：开发期外部模型对照轨道，当前保持 `BLOCKED`（无隔离凭证与显式付费授权，`cost_usd == 0.0`）。
  - `P03.OmegaEngineBoundary` / `P03.OmegaHComputeBoundary`（不计入 18 项内部接口，版本状态显式标记 `BLOCKED`）：真实 `PROJECT Ω` 智能引擎与 `PROJECT Ω-H` 计算后端保持 **`UNKNOWN / BLOCKED / GATED BY P03`**，严禁伪造 SemVer 或硬件 API。

---

## 5. 唯一权威候选接口注册表、版本规则与依赖声明规范（`A01.InterfaceCompatibilityRules`）

### 5.1 唯一权威 18 项规范接口注册表（直接继承 `CANONICAL_INTERFACE_ID_MAP.json`）
规范命名标准：`<WINDOW_ID>.<CanonicalDomainName>`（无版本后缀；版本号仅存放于提供方 `CONTRACT.json::version`）。所有外部映射表与后续 A02–A05 整改清单均从 `CONTRACT.json::A01.InterfaceCompatibilityRules.inputs.registry_entries` 自动导出，禁止建立重复权威数据源。

| 序号 | 规范接口 ID（唯一、无版本后缀） | 唯一责任窗口 | 实际声明版本 | 旧 ID 迁移映射 | 已核验 `d45f8e6` 历史依据 | 现状 |
|---|---|---|---|---|---|---|
| 1 | `A01.PublicTypesRegistry` | **A01** | `1.0.0-candidate` | `A01.PUBLIC_TYPES.v1`, `A01.PublicTypesRegistry.v1`, `PublicTypesRegistry` | `experiments/P02-01/runner/contracts.py` | A01 定义 |
| 2 | `A01.AgentRuntime` | **A01** | `1.0.0-candidate` | `A01.AGENT_RUNTIME.v1`, `AgentRuntime` | `experiments/P02-01/runner/runtime.py` | A01 定义 |
| 3 | `A01.ModelAdapterBoundary` | **A01** | `1.0.0-candidate` | `A01.MODEL_ADAPTER.v1`, `ModelAdapterBoundary` | `experiments/P02-01/runner/model_adapter.py` | A01 定义 |
| 4 | `A01.InterfaceCompatibilityRules` | **A01** | `1.0.0-candidate` | `A01.INTERFACE_REGISTRY.v1`, `InterfaceCompatibilityRules` | `experiments/P02-01/runner/contracts.py` | A01 定义（本注册表） |
| 5 | `A02.SecurityPolicy` | **A02** | `1.0.0-candidate` | `A02.SecurityPolicy.v1`, `A02.SECURITY_POLICY.v1`, `SecurityPolicy` | `runner/tool_gateway.py` + `FINAL_SECURITY_REPORT.md`（94/94 PASS） | 仅登记，A02 拥有 |
| 6 | `A02.SandboxIsolationContract` | **A02** | `1.0.0-candidate` | `A02.SandboxIsolation.v1`, `A02.SANDBOX_ISOLATION.v1`, `SandboxIsolationContract` | `experiments/P02-01/runner/sandbox.py` + `CLOSURE_MATRIX.md` | 仅登记，A02 拥有 |
| 7 | `A02.ApprovalAuthorityContract` | **A02** | `1.0.0-candidate` | `A02.ApprovalAuthority.v1`, `A02.APPROVAL_AUTHORITY.v1`, `ApprovalAuthorityContract` | `experiments/P02-01/runner/approval.py` | 仅登记，A02 拥有 |
| 8 | `A02.BudgetControllerContract` | **A02** | `1.0.0-candidate` | `A02.BudgetController.v1`, `A02.BUDGET_CONTROLLER.v1`, `BudgetControllerContract` | `experiments/P02-01/runner/budget.py`（`max_input_bytes=32000`） | 仅登记，A02 拥有 |
| 9 | `A02.ConfinedPathGuardContract` | **A02** | `1.0.0-candidate` | `A02.ConfinedPathGuard.v1`, `ConfinedPathGuardContract` | `experiments/P02-01/runner/path_guard.py` | **补齐登记**，A02 拥有 |
| 10 | `A03.PlannerContract` | **A03** | `0.1.0-p04-candidate` | `PlannerContract`, `A03.PLANNER.v1` | `experiments/P02-PREP-A03/planner/` | 仅登记；历史 `22/39 FAIL` |
| 11 | `A03.ReplannerContract` | **A03** | `0.1.0-p04-candidate` | `ReplannerContract`, `A03.REPLANNER.v1` | `experiments/P02-PREP-A03/planner/` | 仅登记，A03 拥有 |
| 12 | `A03.BoundedSelfCorrectionContract` | **A03** | `0.1.0-p04-candidate` | `BoundedSelfCorrectionContract`, `A03.BOUNDED_SELF_CORRECTION.v1` | `experiments/P02-PREP-A03/planner/mechanisms.py` | 仅登记，A03 拥有 |
| 13 | `A04.ToolGatewayContract` | **A04** | `1.0.0-candidate` | `ToolGatewayContract`, `A04.TOOL_GATEWAY.v1` | `experiments/P02-01/runner/tool_gateway.py` | 仅登记，A04 拥有 |
| 14 | `A04.ContextManagerContract` | **A04** | `1.0.0-candidate` | `ContextManagerContract`, `A04.CONTEXT_MANAGER.v1` | `experiments/P02-PREP-A04/context_lab/` | 仅登记；`CANDIDATE` |
| 15 | `A04.StateStoreWALContract` | **A04** | `1.0.0-candidate` | `StateStoreWALContract`, `A04.STATE_STORE_WAL.v1`, `A04.StateStoreWALContract.v1` | `experiments/P02-01/runner/state_store.py` | 仅登记，A04 拥有 |
| 16 | `A05.EvaluatorContract` | **A05** | `0.4.0-candidate` | `A05.EVALUATOR.v1`, `EvaluatorContract` | `experiments/P02-01/runner/evaluator.py` | 仅登记，A05 拥有 |
| 17 | `A05.IndependentAuditContract` | **A05** | `0.4.0-candidate` | `A05.INDEPENDENT_AUDIT.v1`, `IndependentAuditContract` | `experiments/P02-01/runner/tecr_verifier.py` + `experiments/P02-PREP-A05/verifier/` | 仅登记，A05 拥有 |
| 18 | `A05.CrossWindowContractTests` | **A05** | `0.4.0-candidate` | `A05.CONTRACT_TESTS.v1`, `CrossWindowContractTests` | `research/P02-IC01-A05/` | 仅登记，A05 拥有 |

- **独立上游门禁占位（不计入上述 18 项，显式标记 `BLOCKED`，严禁伪造 SemVer）**：
  - `P03.OmegaEngineBoundary`（旧别名 `P03.OMEGA_ENGINE.v0`，`P03_UPSTREAM`，`BLOCKED / D012`）
  - `P03.OmegaHComputeBoundary`（旧别名 `P03.OMEGA_H_COMPUTE.v0`，`P03_UPSTREAM`，`BLOCKED / D012`）

### 5.2 机器可解析版本规则与依赖声明规范（T02 / T03）
1. **严格 SemVer 2.0.0 版本匹配规则**：
   - 当前候选收敛阶段优先使用**精确版本匹配**（以固定提供方实际声明版本为准）：A01/A02/A04 为 `==1.0.0-candidate`，A03 为 `==0.1.0-p04-candidate`，A05 为 `==0.4.0-candidate`，P03 上游使用显式状态 `BLOCKED`。
   - 预发布数字标识严格按 SemVer 2.0.0 §11.4.1 执行数值比较（无前导零，`alpha.10 > alpha.2`）；严禁空约束、前导/尾随/连续逗号（如 `,`、`>=1.0.0-candidate,,<=1.0.0-candidate`）、自然语言注释混入 `version_requirement`、虚升版本号或无条件放宽约束。
   - **语义声明**：精确版本匹配通过**不等于**字段语义兼容或运行态验收通过；所有未闭环字段与运行门禁（`IC01-CF-05`–`IC01-CF-08`、`IC01-HIST-01`/`02`、`IC01-UP-01`/`02`）继续保留 `OPEN / BLOCKED`。
2. **`dependencies[]` 与 `outbound_constraints[]` 分离及动态初始化 DAG**：
   - `dependencies[]` 仅存放**消费方拉取依赖**（`consumer_window == 本窗口`），`outbound_constraints[]` 仅存放**提供方约束**（`provider_window == 本窗口`）；两者均须使用单一原子规范 ID（严禁 `+` 复合引用）并接受同等严格校验，确保迁移前后约束语义零丢失（A02/A04 的具体迁移由其责任窗口在下一阶段执行）。
   - 每条关系显式声明 `consumer_interface_id` 与 `relation_type` 四分类：`INITIALIZATION`（初始化构造依赖）、`RUNTIME_CALL`（运行期调用）、`FEEDBACK_LOOP`（重规划/自纠错/证据检索反馈回路）、`OFFLINE_VERIFICATION`（离线上报/审计/契约验证）。
   - **动态 DAG 校验规则**：校验器必须直接从真实 JSON 声明的 `INITIALIZATION` 边动态构造初始化 DAG 并拒绝环路，严禁使用硬编码拓扑替代检查；在 A02–A05 尚未补齐 `relation_type` 与 `consumer_interface_id` 声明前，跨五窗口全局动态初始化 DAG 如实标记 `OPEN`，不编造缺失边。
3. **冲突登记而非擅改原则**：若任一消费窗口发现公共契约存在缺口或冲突，必须写入本窗口 `DEPENDENCIES.json` 的 `unresolved_conflicts` 提交中央仲裁，**严禁单窗口私自修改 `experiments/P02-01/runner/contracts.py` 或覆写他窗拥有接口**。
