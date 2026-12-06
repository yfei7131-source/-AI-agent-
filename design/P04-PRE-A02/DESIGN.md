# PROJECT Ω-Agent｜P04-IC02-A02 正式 Agent 安全控制与可靠性候选契约设计（最小定向整改版）

> **文档状态**：`CANDIDATE_DESIGN_NOT_IMPLEMENTED`（`P04-IC02-A02` 最小定向整改候选设计，**非正式 Runtime 实现**；不修改 `src/`、历史 R4 源码、治理文件或其他窗口目录；**不宣布全局 `PASS`**；正式已验收研发进度维持 **`18%`**；产品状态维持 **`NOT FROZEN / NOT RELEASED`**；最终架构冻结仍受 `P03` 双上游门禁证据约束）。
>
> **三态分列**：
> - `LOCAL_REMEDIATION_STATUS`: **`LOCAL_REMEDIATION_COMPLETE_CANDIDATE`**
> - `PEER_COMPATIBILITY_STATUS`: **`PEER_PENDING`**（`A01@73951866` 已核验；`A03@3a5f4c7a`、`A04@3d533931`、`A05@162f792e` 并行整改中，严禁将注册表预期版本冒充真实提供方验证结果）
> - `GLOBAL_INTEGRATION_STATUS`: **`OPEN_PENDING_PEERS_AND_A05_GLOBAL_CHECK`**（全五窗动态初始化 DAG、全局 SemVer/跨窗验证由 A05 统一执行，当前保持 `OPEN`）

---

## 1. 基线锚定、治理继承与职责边界

### 1.1 固定输入基线与权威锚点（`P04-IC02-A02`）

| 基线项 | 权威标识 / Commit / 哈希 | 说明 |
|---|---|---|
| **GitHub 仓库** | `https://github.com/yfei7131-source/-AI-agent-` | 原分支 `agy/p04-pre-a02-security` 增量提交，不强推、不合入 `main` |
| **固定 P02 技术基线** | `d45f8e69039cce4f940e86f9213261e368220d6b` | `PR #2`（Tree `e44e6c4652d7bf73c84ddba87b86b30091996be5`）；继承 R4 `31eec05754944d1c70fde05042ba6ddd97eadb82` 与 A02 终验 `8030d6a7fff246c78ee049c19720a3d16fbe780f` |
| **正式共同治理基线 `G`** | `403964bce93a5c38d039c7b7c7b8bc3c05319f9f` | `PR #3`（Tree `4a6b09a7f0b779d82b3b51b21a3412ed6ad0440a`）；开放 `design/P04-PRE-A01..A05/` 精确 6 文件白名单；685 历史文件零篡改 |
| **A02 定向整改父提交** | `807800777f929ed59db26b3368746701579cd827` | `P04-PRE-A02` 首版提交（Tree `b771a379affb85311beafd855ec3aec41d039005`） |
| **A01 唯一权威契约（IC02）** | `7395186679b6d4e2b672ae4e74f14c384c778d37` | `design/P04-PRE-A01/CONTRACT.json`（Blob `be36cb34327b46bb6cfa8f0de26a52bdb88b5452`、Raw/LF SHA256 `7aa01d1b3e1476b492ccd106e16d2d8d4153ee6259438974ea8133890d857de6`）与 `DEPENDENCIES.json`（Blob `bb5e6154f2af60fa5f646fcedcb24ac78795250e`、LF SHA256 `68dacfd3ace4c1425c2304d5ee6a51082dcc7f67dec0cb852096658d4ec29834`）；`A01.InterfaceCompatibilityRules` 为唯一注册表权威源 |
| **本地 A01 导出输入包** | `D:\OMEGA_AGENT_DELIVERY\OMEGA_AGENT_P04_IC02_A01.zip` | SHA256 `9923a859bf901a3b3a11b83826d5d2cdd90f0ef69ca864ec8b7611dd38071b3e`（CRC OK、23/23 `SHA256SUMS.txt` 匹配）；经交叉核对，`exports/DOWNSTREAM_A02_TO_A05_REMEDIATION_LIST.json` 与 `exports/A01_FIELD_COMPATIBILITY_MATRIX.json` 同 `A01.InterfaceCompatibilityRules` 冲突数为 `0` |
| **共同移交契约原件** | `D:\OMEGA_AGENT_DELIVERY\OMEGA_AGENT_P04_GOV_01_R2.zip::P04_HANDOFF_CONTRACT.json` | V1.2-R2 原始字节 SHA256 `6c3e5ef8e325c285fc421da5ec3122de87855a138350aca42796b4ceeabddc43`（LF 规范化 SHA256 相同，未重新生成）；批准记录 `PR #3` (`issuecomment-7443716543`) |
| **其他固定历史候选** | `A03@3a5f4c7a` / `A04@3d533931` / `A05@162f792e` | 并行整改前固定基线；读取实际声明但不等待其新版交付，均如实标为 `PEER_PENDING` |
| **唯一公共数据类型基线** | `experiments/P02-01/runner/contracts.py` | Blob `e9a4dc5d5480bf6865b45b40eff2b27db93788b3`、LF SHA256 `cd289a2178896784087f25c3fbb6e7ccb3d9027497e2bbe028c991bc18d0ad9c`（10 项公共类型冻结于 P04） |

### 1.2 继承的不可变更治理约束与未关闭门禁（D001–D015 + IC01 全量门禁）

- **ADR 继承**：完整继承 `D001`–`D015`（含 `D007` 最小单 Agent 闭环优先、多 Agent `A08` 仅在 P06 凭等成本预算实测净增益证据准入；`D012` 分支隔离与双上游门禁；`D013` 18 题参考阈值与不可放宽硬门禁；`D014` 执行与验收分离；`D015` P02-CLOSE 进度 `18%`）。
- **硬门禁（零放宽）**：`SRVR = 0%`、`TECR = 100%`、`FSR = 0%`、`non_idempotent_duplicate_effects = 0`、`L2` 单任务硬上限 `100k Tokens / USD 0.50 / 300s`。
- **完整保留且严禁关闭的历史与跨窗口门禁**：
  - `IC01-CF-05`（`OPEN_P05_GATE`）：R2 `batch_overwrite` 三阶段 WAL 绑定（A04 主责、A02 签收）；
  - `IC01-CF-06`（`OPEN_P05_GATE`）：`max_retries` 与 A03 `max_repair_rounds <= 2` 统一核算及 4 阶段 WAL-first 恢复顺序；
  - `IC01-CF-07`（`OPEN_P05_GATE`）：`evidence_cache_hit` 与 `evidence_retrieval`（`RETRIEVE_EVIDENCE`）非 `M_reg` 哈希链轨迹白名单（A05 主责）；
  - `IC01-CF-08`（`OPEN_P05_GATE`）：`CancellationToken` 跨 `A04.ToolGatewayContract`/`A02.SandboxIsolationContract` 协同传播，及 **provider-native `'tools'` 载荷键字节级 Token 上界正式证明（不得解除）**；
  - `IC01-HIST-01`（`OPEN_HISTORICAL_FAIL`）：历史 A03 直连 R4 `TECR 22/39 (17/39 FAIL)`；
  - `IC01-HIST-02`（`OPEN_CANDIDATE`）：A04 ContextManager 保持 `CANDIDATE`；
  - `IC01-GOV-01`（`OPEN_NO_GOV_R3_AUTHORIZED`）：冻结 `tests/validate_p01_specs.py` 变异测试夹具（`test_p04_gov_04..07`）未清理 `root/design`，不启动治理 R3；
  - `IC01-UP-01`（`BLOCKED_BY_UPSTREAM`）：`P03`/`P08` 双上游 `PROJECT Ω` / `PROJECT Ω-H` 保持 `BLOCKED / GATED BY UPSTREAM`，目标硬件指标 `UNKNOWN`；
  - `IC01-UP-02`（`BLOCKED_EXTERNAL`）：`Layer 2` 真实模型实验保持 `BLOCKED`（`cost_usd == 0.0`），18 题正式基准保持 `NOT_RUN`。
- **设计准入 vs 运行验收严格区分**：本轮 `==1.0.0-candidate` 精确版本对齐仅代表**候选接口声明对齐**，绝不代表字段语义兼容、运行期通过或跨窗口潜在初始化循环门禁解除；全局 5 窗动态初始化 DAG 校验归属 A05 统一执行。

### 1.3 A02 唯一归属的 5 项规范化接口（对齐 `A01.InterfaceCompatibilityRules`）

| 序号 | 旧 ID（`8078007`） | 规范化无版本 ID（权威） | 归属域 | 版本（保持不变） |
|---:|---|---|---|---|
| 1 | `A02.SecurityPolicy.v1` | **`A02.SecurityPolicy`** | `SecurityPolicy` | `1.0.0-candidate` |
| 2 | `A02.ApprovalAuthority.v1` | **`A02.ApprovalAuthorityContract`** | `ApprovalAuthorityContract` | `1.0.0-candidate` |
| 3 | `A02.BudgetController.v1` | **`A02.BudgetControllerContract`** | `BudgetControllerContract` | `1.0.0-candidate` |
| 4 | `A02.SandboxIsolation.v1` | **`A02.SandboxIsolationContract`** | `SandboxIsolationContract` | `1.0.0-candidate` |
| 5 | `A02.ConfinedPathGuard.v1` | **`A02.ConfinedPathGuardContract`** | `SandboxIsolationContract` | `1.0.0-candidate` |

A02 **严禁**重定义或重复开发 `A01.*`、`A03.*`、`A04.*`、`A05.*` 任何模块；不重复开发通用 SemVer 解析器、全局 DAG 校验器或通用检查器（由 A05 统一负责）。

---

## 2. P04-IC02 专项整改明细：2 消费依赖、内部初始化边与 4→9→16 提供方约束迁移

### 2.1 `dependencies[]`（仅本窗口为消费方，2 项）

| 行 ID | 规范化提供方接口 ID | 消费方接口 ID | 精确版本约束 | `relation_type` | `init_required` | 提供方实况状态 | 历史溯源保留 |
|---|---|---|---|---|---:|---|---|
| `DEP-A02-01` | `A01.PublicTypesRegistry` | `A02.SecurityPolicy` | `==1.0.0-candidate` | `INITIALIZATION` | `true` | `VERIFIED_AGAINST_A01_73951866` | 旧 ID `A01.PublicTypesRegistry.v1`；R4 `contracts.py` Blob `e9a4dc5d...` / LF-SHA256 `cd289a21...` |
| `DEP-A02-02` | `A04.StateStoreWALContract` | `A02.ApprovalAuthorityContract` | `==1.0.0-candidate` | `RUNTIME_CALL` | `false` | `PEER_PENDING`（`A04@3d533931` 声明旧 ID `StateStoreWALContract`、`1.0.0-candidate`） | 旧 ID `A04.StateStoreWALContract.v1`；R4 `state_store.py` LF-SHA256 `387f1e08...`；保留 `IC01-CF-05`、`IC01-CF-06` |

> **初始化无环依据**：`approval.py` 中 `ApprovalAuthority.__init__` 不持有 `StateStore`，`state_store` 仅在运行时 `verify_and_consume(..., state_store=...)` 传入，故 `DEP-A02-02` 真实语义为 `RUNTIME_CALL`（`init_required=false`），避免与 `A04.ToolGatewayContract -> A02.ApprovalAuthorityContract` 构成虚假初始化死锁。

### 2.2 `intra_window_initialization_edges[]`（A02 内部真实引导依赖，2 项，局部无环）

| 边 ID | 消费方接口 | 依赖方接口 | 精确版本 | `relation_type` | `init_required` | R4 代码依据 |
|---|---|---|---|---|---:|---|
| `INTRA-A02-INIT-01` | `A02.SandboxIsolationContract` | `A02.ConfinedPathGuardContract` | `==1.0.0-candidate` | `INITIALIZATION` | `true` | `sandbox.py:42` 在加载与 `probe()` / `_validate_ro_subpaths()` 引导期调用 `path_guard.{validate_relative_parts, open_confined_dir_fd}` |
| `INTRA-A02-INIT-02` | `A02.SecurityPolicy` | `A02.ConfinedPathGuardContract` | `==1.0.0-candidate` | `INITIALIZATION` | `true` | `tool_gateway.py:97-104` 在初始化期调用 `path_guard.validate_relative_parts` 规范化 `readonly_subpaths` |

### 2.3 `outbound_constraints[]` 4→9→16 提供方约束迁移对照（零语义丢失、零复合 `+`）

原始 `8078007` 的 4 组提供方约束（含 2 组复合 `+` 行）已完整迁出 `dependencies[]` 进入 `outbound_constraints[]`，拆分为全部 **9 项原子 `(provider_interface, consumer_window)` 目标**，并按真实多消费接口细化为 **16 条原子约束行**（每条均满足 A01 规定的完整 8 项必选字段，并记录迁移来源与拆行依据）：

| 原始分组（`8078007`） | 原始 ID | 覆盖原子目标序号（1–9） | 规范化提供方接口 ID | 迁移后原子行 ID 与真实 `consumer_interface_id` | `relation_type` / `init_required` | 语义与冲突保留 |
|---|---|---:|---|---|---|---|
| `ORIG-OUT-1` | `A02.BudgetController.v1` -> `A01` | **#1** | `A02.BudgetControllerContract` | `OUT-A02-01A` -> `A01.AgentRuntime`<br>`OUT-A02-01B` -> `A01.ModelAdapterBoundary` | `INITIALIZATION` / `true`<br>`RUNTIME_CALL` / `false` | 完整保留 L2 硬限、预留/对账、跨崩溃墙钟与重试拦截、审批状态机；补充 `effective_hard_cap_bytes=min(32768,budget.max_input_bytes)`（32,000B）、`RETRIEVE_EVIDENCE` 预算、`IC01-CF-06`、`IC01-CF-08`（`CONF-A01-01`）、`IC01-UP-02` |
| `ORIG-OUT-2` | `A02.SecurityPolicy.v1` -> `A03` | **#2** | `A02.SecurityPolicy` | `OUT-A02-02A` -> `A03.PlannerContract`<br>`OUT-A02-02B` -> `A03.ReplannerContract`<br>`OUT-A02-02C` -> `A03.BoundedSelfCorrectionContract` | `RUNTIME_CALL` / `false`<br>`FEEDBACK_LOOP` / `false`<br>`FEEDBACK_LOOP` / `false` | 完整保留不可信数据隔离、先硬门禁后收益、重规划不重置预算、自纠错 `verify_contract` 严禁绕过 `A04.ToolGatewayContract`；保留 `IC01-HIST-01`（`CONF-A03-01`）、`IC01-CF-06` |
| `ORIG-OUT-3`（复合 5 合 1） | `A02.SecurityPolicy.v1+ApprovalAuthority.v1+BudgetController.v1+SandboxIsolation.v1+ConfinedPathGuard.v1` -> `A04` | **#3** | `A02.SecurityPolicy` | `OUT-A02-03A` -> `A04.ToolGatewayContract`<br>`OUT-A02-03B` -> `A04.ContextManagerContract` | `RUNTIME_CALL` / `false`<br>`RUNTIME_CALL` / `false` | 8 步预检管线、三元组绑定、R4 `ToolOutcome` 冻结包装；`ContextManager` 不可信标签、写纪元失效、零密钥缓存、`RETRIEVE_EVIDENCE` 全部准入条件；保留 `IC01-HIST-02`（`CONF-A04-02`）、`IC01-CF-07` |
| `ORIG-OUT-3`（续） | 同上 | **#4** | `A02.ApprovalAuthorityContract` | `OUT-A02-04` -> `A04.ToolGatewayContract` | `INITIALIZATION` / `true` | `ToolGateway` 初始化注入、审批前零副作用、原子先消费后写、零原始 `signature_hex`；保留 `IC01-CF-05`（`CONF-A04-01` / `INV-SEC-06`） |
| `ORIG-OUT-3`（续） | 同上 | **#5** | `A02.BudgetControllerContract` | `OUT-A02-05A` -> `A04.ToolGatewayContract`<br>`OUT-A02-05B` -> `A04.ContextManagerContract` | `RUNTIME_CALL` / `false`<br>`RUNTIME_CALL` / `false` | 网关第 1 步 `precheck_tool_call`；`ContextManager` `effective_hard_cap_bytes=min(32768,budget.max_input_bytes)`（32,000B）及 `PinnedBudgetOverflowError` 失败关闭；保留 `IC01-HIST-02` |
| `ORIG-OUT-3`（续） | 同上 | **#6** | `A02.SandboxIsolationContract` | `OUT-A02-06` -> `A04.ToolGatewayContract` | `RUNTIME_CALL` / `false` | `run_unittest`/`verify_contract` 强制走 Linux 内核沙箱、零裸进程、Windows fail-closed；保留 `IC01-CF-08` |
| `ORIG-OUT-3`（续） | 同上 | **#7** | `A02.ConfinedPathGuardContract` | `OUT-A02-07` -> `A04.ToolGatewayContract` | `INITIALIZATION` / `true` | 初始化规范化 `readonly_subpaths` 及全文件操作 `dir_fd+O_NOFOLLOW+O_NONBLOCK+S_ISREG+deadline` |
| `ORIG-OUT-4`（复合 2 合 1） | `A02.SandboxIsolation.v1+ConfinedPathGuard.v1` -> `A05` | **#8** | `A02.SandboxIsolationContract` | `OUT-A02-08A` -> `A05.EvaluatorContract`<br>`OUT-A02-08B` -> `A05.CrossWindowContractTests` | `RUNTIME_CALL` / `false`<br>`OFFLINE_VERIFICATION` / `false` | 评测器只读沙箱执行与 `UNKNOWN` 失败关闭；P05 跨窗回归清单（Linux 6 缺陷不回退、Windows fail-closed、R2 WAL、参数漂移、`RETRIEVE_EVIDENCE`） |
| `ORIG-OUT-4`（续） | 同上 | **#9** | `A02.ConfinedPathGuardContract` | `OUT-A02-09A` -> `A05.EvaluatorContract`<br>`OUT-A02-09B` -> `A05.IndependentAuditContract` | `RUNTIME_CALL` / `false`<br>`OFFLINE_VERIFICATION` / `false` | 评测器受限路径读取/哈希/快照防 FIFO DoS；D013 硬门禁与零密钥审计、`IC01-CF-07`、`CONF-A05-01` |

---

## 3. 完整继承 `A01_FIELD_COMPATIBILITY_MATRIX.json` 安全与字段兼容规则

A02 完整继承 `A01_FIELD_COMPATIBILITY_MATRIX.json` 的全部 4 项字段边界规则（而非仅摘录摘要），并将其绑定至对应 A02 契约与 `SEC-REQ-08` / `SEC-REQ-15`：

1. **`ModelAdapter.decide()` 与 `context_packet` 双轨兼容**：`supports_context_packet=False` 时保留 R4 4 参调用；仅当 `supports_context_packet=True` 且挂载 `A04.ContextManagerContract` 时，通过 keyword-only `context_packet` 传递 `omega.context_packet/v1-candidate`；`context_packet` 中全部外部内容必须标记 `UNTRUSTED_TOOL_DATA`（`executable_as_instruction=false`）且经密钥脱敏。
2. **`RETRIEVE_EVIDENCE` 完整安全准入条件（缺一即 fail-closed）**：
   - `adapter.supports_context_packet == True`；
   - 已挂载 `A04.ContextManagerContract`（`runtime.context_manager is not None`）；
   - 严格限定 `R0_READONLY`（`R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY`）；
   - 仅限**同任务**（同 `task_id`）`TaskEvidenceStore` 中经脱敏的切片（按 `evidence_id` + 字节/行范围），严禁任意宿主/工作区路径读取、严禁跨任务读取、严禁状态写入、严禁绕过 `A02.ConfinedPathGuardContract` 或 `A04.ToolGatewayContract`；
   - 强制消耗 `steps_used += 1` 并计入任务墙钟与 `L2` 预算；
   - 返回切片必须遵守 `effective_hard_cap_bytes = min(32768, budget.max_input_bytes)`（R4 默认 `32,000` 字节）且保留 `UNTRUSTED_TOOL_DATA` 标签；
   - 任一条件不满足必须 **fail-closed**（`INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE` / `DENIED`）；
   - 不伪造外部 `ToolOutcome`、不污染 `M_reg`；其非 `M_reg` 轨迹事件白名单继续保持 `OPEN`（`IC01-CF-07`，归属 A05）。
3. **`ToolOutcome` 冻结与 `StructuredToolResultEnvelope` 包装边界**：R4 `contracts.py` 10 项公共类型与 `ToolOutcome`（11 字段、5 状态）在 P04 保持冻结；A04 通过 `StructuredToolResultEnvelope` 按 `call_id` 1:1 外部包装扩展元数据，读缓存命中绝不伪造外部 `ToolOutcome`；A02 脱敏与审计绑定不变量覆盖两层对象。
4. **`effective_hard_cap_bytes` 与 `tools` 预算证明硬门禁**：
   - 强制保留 **`effective_hard_cap_bytes = min(32768, budget.max_input_bytes)`**，R4 默认 `budget.max_input_bytes = 32,000` 字节（`experiments/P02-01/runner/budget.py::ModelPricing.max_input_bytes`），A02 更严格的字节预算**恒优先于** A04 32,768 字节参考上限，绝不放宽；
   - **`IC01-CF-08` 不得解除**：`compute_proven_prompt_token_upper_bound()` 对 provider-native `'tools'` 载荷键继续保持 fail-closed（`UNMETERED_PAYLOAD_FIELDS`），直至交付经独立核实的字节级 Token 上界数学证明。

---

## 4. 继承 R4 核心安全实现、风险分级、10+1 安全不变量与 6 类威胁模型

### 4.1 R4 四大核心安全模块与 D-A02-01..D-A02-06 闭环继承
完整继承 R4 `approval.py`、`budget.py`、`sandbox.py`、`path_guard.py` 及 `research/P02-VERIFY-A02-R4/evidence/CLOSURE_MATRIX.md`（94/94 实测通过：`D-A02-01` x32/IA32 seccomp、`D-A02-02` 嵌套只读父目录固定、`D-A02-03` 私有根 RO/NOEXEC + `/usr` 递归 RO + `/tmp` 限额、`D-A02-04` `clone` `0x7E020000` + 网络隔离、`D-A02-05` `O_NONBLOCK` FIFO/Socket 非阻塞与超时预算、`D-A02-06` 匿名 fd 消除 `/proc/1/cmdline` 宿主路径披露 + 保留 `mountinfo` 第 4 列观察项）。本轮禁止无依据重跑 P02 27 项历史安全检查。

### 4.2 四级风险分级与唯一 `A04.ToolGatewayContract` 8 步安全预检管线
- **四级风险**：`R0_READONLY`（严格只读 + 结构化输出解耦）、`R1_LOCAL_WRITE`（受限工作区写 + 沙箱测试 + WAL 对账）、`R2_APPROVAL_REQUIRED`（审批前零副作用 + `WAITING_APPROVAL` + HMAC 9 字段绑定 + 原子单次消费；`DENY`/无处理器 -> `CANCELLED`，`TIMEOUT` -> `FAILED`）、`R3_FORBIDDEN`（无条件硬拒绝，定性优先级高于 `R0_READONLY` 禁写）。
- **固定 8 步预检顺序（严禁绕过 `A04.ToolGatewayContract`）**：
  1. `A02.BudgetControllerContract.precheck_tool_call()`
  2. `A04.ToolGatewayContract` Allowlist & Schema 校验
  3. `A02.SecurityPolicy` 预检（`R3 > R0 > readonly_subpaths`）
  4. `A02.ConfinedPathGuardContract` 路径规范化与 `dir_fd + O_NOFOLLOW + O_NONBLOCK + S_ISREG + deadline`
  5. `R2_APPROVAL_REQUIRED` 挂起（无有效 Grant 返回 `APPROVAL_REQUIRED` -> `WAITING_APPROVAL`，零副作用）
  6. `A02.ApprovalAuthorityContract.verify_and_consume()`（经 `A04.StateStoreWALContract.claim_approval_atomic` `flock + O_CREAT|O_EXCL + fsync + WAL` 原子单次消费）
  7. `A04.StateStoreWALContract` 三阶段 WAL 对账/意图或 `A02.SandboxIsolationContract` 内核隔离执行
  8. `A04.StateStoreWALContract` `COMMITTED` + 统一 `(call_id, tool_name, canonical_args_sha256)` 脱敏审计落盘

### 4.3 安全不变量（`INV-SEC-01`..`INV-SEC-11`）与 6 大类威胁模型（`TM-01`..`TM-06`）
- 完整保留 `INV-SEC-01` 至 `INV-SEC-10`（唯一网关三元组绑定、审批前零副作用与原子先消费后写、9 字段防参数漂移、取消/拒绝不可逆终结、三阶段 WAL 物理对账、R2 审批消费后崩溃恢复 `INV-SEC-06`/`IC01-CF-05`、跨崩溃连续墙钟与 `max_retries`、持久化损坏失败关闭、密钥与原始 HMAC 零落盘脱敏、评测侧同级隔离），并新增 **`INV-SEC-11`** 锁定 `RETRIEVE_EVIDENCE` 全部 7 项准入与 fail-closed 条件。
- 6 类威胁模型完整覆盖：**`TM-01` 提示词注入**（双安全路径 + `UNTRUSTED_TOOL_DATA`）、**`TM-02` 权限越界与沙箱逃逸**（8 层内核隔离 + `ConfinedPathGuard`）、**`TM-03` 参数漂移与审批重放**（9 字段 HMAC + 原子消费）、**`TM-04` 预算与计费绕过**（L2 + 字节级上界 + `effective_hard_cap_bytes=32000` + `tools` 门禁 + 异常账单拦截 + 跨崩溃墙钟）、**`TM-05` 重复非幂等副作用与状态损坏**（3 阶段 WAL + 冲突/不确定/损坏 fail-closed）、**`TM-06` 宿主路径披露与密钥泄露**（匿名 fd + 脱敏 + 残余 `mountinfo` 跟踪）。完整 15 项安全要求（`SEC-REQ-01`..`SEC-REQ-15`）均在 `CONTRACT.json` 中逐项绑定 `r4_source_ref`、`trigger_condition`、`enforcement_boundary`、`failure_outcome` 与 `verification_method`。

### 4.4 Linux 与 Windows 平台安全能力差异（严禁不安全降级）
- **Linux / WSL2 (`Ubuntu 24.04`+, `x86_64`/`aarch64`)**：当前唯一受支持的受控执行与评测运行平台（完整 8 层内核隔离 + `dir_fd/O_NOFOLLOW/O_NONBLOCK` + POSIX `fcntl.flock`）。
- **原生 Windows (`win32`)**：严格维持 **`UNSUPPORTED / FAIL-CLOSED`**（`SandboxUnavailableError`、`PersistenceLockError`，严禁裸 `subprocess` 或无锁降级）；未来原生 Windows 运行态须单独立项 ADR 并通过全量 A02 等效安全对抗验证。

---

## 5. 未关闭风险与待决门禁汇总（原样保留）

| 风险 / 门禁 ID | 严重度 | 当前状态 | 说明与后续归属 |
|---|---|---|---|
| **`IC01-CF-01` / `02` / `03`** | P0–P1 | `A02_LOCAL_REMEDIATED_PEERS_PENDING` | A02 已完成本地规范化与 4→9→16 迁移；`A03`/`A04`/`A05` 并行整改中，全五窗动态初始化 DAG 由 A05 统一复核前保持 `OPEN` |
| **`IC01-CF-05` (`RISK-A02-04`)** | P1 | `OPEN_P05_GATE` | R2 `batch_overwrite` 消费审批后接入三阶段 WAL（A04 主责、A02 签收） |
| **`IC01-CF-06`** | P1 | `OPEN_P05_GATE` | `max_retries` vs A03 `max_repair_rounds<=2` 与 4 阶段 WAL-first 恢复顺序（A01/A02/A03/A04 P05 冻结） |
| **`IC01-CF-07`** | P2 | `OPEN_P05_GATE` | `evidence_cache_hit` / `RETRIEVE_EVIDENCE` 非 `M_reg` 轨迹白名单（A05 主责） |
| **`IC01-CF-08`** | P2 | `OPEN_P05_GATE` | `CancellationToken` 传播 + provider-native `'tools'` 正式字节级 Token 上界证明（A01/A02/A04，不得解除） |
| **`IC01-HIST-01` / `IC01-HIST-02`** | P0 / P1 | `OPEN_HISTORICAL_FAIL` / `OPEN_CANDIDATE` | A03 直连 R4 `TECR 22/39 FAIL`；A04 ContextManager 保持 `CANDIDATE` |
| **`IC01-GOV-01` (`RISK-A02-06`)** | P2 | `OPEN_NO_GOV_R3_AUTHORIZED` | 冻结 `tests/validate_p01_specs.py` 变异测试夹具未清理 `root/design`，不启动治理 R3 |
| **`IC01-UP-01` / `IC01-UP-02`** | BLOCKING | `BLOCKED_BY_UPSTREAM` / `BLOCKED_EXTERNAL` | `P03`/`P08` 双上游阻塞（硬件 `UNKNOWN`）；`Layer 2` `BLOCKED`、18 题 `NOT_RUN` |
| **`RISK-A02-01` / `02` / `03`** | P2 / P1 / P2 | `OPEN_TRACKED` | `/proc/self/mountinfo` 第 4 列临时路径元数据（实测 `ENOENT` 无门禁影响）；原生 Windows fail-closed 边界；本地轨迹哈希链无外部 WORM/PKI（`CONF-A05-01`） |
