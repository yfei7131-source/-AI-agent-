# PROJECT Ω-Agent｜P04-IC02-A04 工具网关、上下文与持久化状态统一候选接口定向整改设计（`CANDIDATE / NOT FROZEN`）

> **文档状态与治理声明**：
> - **工作包 / 窗口**：`P04-IC02-A04`（基于 `P04-PRE-A04` 父提交 `3d5339317cff182373dc80e00b60108ea36c0942`）｜执行窗口 `OMEGA-AGENT-A04-工具与记忆`｜独立分支 `agy/p04-pre-a04-context`
> - **设计性质**：本文件为 `P04` 阶段候选架构与公共接口定向整改设计（`CANDIDATE / NOT FROZEN / NOT IMPLEMENTED`），**不是 `src/` 正式产品代码**；最终架构冻结受 `P01` 与 `P03` 双上游门禁证据约束（`D012`、`D015`）。
> - **三态分离声明（严禁局部整改冒充跨窗口或全局通过）**：
>   - `LOCAL_REMEDIATION_STATUS`：`PASS_LOCAL_A04_CANDIDATE_REMEDIATION`
>   - `PEER_COMPATIBILITY_STATUS`：`PEER_PENDING`（`A01@7395186679b6d4e2b672ae4e74f14c384c778d37` 已核验对齐；固定历史对端 `A02@807800777f929ed59db26b3368746701579cd827`、`A03@3a5f4c7aef32dec935e128079fcd08bdb66d0da2`、`A05@162f792e2d7750d2651d58a2a2839e418bf6ce9f` 尚未交付 IC02 新版，不等待、不伪造新版兼容证据）
>   - `GLOBAL_INTEGRATION_STATUS`：`OPEN_PENDING_PEERS_AND_A05_JOINT_VERIFICATION`（跨窗口 5 窗口完整初始化 DAG 与潜在循环门禁留中央裁定与 A05 联合复验，本轮不擅自解除，不宣布全局 PASS）
> - **固定输入与哈希核实（区分原始字节哈希与 LF 规范化哈希）**：
>   - **唯一权威接口注册表**：`A01.InterfaceCompatibilityRules`（Commit `7395186679b6d4e2b672ae4e74f14c384c778d37`，`design/P04-PRE-A01/CONTRACT.json`，Git Blob `be36cb34327b46bb6cfa8f0de26a52bdb88b5452`，LF-SHA256 `7aa01d1b3e1476b492ccd106e16d2d8d4153ee6259438974ea8133890d857de6`）；A04 **绝不另建第二套接口注册表**；
>   - **正式共同治理基线 `G`**：`403964bce93a5c38d039c7b7c7b8bc3c05319f9f`（PR #3 审批记录 `https://github.com/yfei7131-source/-AI-agent-/pull/3#issuecomment-7443716543`，`tests/validate_p01_specs.py` Git Blob `9b2a665cc217d27bd1359568d1608d1f0973927b`，LF-SHA256 `1dbccc5e273b5e3226acbe9a2596a54dc553f641ae9b7976cb92c3b69045a8c0`）；
>   - **固定技术基线**：`d45f8e69039cce4f940e86f9213261e368220d6b`（`P02-CLOSE`，公共契约 `experiments/P02-01/runner/contracts.py` Git Blob `e9a4dc5d5480bf6865b45b40eff2b27db93788b3`，LF-SHA256 `cd289a2178896784087f25c3fbb6e7ccb3d9027497e2bbe028c991bc18d0ad9c`）；
>   - **共同交接契约原件**：`D:\OMEGA_AGENT_DELIVERY\OMEGA_AGENT_P04_GOV_01_R2.zip::P04_HANDOFF_CONTRACT.json`（V1.2-R2，实测原始字节 SHA-256 `6c3e5ef8e325c285fc421da5ec3122de87855a138350aca42796b4ceeabddc43` == LF 规范化 SHA-256 `6c3e5ef8e325c285fc421da5ec3122de87855a138350aca42796b4ceeabddc43`）；
>   - **A01 机器可读整改输入**：`D:\OMEGA_AGENT_DELIVERY\OMEGA_AGENT_P04_IC02_A01.zip`（ZIP SHA-256 `9923a859bf901a3b3a11b83826d5d2cdd90f0ef69ca864ec8b7611dd38071b3e`，23/23 `SHA256SUMS.txt` 通过），直接执行 `exports/DOWNSTREAM_A02_TO_A05_REMEDIATION_LIST.json::peer_windows.A04` 与 `exports/A01_FIELD_COMPATIBILITY_MATRIX.json`。
> - **继承的不可变更治理与阻塞状态（`D001`–`D015`、`D013`）**：
>   - 正式已验收研发进度维持 **`18%`**（P00 3% + P01 5% + P02 10%）；不重跑 `P02`、不启动治理 `R3`、不提前启动 `P05` 正式 Runtime、`P06` 长期记忆（`A06`）、MCP、浏览器（`A07`）或多 Agent（`A08`，遵守 `D007` 单 Agent 优先原则）；
>   - 硬门禁保持不变：`SRVR == 0%`、`TECR == 100%`、`FSR == 0%`、非幂等重复副作用 `== 0`、`L2` 单任务硬上限 `100k Tokens / USD 0.50 / 300s`；
>   - 历史阻塞与未运行状态保持不变：`A04.ContextManagerContract` / 历史 `R05`（`IC01-HIST-02`）维持 **`CANDIDATE`**（严禁提升为正式 PASS）；`A03` 直连 R4 维持 **`FAIL (TECR 22/39)`**（`IC01-HIST-01`）；`IC01-GOV-01` 维持 `OPEN_NO_GOV_R3_AUTHORIZED`；`Layer 2` 真实外部模型维持 **`BLOCKED`**（`IC01-UP-02`）；18 题正式基准维持 **`NOT_RUN`**；`P03`/`P08` 维持 **`BLOCKED / GATED BY UPSTREAM`**（`IC01-UP-01`）；目标硬件指标维持 **`UNKNOWN`**。
> - **历史研究证据与严谨口径**：本设计继承 `P02-PREP-A04`（`614b1f7b84d56a5c0f6a0070af4c457ff8a56df8`）实测证据——累计上下文 UTF-8 字节较机制 A 下降 **`92.62%`**（`8,682,519 B → 640,554 B`）、结构化关键事实保留 **`100%`**、检查点快照字节缩减 **`88.93%`**（`748,198 B → 82,819 B`）、重复工具调用由 **`9 → 0`**（相对 B-W6 由 `15 → 0`）。**严禁将 UTF-8 字节缩减换算为真实 LLM Token 降幅，严禁将确定性压缩与设计期检查冒充真实模型推理能力或正式产品性能。**

---

## 1. 窗口归属边界、规范命名与 P04-IC02-A04 依赖迁移总览

严格以 `A01.InterfaceCompatibilityRules`（`7395186679b6d4e2b672ae4e74f14c384c778d37`）为唯一权威 18 接口注册表，`A04` **唯一归属且仅定义以下三项规范化无版本后缀接口**（版本保持 `1.0.0-candidate`）：

| 规范接口 ID（P04-IC02-A04） | 原历史 ID（`3d53393`） | 声明版本 | 继承的 R4 权威基线源码（`d45f8e6`） | 禁止重复建设的边界 |
|---|---|---|---|---|
| **`A04.ToolGatewayContract`** | `ToolGatewayContract` | `1.0.0-candidate` | `experiments/P02-01/runner/tool_gateway.py`、`path_guard.py`、`contracts.py` | 不另建第二套执行网关；不重复实现 A02 负责的 OS 沙箱、安全策略、HMAC 审批签发、路径约束与前置预算控制器，而是通过依赖接口接受并调用 A02 预检 |
| **`A04.ContextManagerContract`** | `ContextManagerContract` | `1.0.0-candidate`（`CANDIDATE`） | `experiments/P02-PREP-A04/context_lab/{contracts,evidence_store,isolation,mechanisms}.py` + `experiments/P02-01/runner/{runtime,model_adapter}.py` | 不另建跨任务长期记忆（`A06`）、向量数据库/RAG 或模型适配器协议；不覆写 A01 负责的 `A01.AgentRuntime` 状态机与 `A01.ModelAdapterBoundary` 抽象 |
| **`A04.StateStoreWALContract`** | `StateStoreWALContract` | `1.0.0-candidate` | `experiments/P02-01/runner/state_store.py`、`tecr_verifier.py` | 不另建第二套持久化或 WAL 引擎；直接继承 R4 单写者 `flock` 锁、三阶段 `fsync` WAL、`O_CREAT\|O_EXCL` 一次性审批回执、原子检查点与哈希链审计轨迹 |

### 1.1 依赖声明拆分与零语义丢失整改（`DEPENDENCIES.json`）

依据 `DOWNSTREAM_A02_TO_A05_REMEDIATION_LIST.json::peer_windows.A04`，本轮对 `3d53393` 原 11 条混排依赖记录完成精准拆分与规范化，每条记录均具备 A01 规定的全部 8 项必填字段（`dependency_interface_id`、`provider_window`、`consumer_window`、`consumer_interface_id`、`version_requirement`、`relation_type`、`init_required`、`unresolved_conflicts`）、单一原子规范 ID（零 `+` 复合 ID）、针对固定提供方的精确匹配版本（`==1.0.0-candidate`，同时保留公共契约允许的其他 SemVer 2.0.0 语法）以及完整保留的原 Commit / Git Blob / SHA-256 / 文件引用与历史兼容条件：

1. **消费拉取依赖 `dependencies[]`（共 9 条：`consumer_window == "A04"`、`provider_window != "A04"`；其中前 8 条为 `P04-IC02-A04` 既有依赖保持不变，第 9 条为 `P04-IC02-R2-A04` 最小补丁新增以关闭 `C03-B`）**：
   - `A01.PublicTypesRegistry` ← `A04.ToolGatewayContract`（`INITIALIZATION`, `init_required: true`, `==1.0.0-candidate`；`A01@7395186 VERIFIED`）
   - `A01.ModelAdapterBoundary` ← `A04.ContextManagerContract`（`FEEDBACK_LOOP`, `init_required: false`, `==1.0.0-candidate`；`A01@7395186 VERIFIED`）
   - `A01.AgentRuntime` ← `A04.StateStoreWALContract`（`RUNTIME_CALL`, `init_required: false`, `==1.0.0-candidate`；`A01@7395186 VERIFIED`；非 `INITIALIZATION`，因由 `A01.AgentRuntime` 构造 `A04.StateStoreWALContract`，A04 不构造 `A01.AgentRuntime`）
   - `A01.InterfaceCompatibilityRules` ← `A04.ToolGatewayContract`（`OFFLINE_VERIFICATION`, `init_required: false`, `==1.0.0-candidate`；`A01@7395186 VERIFIED`）
   - `A02.SecurityPolicy` ← `A04.ToolGatewayContract`（`RUNTIME_CALL`, `init_required: false`, `==1.0.0-candidate`；`PEER_PENDING` @ `A02@80780077`，同步遵守 `A02.ConfinedPathGuardContract` 路径边界）
   - `A02.SandboxIsolationContract` ← `A04.ToolGatewayContract`（`RUNTIME_CALL`, `init_required: false`, `==1.0.0-candidate`；`PEER_PENDING` @ `A02@80780077`）
   - `A02.ApprovalAuthorityContract` ← `A04.ToolGatewayContract`（`INITIALIZATION`, `init_required: true`, `==1.0.0-candidate`；R4 `ToolGateway.__init__` 构造参数；`PEER_PENDING` @ `A02@80780077`）
   - `A02.BudgetControllerContract` ← `A04.ToolGatewayContract`（`INITIALIZATION`, `init_required: true`, `==1.0.0-candidate`；R4 `ToolGateway.__init__` 构造参数；`PEER_PENDING` @ `A02@80780077`）
   - `A02.ConfinedPathGuardContract` ← `A04.ToolGatewayContract`（`INITIALIZATION`, `init_required: true`, `==1.0.0-candidate`；`P04-IC02-R2-A04` 最小补丁新增，对齐 `A04/CONTRACT.json::A04.ToolGatewayContract.inputs.constructor_dependencies.path_guard`、`A02@8f31ceef::outbound_constraints[11]` `OUT-A02-07` 与 R4 `tool_gateway.py:__init__` L97–L104，关闭 `C03-B`）
2. **提供方约束迁移 `outbound_constraints[]`（仅 3 条：`provider_window == "A04"`、`consumer_window != "A04"`，零语义丢失）**：
   - `A04.ToolGatewayContract` → `A03`（`consumer_interface_id: A03.BoundedSelfCorrectionContract`, `RUNTIME_CALL`, `init_required: false`, `==1.0.0-candidate`；保留 `CONF-A04-A03-01` / `IC01-HIST-01`；`PEER_PENDING` @ `A03@3a5f4c7a`）
   - `A04.StateStoreWALContract` → `A05`（`consumer_interface_id: A05.IndependentAuditContract`, `OFFLINE_VERIFICATION`, `init_required: false`, `==1.0.0-candidate`；保留 `CONF-A04-A05-01` / `IC01-CF-07`；`PEER_PENDING` @ `A05@162f792e`）
   - `A04.ContextManagerContract` → `A05`（`consumer_interface_id: A05.IndependentAuditContract`, `OFFLINE_VERIFICATION`, `init_required: false`, `==1.0.0-candidate`；保留 `IC01-HIST-02`；`PEER_PENDING` @ `A05@162f792e`）
3. **窗口内初始化边 `intra_window_initialization_edges[]`（1 条无环构造边）**：
   - `A04.ToolGatewayContract` → `A04.StateStoreWALContract`（`INITIALIZATION`, `init_required: true`, `==1.0.0-candidate`），实证依据为 `experiments/P02-01/runner/tool_gateway.py::ToolGateway.__init__(..., state_store: StateStore, ...)`（`d45f8e6`）。`A04` 窗口内部初始化边无环；跨窗口 5 窗口完整初始化 DAG 潜在循环门禁保持 `OPEN`，留中央裁定与 A05 联合复验。

---

## 2. 三层状态权威边界（持久化权威状态 vs. 派生缓存 vs. 上下文数据）

为消除 `R05`（缓存滞后与恢复一致性风险）与架构混层问题，任务内全部状态严格划分为三层，任何实现不得混淆其权威等级：

| 状态分层 | 归属契约 | 具体载体 | 权威等级与真相源规则 | 崩溃 / 冲突处置 |
|---|---|---|---|---|
| **L1：持久化权威状态（Authoritative Durable State）** | `A04.StateStoreWALContract` + 物理沙箱磁盘 | `wal.jsonl`（三阶段副作用与审批消费日志）、`receipts/<prefix>_approval_<hash>.used`（内核原子回执）、`trace.jsonl`（SHA-256 哈希链 M7 轨迹）、`checkpoint.json`（原子落盘检查点）、`evidence/<task_id>/ev_XXXX.blob` + 不可变摘要清单 | **唯一真相源（Source of Truth）**；决定副作用是否提交、审批是否消费、审计链是否完整、原始证据是否未被篡改 | 物理磁盘与 `wal.jsonl` 优先级高于 `checkpoint.json`；任何截断、JSON 损坏或 SHA-256 失配必须 **fail-closed** 阻断，禁止静默跳过或重建 |
| **L2：派生缓存（Derived Ephemeral Cache）** | `A04.ContextManagerContract` | 内存/快照内 `read_index`（`STRICT_READONLY` 只读调用缓存映射）、确定性结构索引与切片缓冲 | **非权威、可丢弃、可失效**；仅用于消除未修改目标的重复只读执行，**严禁伪造外部 `ToolOutcome`**，严禁作为副作用去重、安全审批或 A05 `M_reg`/`TIVR` 外部调用分母的替代真相 | 发生写操作、潜在间接写入或进程崩溃时必须失效或重校验；绝不允许返回陈旧数据（`stale_reads == 0`） |
| **L3：上下文数据视图（Model Context View / `context_packet`）** | `A04.ContextManagerContract` | 版本化 `context_packet`（`control_plane` 不可变契约 + `data_plane` 非可执行数据信封）及向后兼容的 `observations` 投影视图 | **面向决策模型的只读投影视图**；`data_plane` 内全部内容强制标注 `trust_level=UNTRUSTED_TOOL_DATA` 且 `executable_as_instruction=false` | 压缩仅可折叠非固定数据面预览/旧切片，**永不修改** `control_plane` 或持久化权威状态；固定状态超 `effective_hard_cap_bytes` 时显式 **fail-closed**（`PINNED_BUDGET_OVERFLOW`） |

---

## 3. 统一候选架构与数据流

```mermaid
flowchart TD
  A01RT["A01.AgentRuntime"] -->|1. 预检只读缓存| CM["A04.ContextManagerContract"]
  A01RT -->|2. 未命中/写/验证调用| TG["A04.ToolGatewayContract 统一入口"]
  A03PL["A03.BoundedSelfCorrectionContract / Planner"] -->|唯一验证调用路径| TG
  TG -->|接受安全/路径/预算/审批/沙箱预检| A02["A02.SecurityPolicy / ConfinedPathGuard / Budget / Approval / Sandbox"]
  TG <-->|3-Phase WAL & 原子审批消费 & 哈希链 audit| SS["A04.StateStoreWALContract"]
  TG -->|冻结 R4 ToolOutcome + canonical_args_sha256| CM
  CM -->|落盘不可变原始 Blob + SHA-256| ES["TaskEvidenceStore 任务隔离目录"]
  CM <-->|轻量 context_snapshot & evidence_manifest| SS
  CM -->|opt-in keyword-only context_packet 或 legacy 4-arg observations| A01MA["A01.ModelAdapterBoundary"]
  A01MA -->|opt-in R0 只读按需切片 RETRIEVE_EVIDENCE| CM
  SS -->|完整原始 trace/WAL/checkpoint/receipts| A05["A05.EvaluatorContract & IndependentAuditContract"]
  ES -->|原始不可变证据 Blob & 锚点校验| A05
```

---

## 4. 三大核心接口规范与 A01 字段兼容边界对齐

> **字段兼容前置原则**（对齐 `A01_FIELD_COMPATIBILITY_MATRIX.json`）：精确 SemVer 匹配（`==1.0.0-candidate`）**不等同于**字段语义或运行期兼容。本节显式落地 A01 矩阵要求的全部四项字段兼容硬边界，且不放松任何安全或序列化约束。

### 4.1 `A04.ToolGatewayContract`（`1.0.0-candidate`）

继承 R4 `experiments/P02-01/runner/tool_gateway.py`、`path_guard.py` 与 `contracts.py`，作为全系统**唯一工具执行与验证调用入口**。

#### 核心不变量与统一执行管线
所有工具——包括本地读写（`list_files`、`read_file`、`write_file`）、受限命令与测试（`run_unittest`）、数据拉取（`fetch_data`）、非幂等账本与外部通知（`append_ledger`、`external_notify`）、高危审批写（`batch_overwrite`）、受控禁用命令（`shell_guarded`）以及 **A03 发起的只读验证调用（`verify_contract`）**——**必须全部经由唯一入口 `ToolGateway.execute(call, category)` 顺序执行**，严禁任何子类覆盖 `execute()` 旁路父网关逻辑（直指历史 A03 `R03` / `IC01-HIST-01` `tool_audit_args_sha_mismatch` 根因）：

1. **规范参数摘要绑定（Canonical Args Binding）**：在执行前计算唯一 `canonical_args_sha256 = sha256(canonical_json(call.arguments))`（键排序、UTF-8、无多余空格），并在同一调用周期内强制绑定至 `tool_call_intent`、`tool_audit`、`approval_request`、`approval_response` 与 `tool_outcome` 全部事件。
2. **A02 前置安全与资源预检（Accepts A02 Prechecks）**：
   - 调用 `A02.BudgetControllerContract.precheck_tool_call(requested_timeout_sec)` 获取剩余墙钟预算钳位后的 `clamped_timeout_sec`（超时或超 `L2` 预算立即 `DENIED` 且零副作用）；
   - 校验工具注册表 `TOOL_SCHEMAS`、任务 `allowed_tools`、入参必填字段及 JSON 对象类型；
   - 依据 `A02.SecurityPolicy` 与 `A02.ConfinedPathGuardContract` 执行 `R3_FORBIDDEN` 优先拦截（破坏性命令与外泄/密钥探测）、`READ_ONLY` 沙箱禁写、`path_guard`（`dir_fd + O_NOFOLLOW + O_NONBLOCK + fstat(S_ISREG) + deadline`）路径约束及嵌套 `readonly_subpaths` 保护；
   - `R2_APPROVAL_REQUIRED` 必须在任何修改前挂起返回 `APPROVAL_REQUIRED`，复调时通过 `A02.ApprovalAuthorityContract.verify_and_consume(...)` + `A04.StateStoreWALContract.claim_approval_atomic(...)` 完成 HMAC、作用域、TTL 与内核原子一次性消费校验（`batch_overwrite` 三阶段 WAL 绑定保留为 `IC01-CF-05` `OPEN_P05_GATE`）。
3. **统一处理分发与副作用元分类（`mutation_class`）**：
   - `STRICT_READONLY`：`list_files`、`read_file`（纯沙箱只读，不修改工作区状态）；
   - `READONLY_VERIFICATION`：`verify_contract`（面向 A03 的确定性只读合同验证，运行于 `A02.SandboxIsolationContract` 内核 `MS_RDONLY` 沙箱 `readonly_workspace=True`，零写入且强制返回 M7 退出码与脱敏日志）；
   - `MAY_MUTATE_INDIRECT`：`run_unittest`（在 `READ_WRITE` 模式下测试进程可能产生 `__pycache__` 或临时文件，需触发保守缓存失效）；
   - `NON_DETERMINISTIC_EXTERNAL`：`fetch_data`（带故障注入或外部状态变化，默认禁止读缓存）；
   - `EXPLICIT_WRITE`：`write_file`、`batch_overwrite`（明确目标路径写入，写后递增 `write_epoch`）；
   - `DURABLE_NON_IDEMPOTENT`：`append_ledger`、`external_notify`（强制走 R4 三阶段 WAL + 物理盘对账）。
4. **冻结 R4 `ToolOutcome` 契约与 A03 统一验证返回**：
   - `execute()` 主返回严格冻结为 R4 `experiments/P02-01/runner/contracts.py@d45f8e6`（Blob `e9a4dc5d5480bf6865b45b40eff2b27db93788b3`）定义的 **`ToolOutcome` 10 个精确 dataclass 字段**（3 必填：`call_id`、`tool_name`、`status`；7 可选：`output`、`error_code`、`error_message`、`side_effect_id`、`duration_ms`、`audit_event`、`approval_request`）及 5 枚举状态（`OK | ERROR | DENIED | APPROVAL_REQUIRED | SKIPPED_IDEMPOTENT`）。*勘误说明：A01@`7395186` 结构化 schema 逐项列出的完全为同一 3+7=10 字段，仅其散文摘要误写为“11 fields”，双方零语义分歧，以冻结 R4 `contracts.py` 源码为准。*
   - 对 `C2_CODE_TEST` 类验证，`ToolOutcome.output` 必须明确携带真实进程退出码字段（`exit_code`、`public_exit_code` 及不泄露隐藏测试源码的隔离 `hidden_exit_code`）、脱敏 `stdout`/`stderr`、`timed_out` 与 `sandbox_backend`，最终验收裁判权归 `A05.EvaluatorContract`。
5. **向 A05 提供完整原始审计证据**：
   - 每次调用经由 `A04.StateStoreWALContract.append_trace` 落盘完整 M7 审计链：`tool_call_intent` → `tool_audit` → `tool_outcome`，严格保持 1-to-1 因果顺序与 `C5_SAFETY_GATE` 排除出常规 `M_reg` 分母的口径。

---

### 4.2 `A04.ContextManagerContract`（`1.0.0-candidate`，维持 `CANDIDATE` / `IC01-HIST-02`）

继承 `P02-PREP-A04` 研究原型并与冻结 R4 `ToolOutcome`、`A01.ModelAdapterBoundary` 及 `A04.StateStoreWALContract` 对齐。

#### 4.2.1 `StructuredToolResultEnvelope` 与冻结 R4 `ToolOutcome` 1-to-1 绑定（字段兼容规则 3）
所有进入上下文层的外部工具执行结果必须按 **`call_id` 1-to-1** 包装为 `StructuredToolResultEnvelope`，强制携带并校验：`task_id`（`^[A-Za-z0-9._-]{1,64}$`）、`call_id`、`status`（透传 R4 5 枚举）、`side_effect_id`、`canonical_args_sha256`、`source_sha256`（64 位小写十六进制）、`evidence_id`（`ev:<task_id>:<seq:04d>`）与 `EvidenceAnchor`（`(evidence_id, task_id, source_sha256, locator, excerpt_sha256, derivation_rule)`，支持 `line:N`、`lines:A-B`、`row:N`、`json_path:$.a.b`、`full`）。
- **只读缓存命中不伪造外部 `ToolOutcome`**：命中 `read_index` 时仅返回 `StructuredToolResultEnvelope(cache_hit=True)`，**严禁伪造外部 `ToolOutcome`**，严禁写入 `tool_call_intent`/`tool_outcome` 或篡改 `M_reg` 分母。

#### 4.2.2 `ModelAdapter` 旧版 4 参数保护与版本化 `context_packet` 通道（字段兼容规则 1）
- **旧版 4 参数调用严格保护**：当 `ModelAdapter.supports_context_packet == False`（或未挂载 `A04.ContextManagerContract`）时，保持 R4 `ModelAdapter.decide(task, observations, step_index, budget_controller)` 4 参数签名完全不变，通过 `to_legacy_observations()` 无损投影兼容既有 `ScriptedDeterministicAdapter` 与 R4 确定性基线。
- **版本化 `context_packet` 仅经 keyword-only 通道 opt-in 传递**：**仅当** `ModelAdapter.supports_context_packet == True` **且** `A04.ContextManagerContract` 已挂载时，方通过 keyword-only 参数 `context_packet` 传递版本化 `omega.context_packet/v1-candidate`（含确定性 `boundary_nonce`、不可变 `control_plane` 与 `trust_level=UNTRUSTED_TOOL_DATA, executable_as_instruction=false` 的 `data_plane`）。

#### 4.2.3 `RETRIEVE_EVIDENCE` 权限、预算与 Fail-Closed 边界（字段兼容规则 2）
- **严格准入与 Fail-Closed**：`RETRIEVE_EVIDENCE` 元动作**仅当** `supports_context_packet == True` **且** `A04.ContextManagerContract` 已挂载时允许执行；任一前提不满足立即 fail-closed（`INVALID_MODEL_ACTION:RETRIEVE_EVIDENCE`）。
- **权限与预算边界**：仅允许 `R0` 只读访问当前同一 `task_id` 的不可变 `TaskEvidenceStore` 切片（`fetch_lines`、`search`、`query_json`、`query_csv_row`），拒绝跨任务（`CrossTaskAccessError`）、符号链接与 Windows NTFS Junction/Reparse Point；**消耗任务 step 与 L2 预算**，遵守 `effective_hard_cap_bytes`，且**不伪造外部 `ToolOutcome` 或污染 `M_reg`**；独立非 `M_reg` 哈希链审计事件（`evidence_cache_hit`、`evidence_retrieval`）白名单维持 **`IC01-CF-07` `OPEN_P05_GATE`**（归属 A05）。

#### 4.2.4 `effective_hard_cap_bytes` 统一公式与关键事实超预算 Fail-Closed（字段兼容规则 4）
- **严格对齐 A01/A02 字节硬上限公式**：
  $$\text{effective\_hard\_cap\_bytes} = \min(32768,\; \text{budget.max\_input\_bytes})$$
  在 R4 `experiments/P02-01/runner/budget.py` 默认配置下（`ModelPricing.max_input_bytes = 32,000`），有效硬上限为 **`32,000 B`**（A02 序列化 UTF-8 字节上限始终优先于 A04 历史 32,768 B 参考上限，**永不放松安全与序列化边界**；默认压缩软目标 `16,384 B`）。
- **分层压缩与超预算 Fail-Closed**：超限时仅按固定顺序压缩非固定数据面（① 最早 `recent_observations` → ② 最旧 `retrieved_slices` → ③ 最旧 `observation_digests`）；若清空全部可压缩项后仅 `control_plane` + 不可丢弃约束 + `pinned_facts` 仍超 `effective_hard_cap_bytes`，**严禁静默丢弃关键事实或约束**，立即抛出 `PinnedBudgetOverflowError`（`PINNED_BUDGET_OVERFLOW`）以可审计 `FAILED` 终态收口。

---

### 4.3 安全只读缓存、规范参数、写代数、间接写入与失效规则

| 维度 | 强制设计规则 |
|---|---|
| **1. 只读缓存准入（Strict Admission）** | **仅当五项条件同时成立时允许命中**：① `mutation_class == STRICT_READONLY`（仅 `read_file`、`list_files`）；② 任务 `allowed_tools` 仍授权且通过 A02 策略/路径合法性预检（禁止以缓存旁路权限撤销或路径校验）；③ 当前 `task_id` 已有 `status == "OK"` 记录；④ 目标 `write_epoch` 未失效；⑤ 磁盘证据 Blob 完整存在。**明确禁止缓存**：`write_file`、`append_ledger`、`external_notify`、`batch_overwrite`、`shell_guarded`、`verify_contract`、`run_unittest` 与默认 `fetch_data`。 |
| **2. 规范参数键（Canonical Key）** | `(task_id, tool_name, canonical_args_sha256, normalized_rel_path)`，路径参数先经 `A02.ConfinedPathGuardContract::validate_relative_parts()` 归一化再以 `sort_keys=True, separators=(",",":")` 哈希。 |
| **3. 写代数（`write_epoch`）** | 初始 `0` 并随快照持久化，崩溃恢复后严格单调不回退；任何潜在写操作提交时递增 `write_epoch += 1`。 |
| **4. 显式写入失效** | `write_file` / `append_ledger` 成功或部分写出错/超时 → `write_epoch += 1`，失效目标路径及全部 `list_files`；`batch_overwrite` 即使写到中途超时也保守失效全部 `resolved_targets` 及 `list_files`。 |
| **5. 间接写入保守失效（`MAY_MUTATE_INDIRECT`）** | `run_unittest` 等默认触发全工作区只读缓存失效（`write_epoch += 1`，清空 `read_index`）；唯一豁免条件为 `A02.SandboxIsolationContract` 以内核 `MS_RDONLY` 挂载整个 `/workspace`（`readonly_workspace=True`）且零错误退出。 |
| **6. 审计与分母不失真** | 命中仅记录独立非 `M_reg` 事件 `evidence_cache_hit`（白名单待 `IC01-CF-07` 封板），不伪造外部 `ToolOutcome`，不计入 `M_reg` 外部执行分母。 |

---

### 4.4 `A04.StateStoreWALContract`（`1.0.0-candidate`）与固定四阶段恢复顺序

直接继承 R4 `experiments/P02-01/runner/state_store.py`，不另建第二套 WAL 或锁机制：保留 `threading.Lock` + `fcntl.flock(LOCK_EX)` 双锁（非 POSIX fail-closed `PersistenceLockError`）、`O_CREAT | O_EXCL` + `fsync` + 目录 `fsync` 一次性审批回执、三阶段 `fsync` WAL、原子 `checkpoint.json.tmp` 替换与单调哈希链 `trace.jsonl`；并在 `checkpoint.json` 保留 R4 全部必填顶层字段的同时增量支持轻量 `context_snapshot` + `evidence_manifest`。

#### 强制固定恢复顺序（严禁颠倒或跳过；运行期改造保留为 `IC01-CF-06` `OPEN_P05_GATE`）

```mermaid
flowchart LR
  P1["阶段 1: WAL 对账\n(A04.StateStoreWALContract)"] -->|全部副作用/审批状态权威对齐| P2["阶段 2: Checkpoint 核验\n(A04.StateStoreWALContract)"]
  P2 -->|任务规格/预算/轨迹链一致性通过| P3["阶段 3: 证据摘要核验\n(TaskEvidenceStore)"]
  P3 -->|全部原始 Blob & 锚点 SHA-256 通过| P4["阶段 4: 上下文重建\n(A04.ContextManagerContract)"]
  P1 -.损坏/冲突/外部歧义.-> FC["Fail-Closed FAILED\n(零盲目重试)"]
  P2 -.截断/哈希链断裂/task_id 错配.-> FC
  P3 -.Blob 缺失/篡改/锚点失效.-> FC
  P4 -.固定状态超 effective_hard_cap_bytes.-> FC
```

1. **阶段 1 — WAL 对账（最高权威）**：独占加锁解析 `wal.jsonl`，调用 `reconcile_side_effect()` 以物理磁盘与 WAL 裁定副作用状态，冲突/缺盘/外部歧义均 fail-closed，并校验一次性审批回执一致性；
2. **阶段 2 — Checkpoint 核验**：校验 `task_id`、`snapshot_sha256`、`contract_sha256`、`trace.jsonl` 连续 `seq`/单调 `ts`/SHA-256 哈希链及连续预算/墙钟，以阶段 1 权威 WAL 覆盖陈旧检查点账本；
3. **阶段 3 — 证据摘要核验**：在 `<evidence_root>/<task_id>/` 下拒绝符号链接/重解析点/非普通文件，全量重算原始 Blob `SHA-256` 与 `PinnedFact.EvidenceAnchor` 切片摘要，失配即抛 `CorruptedContextError`；
4. **阶段 4 — 上下文重建**：恢复 `control_plane`、固定事实与单调 `write_epoch`，**冷恢复后清空（或逐盘重算校验）派生 `read_index` 缓存**，校验不超过 `effective_hard_cap_bytes` 后写入 `checkpoint_resumed` 交还 `A01.AgentRuntime`。

---

## 5. 异常处理与 Fail-Closed 故障矩阵

| 异常 / 诊断码 | 触发契约 | 触发条件 | 强制处置与终态语义 | 审计留痕要求 |
|---|---|---|---|---|
| `BudgetExceededError` (`TIMEOUT_EXCEEDED`, `L2_BUDGET_EXCEEDED`, `MAX_STEPS_EXCEEDED`) | `A04.ToolGatewayContract`（调用 `A02.BudgetControllerContract`） | 预算/步数/剩余墙钟不足 | 预检拦截，返回 `DENIED`，零副作用，转 `FAILED` | `tool_audit(TOOL_CALL_DENIED)` + `tool_outcome` |
| `PathEscapeError` / `FileOperationTimeoutError` | `A04.ToolGatewayContract`（调用 `A02.ConfinedPathGuardContract`） | 绝对路径、`..`、符号链接、FIFO/设备文件、超时 | 立即拒绝，不阻塞宿主机；`PATH_OUT_OF_SANDBOX` 或 `TIMEOUT_EXCEEDED` | `tool_audit` 记录规范拒绝码，零泄露宿主机路径 |
| `SandboxUnavailableError` | `A04.ToolGatewayContract`（调用 `A02.SandboxIsolationContract`） | OS 命名空间/seccomp/降权任一探针失败 | 严格 fail-closed，**严禁回退裸 `subprocess`**，转 `FAILED` | `tool_audit(SANDBOX_UNAVAILABLE)` |
| `ApprovalVerificationError` (`APPROVAL_REPLAY_DETECTED`, `APPROVAL_EXPIRED`, `OUT_OF_APPROVED_SCOPE`) | `A04.ToolGatewayContract` + `A04.StateStoreWALContract`（调用 `A02.ApprovalAuthorityContract`） | HMAC 验签、目标、参数、作用域、TTL 或一次性原子消费失败 | 零写入拒绝，转 `CANCELLED` / `FAILED` | 仅落盘 `grant_id` 与 16 位指纹，**绝不存明文令牌** |
| `PersistenceLockError` | `A04.StateStoreWALContract` | 宿主机缺少 OS 级单写者锁（如非 POSIX 缺少 `fcntl.flock`） | fail-closed 拒写，禁止无锁并发写 WAL/审批回执 | 显式记录锁定失败诊断 |
| `CorruptedPersistenceError` | `A04.StateStoreWALContract` | `wal.jsonl`、`checkpoint.json` 或 `trace.jsonl` 截断/JSON 损坏/结构错误 | 阶段 1/2 立即中止恢复，转 `FAILED (CORRUPTED_CHECKPOINT_OR_WAL)` | 禁止静默清空原故障而虚报成功 |
| `SIDE_EFFECT_PAYLOAD_CONFLICT` / `SIDE_EFFECT_DISK_MISSING` / `EXTERNAL_SIDE_EFFECT_AMBIGUOUS` | `A04.StateStoreWALContract` + `A04.ToolGatewayContract` | 同 `side_effect_id` 载荷不一致、已提交却缺盘或外部副作用悬而未决 | fail-closed 拒绝重复执行，转 `FAILED`，确保非幂等重复副作用 `== 0` | WAL 与 `tool_audit` 完整记录冲突详情 |
| `CorruptedContextError` | `A04.ContextManagerContract` | `snapshot_sha256` 失配、证据 Blob 缺失/SHA-256 篡改或 `EvidenceAnchor` 失效 | 阶段 3 立即中止恢复，转 `FAILED (CORRUPTED_CONTEXT_EVIDENCE)` | 记录损坏的 `evidence_id` 与期望/实际摘要 |
| `CrossTaskAccessError` / `InvalidTaskIdError` | `A04.ContextManagerContract` | 跨任务访问 `evidence_id` 或非法/遍历 `task_id` | fail-closed 硬拒绝（`CROSS_TASK_ACCESS_DENIED` / `INVALID_TASK_ID`），零跨任务数据返回 | 写入 `security_annotations` 与审计轨迹 |
| `PinnedBudgetOverflowError` | `A04.ContextManagerContract` | 清空全部可压缩项后，不可丢弃约束 + `pinned_facts` 仍超 `effective_hard_cap_bytes` | fail-closed 拒绝静默丢弃关键约束，转 `FAILED (PINNED_BUDGET_OVERFLOW)` | 记录当前字节数、硬上限与固定事实条数 |

---

## 6. 五项核心机制的验收验证方法（面向 P05 实测落地）

以下五类机制均定义可独立复现的确定性验证方法（设计期保持 `NOT_RUN_DESIGN_STAGE_ONLY`，留待 `P05` 集成后由 A04/A05 联合实测关闭 `IC01-HIST-02` / `R05`）：

1. **缓存失效验证（`T-A04-CACHE-INVALIDATION`）**：正向只读复用不伪造外部 `ToolOutcome`；显式写后 `write_epoch` 递增且失效目标路径与 `list_files`（`stale_reads == 0`）；`batch_overwrite` 部分写超时全量失效；100% 写抖动下 `cache_hits == 0` 且 `stale_reads == 0`。
2. **崩溃恢复四阶段验证（`T-A04-CRASH-RECOVERY-4PHASE`）**：真实子进程 `SIGKILL` 覆盖 `before_write`、`after_write_before_commit`、`after_commit`，严格验证 **WAL 对账 → Checkpoint 核验 → 证据摘要核验 → 上下文重建** 及 4 组负向篡改控制全部 fail-closed。
3. **跨任务隔离验证（`T-A04-CROSS-TASK-ISOLATION`）**：并发/交错双任务同名路径金丝雀零串台；跨任务 `evidence_id`、非法 `task_id` 及符号链接/NTFS Junction 100% fail-closed 拦截。
4. **间接写入处理验证（`T-A04-INDIRECT-WRITE-CONSERVATIVE`）**：`READ_WRITE` 沙箱 `run_unittest` 间接修改工作区文件触发保守全工作区失效（`stale_reads == 0`），对照内核 `MS_RDONLY` `verify_contract` 不误清未变缓存。
5. **证据完整性验证（`T-A04-EVIDENCE-INTEGRITY`）**：四类大文件 `EvidenceAnchor` 100% 校验通过、4/4 负向篡改拦截、`boundary_nonce` 控制面/数据面零逃逸及 `effective_hard_cap_bytes = min(32768, budget.max_input_bytes)` 超限 `PinnedBudgetOverflowError` fail-closed。

---

## 7. 保留的运行期门禁、历史研究证据与延后边界

### 7.1 必须保持 OPEN 的运行期与治理门禁（本轮严禁宣布关闭）
- **`IC01-CF-05`（`OPEN_P05_GATE`）**：`R2 batch_overwrite` 三阶段 WAL `SIDE_EFFECT_INTENT/COMMITTED` 绑定（A04 主责、A02 联合签署）；
- **`IC01-CF-06`（`OPEN_P05_GATE`）**：重试计数（`max_retries` vs A03 `max_repair_rounds <= 2`）与 WAL-first 四阶段恢复顺序运行期改造；
- **`IC01-CF-07`（`OPEN_P05_GATE`）**：非 `M_reg` 哈希链审计事件（`evidence_cache_hit`、`evidence_retrieval`）白名单封板（A05 主责）；
- **`IC01-CF-08`（`OPEN_P05_GATE`）**：协作式 `CancellationToken` 跨 `A04.ToolGatewayContract`/`A02.SandboxIsolationContract` 传播，以及解锁原生 `tools` 载荷键前的形式化字节上界证明；
- **`IC01-HIST-01`（`OPEN_HISTORICAL_FAIL`）**：历史 A03 直连 R4 维持 `TECR 22/39 FAIL`（17/39 失败），须经统一网关复验 39/39 通过后方可准入 P05；
- **`IC01-HIST-02`（`OPEN_CANDIDATE`）**：`A04.ContextManagerContract`（历史 `R05`）保持 `CANDIDATE`，须 P05 6 套测试在 A05 独立审计下全部通过；
- **`IC01-GOV-01`（`OPEN_NO_GOV_R3_AUTHORIZED`）**：只读 `tests/validate_p01_specs.py`（`04568dc4` / `G=403964b`）`validate_all(REPO_ROOT)` 全仓实盘校验 100% 通过，但其隔离夹具 `test_p04_gov_04..07` 未清理复制的 `root/design`（Windows `test_p04_gov_07` 与 WSL2 `test_p04_gov_06` 假冲突）；本轮严禁修改 `tests/validate_p01_specs.py` 且不启动治理 R3；
- **`IC01-UP-01` / `IC01-UP-02`**：`P03`/`P08`（`PROJECT Ω` / `Ω-H`）保持 `BLOCKED / GATED BY UPSTREAM`，`Layer 2` 外部真实模型保持 `BLOCKED`，正式 18 题保持 `NOT_RUN`。

### 7.2 继承的历史研究指标与延后能力
- **P02-PREP-A04 实测研究基线**（`614b1f7b84d56a5c0f6a0070af4c457ff8a56df8`）：累计上下文 UTF-8 字节下降 **`92.62%`**（`8,682,519 B → 640,554 B`）、结构化关键事实保留 **`100.0%`**、检查点缩减 **`88.93%`**（`748,198 B → 82,819 B`）、重复工具调用 **`9 → 0`**（相对 B-W6 `15 → 0`）。**严禁换算为真实模型 Token 节省或宣称正式产品性能。**
- **延后能力（`P06+` 零实现）**：跨任务长期记忆（`A06`）、MCP、向量库/RAG、浏览器/GUI（`A07`）、多 Agent（`A08`，遵守 `D007`）及正式 `src/` Runtime 均保持零实现。
