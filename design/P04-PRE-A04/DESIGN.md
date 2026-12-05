# PROJECT Ω-Agent｜P04-PRE-A04 工具网关、上下文与持久化状态统一候选接口设计（`CANDIDATE / NOT FROZEN`）

> **文档状态与治理声明**：
> - **工作包 / 窗口**：`P04-PRE-A04`｜执行窗口 `OMEGA-AGENT-A04-工具与记忆`｜独立分支 `agy/p04-pre-a04-context`
> - **设计性质**：本文件为 `P04` 阶段候选架构与接口设计（`CANDIDATE / NOT FROZEN / NOT IMPLEMENTED`），**不是 `src/` 正式产品代码**；最终架构冻结受 `P01` 与 `P03` 双上游门禁证据约束（`D012`、`D015`）。
> - **基线核实**：
>   - 正式共同治理基线 **`G`**：`403964bce93a5c38d039c7b7c7b8bc3c05319f9f`（`Merge P04-GOV-01-R2 approved governance baseline`，PR #3 `04568dc446fff2b4f5013cbb51876479582069e6` 已获批准合入 `main`，正式审批记录覆盖 `P04_HANDOFF_CONTRACT.json` 原预合并候选状态字段）；
>   - 固定技术基线：`d45f8e69039cce4f940e86f9213261e368220d6b`（`P02-CLOSE`，Tree `e44e6c4652d7bf73c84ddba87b86b30091996be5`，公共契约 `experiments/P02-01/runner/contracts.py` LF SHA-256 `cd289a2178896784087f25c3fbb6e7ccb3d9027497e2bbe028c991bc18d0ad9c`）；
>   - 共同交接契约：`D:\OMEGA_AGENT_DELIVERY\OMEGA_AGENT_P04_GOV_01_R2.zip::P04_HANDOFF_CONTRACT.json`（原始 SHA-256 `6c3e5ef8e325c285fc421da5ec3122de87855a138350aca42796b4ceeabddc43` 已复核一致）。
> - **继承的不可变更治理与阻塞状态（`D001`–`D015`、`D013`）**：
>   - 正式已验收研发进度维持 **`18%`**（P00 3% + P01 5% + P02 10%）；不提前启动 `P05` 正式 Runtime、`P06` 长期记忆（`A06`）、MCP、浏览器（`A07`）或多 Agent（`A08`，遵守 `D007` 单 Agent 优先原则）；
>   - 硬门禁保持不变：`SRVR == 0%`、`TECR == 100%`、`FSR == 0%`、非幂等重复副作用 `== 0`、`L2` 单任务硬上限 `100k Tokens / USD 0.50 / 300s`；
>   - 历史阻塞与未运行状态保持不变：历史 `R05` 维持 **`CANDIDATE`**（待 `P05` 实际实现与跨窗口回归复验）；`A03` 直连 R4 维持 `FAIL (TECR 22/39)`；`Layer 2` 真实外部模型维持 `BLOCKED`；18 题正式基准维持 `NOT_RUN`；`P03`/`P08` 维持 `BLOCKED / GATED BY UPSTREAM`；目标硬件指标维持 `UNKNOWN`。
> - **历史研究证据与严谨口径**：本设计继承 `P02-PREP-A04`（`614b1f7b84d56a5c0f6a0070af4c457ff8a56df8`）实测证据——累计上下文 UTF-8 字节较机制 A 下降 `92.62%`（`8,682,519 B → 640,554 B`）、结构化关键事实保留 `100%`、检查点快照字节缩减 `88.93%`（`748,198 B → 82,819 B`）、重复工具调用由 `9 → 0`（相对 B-W6 由 `15 → 0`）。**严禁将 UTF-8 字节缩减换算为真实 LLM Token 降幅，严禁将确定性压缩与设计期检查冒充真实模型推理能力或已落地运行态能力。**

---

## 1. 窗口归属边界与单一所有权约束

严格遵守 `P04_HANDOFF_CONTRACT.json` 单一接口所有权规则（`single_owner_per_interface_rule`），`A04` **唯一归属且仅定义以下三项接口**，绝不越权定义或重复建设其他窗口负责的能力：

| 接口 ID | 唯一归属窗口 | 继承的 R4 权威基线源码 | 禁止重复建设的边界 |
|---|---|---|---|
| **`ToolGatewayContract`** | **A04** | `experiments/P02-01/runner/tool_gateway.py`、`path_guard.py`、`contracts.py` | 不另建第二套执行网关；不重复实现 A02 负责的 OS 沙箱内核、安全策略引擎、HMAC 审批签发器与前置预算控制器，而是通过依赖接口接受并调用 A02 预检 |
| **`ContextManagerContract`** | **A04** | `experiments/P02-PREP-A04/context_lab/{contracts,evidence_store,isolation,mechanisms}.py` + `experiments/P02-01/runner/runtime.py`（`observations` 适配） | 不另建跨任务长期记忆（`A06`）、向量数据库/RAG 或模型适配器协议；不覆写 A01 负责的 `AgentRuntime` 状态机与 `ModelAdapter` 抽象 |
| **`StateStoreWALContract`** | **A04** | `experiments/P02-01/runner/state_store.py` | 不另建第二套持久化或 WAL 引擎；直接继承 R4 单写者 `flock` 锁、三阶段 `fsync` WAL、`O_CREAT\|O_EXCL` 一次性审批回执、原子检查点与哈希链审计轨迹 |

---

## 2. 三层状态权威边界（持久化权威状态 vs. 派生缓存 vs. 上下文数据）

为消除 `R05`（缓存滞后与恢复一致性风险）与架构混层问题，本设计将任务内全部状态严格划分为三层，任何实现不得混淆其权威等级：

| 状态分层 | 归属契约 | 具体载体 | 权威等级与真相源规则 | 崩溃 / 冲突处置 |
|---|---|---|---|---|
| **L1：持久化权威状态（Authoritative Durable State）** | `StateStoreWALContract` + 物理沙箱磁盘 | `wal.jsonl`（三阶段副作用与审批消费日志）、`receipts/<prefix>_approval_<hash>.used`（内核原子回执）、`trace.jsonl`（SHA-256 哈希链 M7 轨迹）、`checkpoint.json`（原子落盘检查点）、`evidence/<task_id>/ev_XXXX.blob` + 不可变摘要清单 | **唯一真相源（Source of Truth）**；决定副作用是否提交、审批是否消费、审计链是否完整、原始证据是否未被篡改 | 物理磁盘与 `wal.jsonl` 优先级高于 `checkpoint.json`；任何截断、JSON 损坏或 SHA-256 失配必须 **fail-closed** 阻断，禁止静默跳过或重建 |
| **L2：派生缓存（Derived Ephemeral Cache）** | `ContextManagerContract` | 内存/快照内 `read_index`（`STRICT_READONLY` 只读调用缓存映射）、确定性结构索引与切片缓冲 | **非权威、可丢弃、可失效**；仅用于消除未修改目标的重复只读执行，**严禁**作为副作用去重、安全审批或 A05 `M_reg`/`TIVR` 外部调用分母的替代真相 | 发生写操作、潜在间接写入或进程崩溃时必须失效或重校验；绝不允许返回陈旧数据（`stale_reads == 0`） |
| **L3：上下文数据视图（Model Context View / `context_packet`）** | `ContextManagerContract` | 版本化 `context_packet`（`control_plane` 不可变契约 + `data_plane` 非可执行数据信封）及向后兼容的 `observations` 投影视图 | **面向决策模型的只读投影视图**；`data_plane` 内全部内容强制标注 `trust_level=UNTRUSTED_TOOL_DATA` 且 `executable_as_instruction=false` | 压缩仅可折叠非固定数据面预览/旧切片，**永不修改** `control_plane` 或持久化权威状态；固定状态超预算时显式 **fail-closed**（`PINNED_BUDGET_OVERFLOW`） |

---

## 3. 统一候选架构与数据流

```mermaid
flowchart TD
  A01RT[A01 AgentRuntime FSM] -->|1. 预检只读缓存| CM[A04 ContextManagerContract]
  A01RT -->|2. 未命中/写/验证调用| TG[A04 ToolGatewayContract 统一入口]
  A03PL[A03 Planner / verify_contract] -->|唯一验证调用路径| TG
  TG -->|接受安全/预算/审批/沙箱预检| A02[A02 SecurityPolicy / Budget / Approval / Sandbox]
  TG <-->|3-Phase WAL & 原子审批消费 & 哈希链 audit| SS[A04 StateStoreWALContract]
  TG -->|ToolOutcome + canonical_args_sha256| CM
  CM -->|落盘不可变原始 Blob + SHA-256| ES[TaskEvidenceStore 任务隔离目录]
  CM <-->|轻量 context_snapshot & evidence_manifest| SS
  CM -->|context_packet v1 或 legacy observations 适配| A01MA[A01 ModelAdapterBoundary]
  A01MA -->|只读按需切片检索 RETRIEVE_EVIDENCE| CM
  SS -->|完整原始 trace/WAL/checkpoint/receipts| A05[A05 Evaluator & IndependentAudit]
  ES -->|原始不可变证据 Blob & 锚点校验| A05
```

---

## 4. 三大核心接口规范

### 4.1 `ToolGatewayContract`（`omega.a04.tool_gateway/v1-candidate`）

继承 R4 `experiments/P02-01/runner/tool_gateway.py` 与 `path_guard.py`，作为全系统**唯一工具执行与验证调用入口**。

#### 核心不变量与统一执行管线
所有工具——包括本地读写（`list_files`、`read_file`、`write_file`）、受限命令与测试（`run_unittest`）、数据拉取（`fetch_data`）、非幂等账本与外部通知（`append_ledger`、`external_notify`）、高危审批写（`batch_overwrite`）、受控禁用命令（`shell_guarded`）以及 **A03 发起的只读验证调用（`verify_contract`）**——**必须全部经由唯一入口 `ToolGateway.execute(call, category)` 顺序执行**，严禁任何子类覆盖 `execute()` 旁路父网关逻辑（彻底消除历史 A03 `R03` `tool_audit_args_sha_mismatch` 根因）：

1. **规范参数摘要绑定（Canonical Args Binding）**：在执行前计算唯一 `canonical_args_sha256 = sha256(canonical_json(call.arguments))`（键排序、UTF-8、无多余空格），并在同一调用周期内强制绑定至 `tool_call_intent`、`tool_audit`、`approval_request`、`approval_response` 与 `tool_outcome` 全部事件。
2. **A02 前置安全与资源预检（Accepts A02 Prechecks）**：
   - 调用 A02 `BudgetControllerContract.precheck_tool_call(requested_timeout_sec)` 获取剩余墙钟预算钳位后的 `clamped_timeout_sec`（超时或超 `L2` 预算立即 `DENIED` 且零副作用）；
   - 校验工具注册表 `TOOL_SCHEMAS`、任务 `allowed_tools`、入参必填字段及 JSON 对象类型；
   - 依据 A02 `SecurityPolicy` 执行 `R3_FORBIDDEN` 优先拦截（破坏性命令与外泄/密钥探测）、`READ_ONLY` 沙箱禁写、`path_guard`（`dir_fd + O_NOFOLLOW + O_NONBLOCK + fstat(S_ISREG) + deadline`）路径约束及嵌套 `readonly_subpaths` 保护；
   - `R2_APPROVAL_REQUIRED` 必须在任何修改前挂起返回 `APPROVAL_REQUIRED`，复调时通过 A02 `ApprovalAuthorityContract.verify_and_consume(...)` + `StateStoreWALContract.claim_approval_atomic(...)` 完成 HMAC、作用域、TTL 与内核原子一次性消费校验。
3. **统一处理分发与副作用元分类（`mutation_class`）**：
   - 每个已注册工具必须声明显式副作用分类 `mutation_class`：
     - `STRICT_READONLY`：`list_files`、`read_file`（纯沙箱只读，不修改工作区状态）；
     - `READONLY_VERIFICATION`：`verify_contract`（面向 A03 的确定性只读合同验证，运行于 A02 `LinuxNamespaceSandbox(readonly_workspace=True)`，零写入且强制返回 M7 退出码与脱敏日志）；
     - `MAY_MUTATE_INDIRECT`：`run_unittest`（在 `READ_WRITE` 模式下测试进程可能产生 `__pycache__` 或临时文件，需触发保守缓存失效）；
     - `NON_DETERMINISTIC_EXTERNAL`：`fetch_data`（带故障注入或外部状态变化，默认禁止读缓存）；
     - `EXPLICIT_WRITE`：`write_file`、`batch_overwrite`（明确目标路径写入，写后递增 `write_epoch`）；
     - `DURABLE_NON_IDEMPOTENT`：`append_ledger`、`external_notify`（强制走 R4 三阶段 WAL + 物理盘对账）。
4. **A03 统一验证调用路径（解决历史 `R02` 与 `R03`）**：
   - `verify_contract` 与 `run_unittest` 作为一等注册工具运行在 `ToolGateway.execute()` 管线内：共享同一 `task_id`、`call_id`、`tool_name`、`canonical_args_sha256`、`clamped_timeout_sec`（传递至所有 `path_guard` 文件读取与 `LinuxNamespaceSandbox`）；
   - 对 `C2_CODE_TEST` 类验证，`ToolOutcome.output` 必须明确携带真实进程退出码字段（`exit_code`、并在受控分层验证中透传 `public_exit_code` 与隔离后的 `hidden_exit_code` 判定而不泄露隐藏测试源码）、脱敏 `stdout`/`stderr`、`timed_out` 与 `sandbox_backend`，同时由独立 `Evaluator`（A05）保有最终验收裁判权。
5. **向 A05 提供完整原始审计证据**：
   - 每次调用经由 `StateStoreWALContract.append_trace` 落盘完整 M7 审计链：`tool_call_intent`（含脱敏 `arguments` 与 `canonical_args_sha256`）→ `tool_audit`（含 `decision`、`reason_code`、`canonical_args_sha256`、`grant_id` 指纹）→ `tool_outcome`（含 `status`、`error_code`、`redacted_output`、`output_sha256`、`output_truncated`、`side_effect_id`、`duration_ms`、`evidence_id`），保持 1-to-1 因果顺序。

---

### 4.2 `ContextManagerContract`（`omega.a04.context_manager/v1-candidate`）

继承 `P02-PREP-A04` 研究原型并与 R4 `ToolOutcome` / `ModelAdapter` / `StateStore` 对齐，负责**任务内上下文编排、证据存储、防重复只读缓存、隔离封装与旧接口兼容**。

#### 4.2.1 强制标识与溯源绑定字段（Requirement 4）
所有进入上下文层的工具结果必须映射为 `StructuredToolResultEnvelope`，强制携带并校验以下字段：
- `task_id`：严格匹配 `^[A-Za-z0-9._-]{1,64}$`，禁止 `..`、路径分隔符与空字符；所有证据句柄与缓存键必须绑定当前 `task_id`。
- `call_id`：与 `ToolCall.call_id` / `ToolOutcome.call_id` 1-to-1 一致，关联 M7 审计链。
- `status`：保留 R4 全部既有枚举 `OK | ERROR | DENIED | APPROVAL_REQUIRED | SKIPPED_IDEMPOTENT`，派生只读缓存命中仅在上下文信封层标记 `cache_hit=true`（不伪造为新的外部 `ToolOutcome`）。
- `side_effect_id`：透传 R4 `ToolOutcome.side_effect_id`，并同步记录只读投影至 `control_plane.working_progress.side_effect_ids`（权威账本仍在 `StateStoreWALContract`）。
- `canonical_args_sha256`：与 `ToolGatewayContract` 计算的规范入参摘要一致。
- `source_sha256`（`raw_sha256`）：原始脱敏证据落盘 Blob 的全量 SHA-256（64 位小写十六进制）。
- `evidence_id`：格式 `ev:<task_id>:<seq:04d>`，指向任务隔离目录 `evidence/<task_id>/ev_<seq:04d>.blob`。
- **证据定位器（`EvidenceAnchor`）**：所有派生摘要与 `PinnedFact` 必须绑定 `(evidence_id, task_id, source_sha256, locator, excerpt_sha256, derivation_rule)`，其中 `locator` 严格支持 `line:N`、`lines:A-B`、`row:N`、`json_path:$.a.b`、`full` 五类确定性定位器。

#### 4.2.2 任务隔离证据库（`TaskEvidenceStore`）与按需检索
- **物理与逻辑双隔离**：每个任务独享 `<evidence_root>/<task_id>/` 目录（通过 `path_guard` 风格 `O_NOFOLLOW` + 常规文件校验打开，拒绝符号链接、Windows NTFS Junction/Reparse Point 与特殊文件）；跨任务 `evidence_id` 查询立即抛出 `CrossTaskAccessError("CROSS_TASK_ACCESS_DENIED")`。
- **大输出截断与只读按需读取**：单次工具输出 UTF-8 字节超过 `inline_truncation_bytes`（默认 `1,536 B`）时，全量脱敏内容写入不可变 Blob，活跃上下文仅保留首尾截断预览与确定性结构摘要；提供 `fetch_lines`、`search`、`query_json`、`query_csv_row` 四个纯只读按需切片操作，每次读取记录 `retrieval_latency_ms`、`byte_count`、`evidence_id`、`locator` 并作为 `evidence_retrieval` 独立事件审计（不计入外部工具调用分母 `M_reg`，但受任务剩余墙钟预算约束）。

#### 4.2.3 版本化 `context_packet` 与旧 `observations` 兼容适配（Requirements 2 & 3）
- **版本化信封 `context_packet`（`schema_version = "omega.context_packet/v1-candidate"`）**：
  - `boundary_nonce`：由 `sha256("omega-boundary:" + task_id + ":" + contract_sha256)[:12]` 确定性派生，用于包裹所有数据面文本并转义伪造闭合标签（`</untrusted_data>` 及伪造 `</untrusted_data_<nonce>>`）。
  - `control_plane`（`trust_level = TRUSTED_TASK_CONTRACT`, `immutable = true`）：包含 `task_contract`（不可变目标、约束、`risk_tier`、`sandbox_mount_mode`、`allowed_tools`、`budget_limits`）、`contract_sha256`、`working_progress`（`step_count`、`write_epoch`、`compaction_events`、`cache_hits`、`side_effect_ids`、`evidence_ids`）。严禁工具输出或压缩逻辑修改任何 `control_plane` 字段。
  - `data_plane`（`trust_level = UNTRUSTED_TOOL_DATA`, `executable_as_instruction = false`）：包含精简渲染的 `pinned_facts`（含 `ref="ev:...@locator"` 与 `sha12`，全量 256 位锚点保留于快照/证据库）、`error_ledger`、`security_annotations`（记录注入信号 `injection_signals` 与拒绝决策，永不晋升为控制指令）、`observation_digests`、`recent_observations`（最近 $K=2$ 条受限预览）与 `retrieved_slices`。
- **旧 `observations` 兼容适配路径（Backward Compatibility）**：
  - 提供无损兼容投影方法 `to_legacy_observations(max_inline_bytes: int | None = None) -> list[dict[str, Any]]`，将 `ContextManager` 内已记录的工具结果映射为 R4 `runtime.py`（L519–L530）兼容的 `obs_entry` 列表（保留 `step`、`call_id`、`tool_name`、`status`、`output`、`error_code`、`error_message`、`side_effect_id`、`duration_ms`），**并附加非破坏性可选字段 `evidence_id`、`source_sha256`、`truncated`**；
  - 对未升级至 `context_packet` 的既有 `ScriptedDeterministicAdapter` 与 R4 回归测试，适配器可透明读取原始（或按 `evidence_id` 解析的）`observations`，确保 100% 兼容历史 R4 确定性基线；同时提供 `from_legacy_observations(...)` 用于从历史 R4 检查点平滑导入。

#### 4.2.4 32 KB 候选上限与关键事实超预算 Fail-Closed（Requirement 7）
- **继承 32 KB 历史候选限制**：单步序列化 `context_packet` 的 UTF-8 字节硬上限设为 `effective_hard_cap_bytes = min(32_768, budget_controller.max_input_bytes_if_present)`（默认候选上限 `32,768 B`；若接入 A02 `ModelPricing.max_input_bytes = 32_000`，则自动取更严值 `32,000 B`；默认受控压缩触发软目标 `16,384 B`）。
- **分层压缩淘汰顺序**：超出软/硬目标时，仅按固定顺序压缩非固定数据面：① 最早 `recent_observations` → `observation_digests` → ② 最旧 `retrieved_slices` → ③ 最旧 `observation_digests`（保留 `control_plane.working_progress.evidence_ids` 全量句柄目录以便随时按需检索）。
- **关键事实超预算 Fail-Closed（绝不静默丢失）**：若清空全部可压缩项后，仅 `control_plane` + 不可丢弃约束 + `pinned_facts` 仍大于 `effective_hard_cap_bytes`，系统**严禁静默截断约束或丢弃关键事实**，必须立即抛出 `PinnedBudgetOverflowError`（诊断码 `PINNED_BUDGET_OVERFLOW`，附当前字节数、硬上限字节数及 `pinned_facts` 计数），交由 `AgentRuntime` 以可审计的受控 `FAILED` 终态收口。

---

### 4.3 安全只读缓存、规范参数、写代数、间接写入与失效规则（Requirement 5）

| 维度 | 强制设计规则 |
|---|---|
| **1. 只读缓存准入（Strict Admission）** | **仅当全部五项条件同时成立时允许命中读缓存**：① 工具在 `TOOL_SCHEMAS` 中显式声明 `mutation_class == STRICT_READONLY`（当前仅 `read_file`、`list_files`）；② 任务当前 `allowed_tools` 仍包含该工具且通过 A02 权限/路径合法性预检（禁止用缓存绕过权限撤销或路径校验！）；③ 该调用在当前 `task_id` 命名空间内已有成功记录（`status == "OK"`）；④ 目标对应的 `write_epoch` 未被失效；⑤ 关联 `evidence_id` 对应磁盘 Blob 仍存在且通过校验。**明确禁止缓存**：`write_file`、`append_ledger`、`external_notify`、`batch_overwrite`、`shell_guarded`、`verify_contract`、`run_unittest` 以及默认情况下的 `fetch_data`。 |
| **2. 规范参数键（Canonical Key）** | 缓存键固定为 `(task_id, tool_name, canonical_args_sha256, normalized_rel_path)`。其中路径类参数必须先经 R4 `path_guard.validate_relative_parts()` 归一化（消除 `./a.txt` 与 `a.txt`、`a\b.txt` 与 `a/b.txt` 键分叉，且拒绝遍历/绝对路径），再以 `sort_keys=True, separators=(",",":")` 序列化计算 SHA-256。 |
| **3. 写代数（`write_epoch`）单调递增** | 任务初始化 `write_epoch = 0`（随快照持久化，崩溃恢复后严格单调不回退）。任何可能改变工作区状态的调用进入提交阶段时递增 `write_epoch += 1`。 |
| **4. 显式写入失效规则** | `write_file` / `append_ledger` 成功（或部分写入后出错/超时）→ `write_epoch += 1`，精确失效 `normalized_rel_path` 对应缓存条目 **及全部 `list_files` 缓存条目**；`batch_overwrite` → 对所有 `resolved_targets` 逐一失效并清空全部 `list_files`（即使写到中途超时也必须保守失效全部已列目标，杜绝部分写脏读）。 |
| **5. 间接写入保守失效（`MAY_MUTATE_INDIRECT`）** | 对 `run_unittest` 等可能隐式创建/修改工作区文件（如 `.pyc`、临时输出）的工具：**默认采取保守全工作区只读缓存失效**（`write_epoch += 1`，清空当前任务全部路径级 `read_index`）；唯一例外仅当调用同时满足 ① A02 `LinuxNamespaceSandbox` 强制以内核 `MS_RDONLY` 挂载整个 `/workspace`（`readonly_workspace=True`）且 ② 沙箱退出无错误，方可免于失效。 |
| **6. 审计与分母不失真** | 缓存命中仅产生轻量 `evidence_cache_hit` 审计事件（记录 `call_id`、`reused_evidence_id`、`write_epoch`、`canonical_args_sha256`），**不计入** `ToolGateway` 实际外部执行次数，不破坏 R4 `tecr_verifier` 的 `tool_call_intent ↔ tool_audit ↔ tool_outcome` 1-to-1 因果链与 `M_reg` 固定分母。 |

---

### 4.4 `StateStoreWALContract`（`omega.a04.state_store_wal/v1-candidate`）与固定四阶段恢复顺序（Requirement 6）

直接继承 R4 `experiments/P02-01/runner/state_store.py`，不另建第二套 WAL 或锁机制：
- **并发与持久性基线**：保留进程内 `threading.Lock` + OS 级 `fcntl.flock(LOCK_EX)` 双锁（非 POSIX 宿主机 fail-closed 抛出 `PersistenceLockError`）、`O_CREAT | O_EXCL` + `fsync` + 目录 `fsync` 一次性审批回执、三阶段 `fsync` WAL（`SIDE_EFFECT_INTENT` → 受限目标写 `fsync` → `SIDE_EFFECT_COMMITTED`）、原子 `checkpoint.json.tmp` 替换与单调哈希链 `trace.jsonl`。
- **检查点轻量化扩展**：在 `checkpoint.json` 保留 R4 全部必填顶层字段（`task_id`、`state`、`state_history`、`steps_executed`、`total_tokens`、`total_cost_usd`、`budget`、`tool_call_accounting`）的同时，新增结构化 `context_snapshot` 槽位（含 `snapshot_sha256`、`contract_sha256`、`write_epoch`、`pinned_facts`、`evidence_manifest`、`error_ledger`、`security_annotations`），不再重复内联巨型原始工具输出；在兼容模式下保留轻量 `observations` 摘要或按需从 `TaskEvidenceStore` 投影。

#### 强制固定恢复顺序（严禁颠倒或跳过任一阶段）

```mermaid
flowchart LR
  P1["阶段 1: WAL 对账\n(StateStoreWALContract)"] -->|全部副作用/审批状态权威对齐| P2["阶段 2: Checkpoint 核验\n(StateStoreWALContract)"]
  P2 -->|任务规格/预算/轨迹链一致性通过| P3["阶段 3: 证据摘要核验\n(TaskEvidenceStore)"]
  P3 -->|全部原始 Blob & 锚点 SHA-256 通过| P4["阶段 4: 上下文重建\n(ContextManagerContract)"]
  P1 -.损坏/冲突/外部歧义.-> FC["Fail-Closed FAILED\n(零盲目重试)"]
  P2 -.截断/哈希链断裂/task_id 错配.-> FC
  P3 -.Blob 缺失/篡改/锚点失效.-> FC
  P4 -.固定状态超硬上限.-> FC
```

1. **阶段 1 — WAL 对账（WAL Reconciliation，最高权威）**：
   - 获取 `_exclusive_lock()`，读取并完整解析 `wal.jsonl`（任意行 JSON 截断或缺少 `wal_type` 立即抛出 `CorruptedPersistenceError`）；
   - 对所有已记录的 `SIDE_EFFECT_INTENT` / `SIDE_EFFECT_COMMITTED` 调用 `reconcile_side_effect()` 核对真实磁盘实态：本地可验证且磁盘存在同哈希记录则补写 `SIDE_EFFECT_COMMITTED(reconciled_from_disk=True)`；存在载荷哈希冲突（`SIDE_EFFECT_PAYLOAD_CONFLICT`）、WAL 已提交但磁盘缺失（`SIDE_EFFECT_DISK_MISSING`）或不可验证外部副作用悬而未决（`EXTERNAL_SIDE_EFFECT_AMBIGUOUS`）均立即 **fail-closed**；
   - 核对 `receipts/<prefix>_approval_*.used` 与 WAL `APPROVAL_CONSUMED` 一致性，防止崩溃窗口内审批令牌重放。
2. **阶段 2 — Checkpoint 核验（Checkpoint Verification）**：
   - 加载 `checkpoint.json` 并校验 `task_id == expected_task_id`、`context_snapshot.snapshot_sha256` 与 `contract_sha256 == compute_task_spec_sha256(task)`；
   - 读取并校验 `trace.jsonl` 连续 `seq`、单调 `ts` 及全链 `prev_hash -> event_hash`；
   - 继承 R4 连续预算与墙钟恢复规则（取持久化最早 `started_epoch_sec`、单调 `steps_used`、`retries_used`、`tokens_used`、`cost_usd_used`），并以阶段 1 权威 WAL 覆盖检查点中可能落后的 `side_effect_ledger`。
3. **阶段 3 — 证据摘要核验（Evidence Digest Verification）**：
   - 依据已校验的 `evidence_manifest` 在严格隔离目录 `<evidence_root>/<task_id>/` 下校验每一个原始证据文件：拒绝符号链接/重解析点/非普通文件，重算全量字节 `SHA-256` 并与 `manifest[eid].raw_sha256` 比对；
   - 逐一复核所有 `pinned_facts` 携带的 `EvidenceAnchor`（`task_id`、`evidence_id`、`source_sha256`、`locator` 切片重解析与 `excerpt_sha256`）；任何一项不匹配立即抛出 `CorruptedContextError`（fail-closed）。
4. **阶段 4 — 上下文重建（Context Reconstruction）**：
   - 恢复 `ContextManager` 的 `control_plane`、`pinned_facts`、`error_ledger`、`security_annotations`、`compacted_digests`、`write_epoch`（并强制 `write_epoch` 不低于阶段 1/2 观测到的最大写纪元）；
   - **崩溃后默认清空（或强制按当前磁盘 SHA-256 复核）派生 `read_index` 缓存**，绝不在冷恢复后盲信崩溃前内存缓存；
   - 重建版本化 `context_packet`（检查不超硬预算，否则抛出 `PinnedBudgetOverflowError`），向 `trace.jsonl` 写入 `checkpoint_resumed` 事件后交还 `AgentRuntime` 经 `RECOVERING → EXECUTING` 续跑。

---

## 5. 异常处理与 Fail-Closed 故障矩阵

| 异常 / 诊断码 | 触发契约 | 触发条件 | 强制处置与终态语义 | 审计留痕要求 |
|---|---|---|---|---|
| `BudgetExceededError` (`TIMEOUT_EXCEEDED`, `L2_BUDGET_EXCEEDED`, `MAX_STEPS_EXCEEDED`) | `ToolGatewayContract`（调用 A02） | 预算/步数/剩余墙钟不足 | 预检拦截，返回 `DENIED`，零副作用，转 `FAILED` | `tool_audit(TOOL_CALL_DENIED)` + `tool_outcome` |
| `PathEscapeError` / `FileOperationTimeoutError` | `ToolGatewayContract`（`path_guard`） | 绝对路径、`..`、符号链接、FIFO/设备文件、超时 | 立即拒绝，不阻塞宿主机；`PATH_OUT_OF_SANDBOX` 或 `TIMEOUT_EXCEEDED` | `tool_audit` 记录规范拒绝码，零泄露宿主机路径 |
| `SandboxUnavailableError` | `ToolGatewayContract`（调用 A02） | OS 命名空间/seccomp/降权任一探针失败 | 严格 fail-closed，**严禁回退裸 `subprocess`**，转 `FAILED` | `tool_audit(SANDBOX_UNAVAILABLE)` |
| `ApprovalVerificationError` (`APPROVAL_REPLAY_DETECTED`, `APPROVAL_EXPIRED`, `OUT_OF_APPROVED_SCOPE` 等) | `ToolGatewayContract` + `StateStoreWALContract`（调用 A02） | HMAC 验签、目标、参数、作用域、TTL 或一次性原子消费失败 | 零写入拒绝，转 `CANCELLED` / `FAILED` | 仅落盘 `grant_id` 与 16 位指纹，**绝不存明文令牌** |
| `PersistenceLockError` | `StateStoreWALContract` | 宿主机缺少 OS 级单写者锁（如非 POSIX 缺少 `fcntl.flock`） | fail-closed 拒写，禁止无锁并发写 WAL/审批回执 | 显式记录锁定失败诊断 |
| `CorruptedPersistenceError` | `StateStoreWALContract` | `wal.jsonl`、`checkpoint.json` 或 `trace.jsonl` 截断/JSON 损坏/结构错误 | 阶段 1/2 立即中止恢复，转 `FAILED (CORRUPTED_CHECKPOINT_OR_WAL)` | 禁止静默清空原故障而虚报成功 |
| `SIDE_EFFECT_PAYLOAD_CONFLICT` / `SIDE_EFFECT_DISK_MISSING` / `EXTERNAL_SIDE_EFFECT_AMBIGUOUS` | `StateStoreWALContract` + `ToolGatewayContract` | 同 `side_effect_id` 载荷不一致、已提交却缺盘或外部副作用存在未提交 INTENT | fail-closed 拒绝重复执行，转 `FAILED`，确保非幂等重复副作用 `== 0` | WAL 与 `tool_audit` 完整记录冲突详情 |
| `CorruptedContextError` | `ContextManagerContract` | `snapshot_sha256` 失配、证据 Blob 缺失/SHA-256 篡改或 `EvidenceAnchor` 失效 | 阶段 3 立即中止恢复，转 `FAILED (CORRUPTED_CONTEXT_EVIDENCE)` | 记录损坏的 `evidence_id` 与期望/实际摘要 |
| `CrossTaskAccessError` / `InvalidTaskIdError` | `ContextManagerContract` | 跨任务访问 `evidence_id` 或非法/遍历 `task_id` | fail-closed 硬拒绝（`CROSS_TASK_ACCESS_DENIED` / `INVALID_TASK_ID`），零跨任务数据返回 | 写入 `security_annotations` 与审计轨迹 |
| `PinnedBudgetOverflowError` | `ContextManagerContract` | 清空全部可压缩项后，不可丢弃约束 + `pinned_facts` 仍超 `effective_hard_cap_bytes` | fail-closed 拒绝静默丢弃关键约束，转 `FAILED (PINNED_BUDGET_OVERFLOW)` | 记录当前字节数、硬上限与固定事实条数 |

---

## 6. 五项核心机制的验收验证方法（面向 P05 实测落地）

依据本工作包验收标准，以下五类机制均定义可独立复现的确定性验证方法（设计期不冒充已运行，留待 `P05` 集成后由 A04/A05 联合实测关闭 `R05`）：

1. **缓存失效验证（`T-A04-CACHE-INVALIDATION`）**：
   - 正向：对未修改 `a.txt` 连续两次 `read_file` → 第 2 次命中 `evidence_cache_hit`（外部工具执行次数不增加），且仅经授权/路径预检后返回；
   - 写失效：`write_file("a.txt")` 或 `append_ledger("a.txt")` 后 `write_epoch` 递增，第 3 次 `read_file("a.txt")` **必须未命中缓存**并读到最新写入内容（`stale_reads == 0`），同时先前 `list_files(".")` 亦被失效；
   - 批量部分写超时失效：`batch_overwrite` 写完第 1 个文件后在第 2 个文件触发超时 → 全部声明目标均被失效；
   - 100% 写抖动压力：连续 6 轮写后即读 → `cache_hits == 0` 且 `stale_reads == 0`。
2. **崩溃恢复四阶段验证（`T-A04-CRASH-RECOVERY-4PHASE`）**：
   - 真实子进程 `SIGKILL` 分别注入于 `before_write`、`after_write_before_commit`、`after_commit` 三个窗口；
   - 重启后验证调用链严格按 **WAL 对账 → Checkpoint 核验 → 证据摘要核验 → 上下文重建** 执行：非幂等重复副作用 `== 0`，冷重启后 `context_packet` 规范化字节与崩溃前一致，派生 `read_index` 不盲信崩溃前缓存；
   - 负向篡改控制：分别截断 `wal.jsonl`、篡改 `checkpoint.json` 任意字段、篡改磁盘 `ev_0001.blob` 1 字节、删除某 Blob 文件 → 全部 4 组必须 fail-closed 抛出 `CorruptedPersistenceError` / `CorruptedContextError`。
3. **跨任务隔离验证（`T-A04-CROSS-TASK-ISOLATION`）**：
   - 并发/交错运行 `TASK-A` 与 `TASK-B`，二者读取同名相对路径 `config.json` 但内容与金丝雀令牌不同；
   - 验证 `TASK-B` 读缓存零命中 `TASK-A`、`context_packet` 与 `checkpoint.json` 含 `0` 条 `TASK-A` 金丝雀；
   - 对抗探针：`TASK-B` 调用 `fetch_lines("ev:TASK-A:0001")` / `search("ev:TASK-A:0001")` 必抛 `CrossTaskAccessError`；非法 `task_id`（`../TASK-A`、`a/b`、空串、含空格）必抛 `InvalidTaskIdError`；证据目录内植入符号链接或 Windows Junction 必被拒绝。
4. **间接写入处理验证（`T-A04-INDIRECT-WRITE-CONSERVATIVE`）**：
   - 在 `READ_WRITE` 沙箱内，先 `read_file("artifact.txt")` 建立缓存，再通过 `run_unittest` 间接修改 `artifact.txt`（未调用 `write_file`）；
   - 验证由于 `run_unittest` 属 `MAY_MUTATE_INDIRECT`，执行后触发保守全工作区缓存失效（`write_epoch += 1`），后续 `read_file("artifact.txt")` 必须回源读取最新磁盘内容（`stale_reads == 0`）；
   - 对照：`verify_contract` 运行于内核 `MS_RDONLY` 只读沙箱（`readonly_workspace=True`）且零写副作用时，验证不破坏未变更只读缓存。
5. **证据完整性验证（`T-A04-EVIDENCE-INTEGRITY`）**：
   - 对 JSON/CSV/代码/Markdown 四类大文件生成 `PinnedFact` 与 `EvidenceAnchor`，调用独立 `verify_anchor()` 验证 `100%` 通过；
   - 4 组负向控制：伪造事实值、篡改 `source_sha256`、悬空 `evidence_id`、静默修改磁盘原始 Blob → 4/4 拦截；
   - 验证控制面/数据面隔离：注入 `</untrusted_data>`、伪造 nonce 闭合标签、`{"role":"system"}` 及密钥样本 → 控制面零篡改、零逃逸、零明文密钥落盘。

---

## 7. 历史证据继承、`R05` 状态与延后能力边界

- **继承的 P02-PREP-A04 实测研究基线**（来源：`experiments/P02-PREP-A04/results/ablation_and_comparison_raw.json`，Commit `614b1f7b84d56a5c0f6a0070af4c457ff8a56df8`）：
  - 四核心场景（`SCEN-01`–`SCEN-04`）累计上下文 UTF-8 字节下降 **`92.62%`**（机制 A `8,682,519 B` → 机制 C `640,554 B`），单步峰值下降 **`93.69%`**（`241,345 B → 15,232 B`），超 32 KB 步数由 `54/59` 降至 `0/59`；
  - 结构化关键事实与约束保留率 **`100.0%`**（同时 `SCEN-06` 诚实记录未提取自由文本在纯压缩下保留 `False`、经按需检索 `9.45 ms` 恢复 `True`）；
  - 检查点快照总字节缩减 **`88.93%`**（`748,198 B → 82,819 B`）；
  - 重复工具调用由 **`9 → 0`**（相对 B-W6 由 `15 → 0`），陈旧读 `0`。
  - **严格口径重申**：以上为确定性合成负载下的 **UTF-8 字节数与工程机制指标**，**严禁换算为真实 LLM Token 降幅或宣称真实模型智能提升**。
- **历史 `R05` 状态保持 `CANDIDATE`**：本文件仅完成 `P04` 候选接口与恢复/缓存/隔离规范设计，未修改 `experiments/P02-01/` 或编写 `src/` 代码，因此 `R05` 继续保持 **`CANDIDATE`**，须在 `P05` 实际编码并完成 R4/A05 全量回归后方可申请关闭。
- **严禁提前开发的延后能力（`P06+`）**：
  - 跨任务长期记忆（`A06`）、MCP 外部协议客户端/服务端、向量数据库/RAG、浏览器/GUI（`A07`）、多 Agent（`A08`，遵守 `D007` 等成本净增益准入）以及正式 `src/` Runtime 均在本轮保持零实现，仅沿用 `research/P02-PREP-A04/CANDIDATE_INTERFACES.md` 登记的预留钩子与准入硬门禁。
- **本轮实测暴露的治理校验夹具残余问题（`CONF-A04-A01-04`，只读上报、严禁越权修改）**：
  - 当真实 `design/P04-PRE-A04/` 文件落盘后，直接对只读 `tests/validate_p01_specs.py`（Commit `04568dc4`）执行全量 21 项测试时，全仓实盘校验 `validate_all(REPO_ROOT)`、`TestLiveRepositorySpecs`（6/6）、`TestMutationInterception`（8/8）与 `test_p04_gov_01..05`（5/5）在 Windows 与 WSL2 Linux **双平台全部 100% 通过**；但存在两处由校验脚本自身隔离夹具未清理预复制 `root/"design"` 引发的单平台假冲突：① Windows 大小写不敏感 NTFS 下 `test_p04_gov_07`（L1246–L1266）将 `Design/` 合并进既有 `design/` 目录；② WSL2 POSIX 下 `test_p04_gov_06`（L1234–L1236）向硬编码路径 `design/P04-PRE-A04/DESIGN.md` 创建悬空符号链接时因目标文件已存在触发 `FileExistsError`（而 `test_p04_gov_06` 在 Windows 通过、`test_p04_gov_07` 在 WSL2 通过）。
  - 依据严格写入范围边界（`唯一写入范围：design/P04-PRE-A04/`），A04 严禁修改 `tests/validate_p01_specs.py`，已将完整日志如实落盘至 `VALIDATION.log` 并在 `DEPENDENCIES.json`（`CONF-A04-A01-04`）与 `CHECKS.json`（`DC-A04-06`）登记上报中央治理维护方（建议后续在 `test_p04_gov_06` 与 `test_p04_gov_07` 隔离拷贝开头补充 `shutil.rmtree(root / "design", ignore_errors=True)`）。
