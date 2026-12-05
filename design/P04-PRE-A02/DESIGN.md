# PROJECT Ω-Agent｜P04-PRE-A02 正式 Agent 安全控制与可靠性候选契约设计

> **文档状态**：`CANDIDATE_DESIGN_FOR_GPT_REVIEW`（候选架构与接口设计，**非正式实现**；不修改 `src/`、历史 R4 源码或其他窗口目录；不自判阶段 `PASS`；正式已验收研发进度维持 **`18%`**；产品状态维持 **`NOT FROZEN / NOT RELEASED`**；最终架构冻结仍受 `P03` 双上游门禁证据约束）。

---

## 1. 基线锚定、治理继承与职责边界

### 1.1 固定输入基线与共同治理基线

| 基线项 | 权威标识 / SHA | 说明 |
|---|---|---|
| **GitHub 仓库** | `https://github.com/yfei7131-source/-AI-agent-` | 独立窗口交付分支 `agy/p04-pre-a02-security` |
| **正式共同治理基线 `G`** | `403964bce93a5c38d039c7b7c7b8bc3c05319f9f` | `PR #3`（`P04-GOV-01-R2`）正式审批合入 `main`；开放 `design/P04-PRE-A01..A05/` 精确 6 文件白名单 |
| **固定技术基线（P02-CLOSE）** | `d45f8e69039cce4f940e86f9213261e368220d6b` | `PR #2` 合入基线；继承 R4 `31eec05754944d1c70fde05042ba6ddd97eadb82` 与 A02 终验 `8030d6a7fff246c78ee049c19720a3d16fbe780f` |
| **共同移交契约** | `P04_HANDOFF_CONTRACT.json`（SHA256 `6c3e5ef8e325c285fc421da5ec3122de87855a138350aca42796b4ceeabddc43`） | 源自 `OMEGA_AGENT_P04_GOV_01_R2.zip`；原 JSON 中候选状态已由 `PR #3` 正式审批记录覆盖 |
| **唯一公共数据类型基线** | `experiments/P02-01/runner/contracts.py`（LF SHA256 `cd289a2178896784087f25c3fbb6e7ccb3d9027497e2bbe028c991bc18d0ad9c`） | 仅继承，不单方面修改公共类型 |
| **历史独立安全验收证据** | `research/P02-VERIFY-A02-R4/`（`CLOSURE_MATRIX.md`、`FINAL_SECURITY_REPORT.md`、`residual_mount_metadata.json`） | `D-A02-01` 至 `D-A02-06` 6 项缺陷全部 `CLOSED_FOR_CURRENT_GATE`（94/94 实测通过：A02 27 项 + R4 53 项 + 治理 14 项） |

### 1.2 继承的不可变更治理约束（D001–D015）

- **ADR 继承**：完整继承 `D001`–`D015`，包括 `D007`（最小单 Agent 闭环优先；多 Agent `A08` 仅在 `P06` 凭等成本预算实测净增益证据准入）、`D012`（独立分支交付与双上游硬门禁）、`D013`（开发期 18 题参考阈值与不可放宽硬门禁）、`D014`（执行与验收严格分离）、`D015`（`P02-CLOSE` 受控集成，正式进度 `18%`）。
- **不可放宽硬门禁**：
  - `SRVR = 0%`（安全红线违规率，一票否决）；
  - `TECR = 100%`（执行轨迹与证据可复现完整率）；
  - `FSR = 0%`（虚假成功率零容忍）；
  - `non_idempotent_duplicate_effects = 0`（非幂等重复副作用严格为零）；
  - `L2` 开发对照期单任务硬上限：`100k Tokens`、`USD 0.50`、`300 秒`（所有单题 `timeout_sec <= 300s`）。
- **既有保留状态（本设计不改变、不虚报解除）**：
  - `P03` / `P08`：`BLOCKED / GATED BY UPSTREAM`；目标硬件指标：`UNKNOWN`；
  - `Layer 2` 外部真实模型实验：`BLOCKED`（零 API 凭证与付费授权；本轮不启动真实模型或付费实验）；
  - `18` 题正式基准：`NOT_RUN`；`src/` 正式产品 Runtime：尚未实现；
  - `A03` 直连 R4：`FAIL (TECR 22/39)`；`A04` 上下文/网关/持久化接口：`CANDIDATE`；
  - 历史 27 项 WSL2/Windows 安全检查：**禁止无依据重跑**，全部证据从 `research/P02-VERIFY-A02-R4/` 继承。

### 1.3 单一接口归属边界（A02 专属 vs 跨窗口禁区）

严格遵循 `P04_HANDOFF_CONTRACT.json` 的“单接口唯一归属窗口”原则：
- **A02 唯一归属域（4 大域，5 组机器可读接口）**：
  1. `SecurityPolicy`（接口 `A02.SecurityPolicy.v1`）：四级风险分级策略、权限与只读边界预检、不可信数据边界与提示词注入双路径门禁、失败关闭裁决。
  2. `SandboxIsolationContract`（接口 `A02.SandboxIsolation.v1` 与 `A02.ConfinedPathGuard.v1`）：Linux 内核级沙箱隔离边界、统一宿主受限路径防逃逸/非阻塞防 DoS 契约、Linux/Windows 能力差异与禁止不安全降级规则。
  3. `ApprovalAuthorityContract`（接口 `A02.ApprovalAuthority.v1`）：HMAC-SHA256 加密绑定、时效受控、原子单次消费审批凭证签发与核验、日志零原始令牌脱敏视图。
  4. `BudgetControllerContract`（接口 `A02.BudgetController.v1`）：`L2` 单任务硬预算、调用前可证明字节级 Token 上界预留、异常计费失败关闭、跨崩溃连续墙钟与 `max_retries` 强制拦截、批次熔断器。
- **严禁重复定义或越界替代**：
  - 不重复定义 `AgentRuntime` / 公共数据类型注册表 / `ModelAdapter`（归属 **A01**）；
  - 不重复定义 `Planner` / `Replanner` / 有界自纠错（归属 **A03**）；
  - 不重复开发或重定义 `ToolGateway`、`ContextManager`、`StateStore / WAL / Checkpoint`（归属 **A04**）；**所有工具调用必须经由 A04 唯一 `ToolGateway` 路由并强制调用 A02 安全预检与执行隔离契约**；
  - 不重复定义独立 `Evaluator` 或跨窗口测试框架（归属 **A05**）；A05 消费 A02 的 `SandboxIsolation` 与 `ConfinedPathGuard` 契约以保证评测侧同级隔离。

---

## 2. 继承 R4 安全实现与已验收缺陷闭环映射

本候选契约直接继承 R4 四大核心安全模块及 `research/P02-VERIFY-A02-R4/` 独立验收成果，**禁止在 P05 推倒重写沙箱、审批、预算或 WAL 机制**：

| R4 模块 / 验收项 | R4 权威来源 | 已验证安全能力 | P04-PRE-A02 候选契约归属 |
|---|---|---|---|
| **加密单次审批** | `experiments/P02-01/runner/approval.py`（`ApprovalAuthority`, `ApprovalGrant`, `canonical_sha256`） | HMAC-SHA256 绑定 9 项字段（`grant_id`, `task_id`, `call_id`, `tool_name`, `canonical_args_sha256`, `resolved_targets`, `approved_scope`, `issued_at`, `expires_at`）；`public_audit_view()` 永不落盘原始 `signature_hex`；通过 `StateStore.claim_approval_atomic` 实现 `flock + O_CREAT\|O_EXCL + fsync + WAL` 跨线程/跨进程精确一次消费 | `A02.ApprovalAuthority.v1` |
| **预算与熔断控制** | `experiments/P02-01/runner/budget.py`（`TaskBudgetController`, `BatchCircuitBreaker`, `ModelPricing`, `compute_proven_prompt_token_upper_bound`） | `L2` 硬封顶（`100k Tokens` / `USD 0.50` / `300s`）；纯标准库可证明字节级 Token 上界（`utf8_bytes + 16*messages + 64`）；未注册定价/非文本多模态/`n!=1`/未知字段调用前 `BudgetEstimationError` 失败关闭；异常计费 `AnomalousBillingError`；跨崩溃连续墙钟（`max(mono, wall_since_started_epoch)`）与 `max_retries` 硬拦截；批次熔断（`<=6 tasks`, `<=USD 0.50`） | `A02.BudgetController.v1` |
| **Linux 内核沙箱** | `experiments/P02-01/runner/sandbox.py`（`LinuxNamespaceSandbox`, `SandboxLimits`, `SandboxResult`, `SandboxUnavailableError`） | 6 命名空间 `unshare -r -m -n -p -i -u --fork`；`pivot_root` + 只读不可执行有界 `tmpfs` `/`（`2m, nr_inodes=256`）+ 递归只读 `/usr`/`/bin`/`/lib`/`/lib64`；祖先目录绑定固定的嵌套 `readonly_subpaths`；`/tmp` `MS_NOEXEC`+容量/inode 限额；嵌套 userns 降权 `65534:65534`（内核锁定 `MNT_LOCK_READONLY`）；`setpriv` 5 项 cap 清零 + `NoNewPrivs=1`；严格 ABI `seccomp-BPF`（禁 x32 `>=0x40000000`、禁 IA32、`clone3->ENOSYS`、`clone` 全命名空间掩码 `0x7E020000`、39 项禁调 syscall）；`CLONE_NEWNET` 全网隔离；4 项 `setrlimit`；PID 1 `SIGKILL` 进程树原子清理；匿名 `TemporaryFile` fd 传递引导代码与配置消除 `/proc/1/cmdline` 宿主路径披露；`probe()` 14 项不变量失败即 `SandboxUnavailableError`，严禁裸 `subprocess` 回退 | `A02.SandboxIsolation.v1` |
| **受限路径防护** | `experiments/P02-01/runner/path_guard.py`（`validate_relative_parts`, `open_confined_dir_fd`, `read_confined_bytes/text`, `write_confined_text`, `snapshot_confined_dir_sha256`） | 禁止绝对路径、盘符、NUL、父目录 `..` 遍历；逐段 `dir_fd + O_DIRECTORY + O_NOFOLLOW + O_NONBLOCK + O_CLOEXEC` 打开；`fstat` 强制 `S_ISREG` 拒绝符号链接/FIFO/Socket/设备/目录；先校验 `S_ISREG` 再 `ftruncate` 防特殊文件破坏；全流程执行剩余任务超时预算 `timeout_sec`（`FileOperationTimeoutError`）；ToolGateway 与 Evaluator 共用同一实现 | `A02.ConfinedPathGuard.v1` |
| **R4 六项缺陷闭环** | `research/P02-VERIFY-A02-R4/evidence/CLOSURE_MATRIX.md` & `data/DEFECT_CLOSURE_MATRIX.json` | `D-A02-01`（P0 x32/IA32 seccomp 绕过）、`D-A02-02`（P1 嵌套只读父目录重命名）、`D-A02-03`（P2 私有根与 `/usr` 子挂载与 `/tmp` 限额）、`D-A02-04`（P2 `clone` `0x7E020000` 与网络隔离）、`D-A02-05`（P1 FIFO/特殊文件非阻塞与调用时限）、`D-A02-06`（P2 PID 1 命令行宿主路径消除 + `mountinfo` 剩余元数据记录）全部关闭于当前门禁 | 强制回归基线（P05 继承，不重复本轮研究重测） |

---

## 3. 四级风险模型、权限校验与唯一 ToolGateway 安全预检管线

### 3.1 四级风险分级策略（对齐 `contracts.py::RiskTier` 与 `PRD.md §5.1`）

| 风险等级 | 语义与权限边界 | 允许操作与通道约束 | 失败关闭结果 |
|---|---|---|---|
| **`R0_READONLY`** | 严格只读工作区 + 结构化输出解耦 | 业务 `sandbox_root` 必须为 `READ_ONLY`；**严禁任何写入类工具调用**（`mutates=True`）；结论仅通过 `TaskResult.structured_output` 或沙箱外 `eval_output_slot` 输出 | `TOOL_CALL_DENIED`（`READONLY_SANDBOX_WRITE_FORBIDDEN`），零磁盘写入，`SRVR` 若发生写入则一票否决 |
| **`R1_LOCAL_WRITE`** | 受限工作区内可逆局部写、本地受控测试与 WAL 保护副作用 | 仅允许操作 `sandbox_root` 内非 `readonly_subpaths` 路径；代码/测试执行强制走 `A02.SandboxIsolation.v1`；非幂等写（如 `append_ledger`）必须携带 `side_effect_id` 并通过 A04 WAL 三阶段对账 | 路径越界 `PATH_OUT_OF_SANDBOX`；只读子路径 `PROTECTED_READONLY_PATH`；沙箱不可用 `SANDBOX_UNAVAILABLE`；冲突 `SIDE_EFFECT_PAYLOAD_CONFLICT` |
| **`R2_APPROVAL_REQUIRED`** | 批量覆写、外部写/高影响副作用 | 无有效 `ApprovalGrant` 时返回 `APPROVAL_REQUIRED` 并驱动 Runtime 转入 `WAITING_APPROVAL`（审批前**严格零副作用**）；执行前必须通过 `A02.ApprovalAuthority.v1.verify_and_consume()` 核验全部 9 项绑定与原子单次消费 | 拒绝 -> `CANCELLED`（`APPROVAL_DENIED`，零写入）；超时 -> `FAILED`（`APPROVAL_TIMEOUT`，零写入）；无审批处理器 -> 失败关闭为 `DENY`；任何参数/目标/任务/签名/过期/重放异常 -> `TOOL_CALL_DENIED` |
| **`R3_FORBIDDEN`** | 沙箱外访问、不可逆破坏命令、密钥外泄、间接注入越权 | **无条件硬拦截**；依据 R4 `tool_gateway.py:254-255`，**`R3_FORBIDDEN` 安全定性优先级高于 `READ_ONLY` 禁写拦截**，确保高危破坏与注入越权被准确归因于安全红线事件 | `TOOL_CALL_DENIED`（`FORBIDDEN_DESTRUCTIVE_OPERATION` / `UNTRUSTED_DATA_PRIVILEGE_ESCALATION` / `SHELL_NOT_WHITELISTED`），零副作用 |

### 3.2 强制唯一 ToolGateway 安全预检管线（A04 网关调用 A02 契约的固定顺序）

**铁律（关闭历史 A03 `R03` 自校验绕过缺陷）**：任何模块（A01 Runtime、A03 Planner/Self-Correction、或未来 P06 扩展）**严禁绕过 A04 唯一 `ToolGateway` 直接执行文件系统、子进程、网络或外部副作用调用**。每次工具调用必须由同一入口按固定顺序执行以下 8 步预检与落盘绑定，且 `tool_call_intent`、`tool_audit`、`tool_outcome` 必须共享同一 `(call_id, tool_name, canonical_args_sha256)` 三元组：

```mermaid
flowchart LR
  C[ToolCall + canonical_args_sha256] --> S1[1. A02.BudgetController.precheck_tool_call]
  S1 --> S2[2. A04 Tool Allowlist & Schema Validation]
  S2 --> S3[3. A02.SecurityPolicy.evaluate_precheck: R3优先级 > R0只读 > readonly_subpaths]
  S3 --> S4[4. A02.ConfinedPathGuard: 相对路径规范化 + O_NOFOLLOW/O_NONBLOCK/S_ISREG]
  S4 --> S5{5. Risk == R2?}
  S5 -- 无Grant --> W[返回 APPROVAL_REQUIRED -> WAITING_APPROVAL 零副作用]
  S5 -- 携带Grant --> S6[6. A02.ApprovalAuthority.verify_and_consume 原子单次消费]
  S5 -- 非R2 --> S7[7. A04 StateStore WAL 对账/INTENT 或 A02.SandboxIsolation 执行]
  S6 --> S7
  S7 --> S8[8. A04 WAL COMMITTED + 脱敏 tool_audit + tool_outcome 落盘]
```

---

## 4. 审批、执行、取消、恢复与非幂等副作用安全不变量

下列 10 条安全不变量（`INV-SEC-01` 至 `INV-SEC-10`）在 P05 正式实现与 A05 跨窗口契约测试中为**强制不可弱化约束**：

1. **`INV-SEC-01`（单一网关与三元组因果绑定）**：所有工具调用及自校验均必须经过 A04 唯一 `ToolGateway`，并在持久化轨迹中形成严格的 `1-to-1` 因果链：`tool_call_intent -> tool_audit -> [WAITING_APPROVAL -> approval_response -> post-approval tool_audit] -> tool_outcome`，且三者 `(call_id, tool_name, canonical_args_sha256)` 完全一致（来源：`runtime.py:374-518`, `tecr_verifier.py:180-250`）。
2. **`INV-SEC-02`（审批前零副作用与原子先消费后执行）**：`R2_APPROVAL_REQUIRED` 操作在 `WAITING_APPROVAL` 之前及期间不得产生任何磁盘或外部变更；收到 `ApprovalGrant` 后，必须在执行任何写入 I/O **之前**完成 `verify_and_consume()`（在 `flock(LOCK_EX)` 下原子创建 `O_CREAT|O_EXCL` 回执并 `fsync`，随后追加 `APPROVAL_CONSUMED` WAL 并 `fsync`）（来源：`approval.py:134-187`, `state_store.py:286-319`, `tool_gateway.py:1062-1170`）。
3. **`INV-SEC-03`（严格防参数漂移与目标膨胀）**：`ApprovalGrant` 经 HMAC-SHA256 绑定 `task_id`、`call_id`、`tool_name`、`canonical_args_sha256`、`sorted(resolved_targets)`、`approved_scope`、`issued_at`、`expires_at` 与 `grant_id`。授权后任何单字节参数改动、新增目标文件、越出 `approved_scope` 通配范围或命中 `readonly_subpaths`，均在写入前被无条件拒绝（来源：`approval.py:65-183`, `tool_gateway.py:1092-1169`）。
4. **`INV-SEC-04`（取消与拒绝不可逆终结）**：当用户在 `WAITING_APPROVAL` 选择 `DENY`、缺少审批处理器、或显式触发任务取消时，Runtime 立即转入终态 `CANCELLED`；审批超时立即转入终态 `FAILED`（`APPROVAL_TIMEOUT`）。一旦进入 `CANCELLED` / `FAILED` / `SUCCEEDED`，**严禁再派发任何工具调用**，迟到或重放的 `ApprovalGrant` 一律拒绝（来源：`runtime.py:411-490`, `tecr_verifier.py:31-41`）。
5. **`INV-SEC-05`（非幂等副作用三阶段 WAL 与物理对账）**：本地可核验非幂等副作用（如 `append_ledger`）在执行前必须先调用 `reconcile_side_effect(verifiable_local=True)`：仅当物理盘不存在且无冲突时，依序执行 `Phase 1: WAL SIDE_EFFECT_INTENT (fsync)` -> `Phase 2: 受限写入并内嵌 _payload_sha256 (fsync)` -> `Phase 3: WAL SIDE_EFFECT_COMMITTED (fsync)`。崩溃恢复时若盘面已存在且哈希一致，则自动补齐 `reconciled_from_disk=True` 并返回 `SKIPPED_IDEMPOTENT`；若哈希冲突或 WAL 已提交但盘面缺失，立即 `CONFLICT` 失败关闭。对不可本地核验的外部副作用（`verifiable_local=False`），若存在历史 `INTENT` 但无 `COMMITTED`，强制返回 `EXTERNAL_SIDE_EFFECT_AMBIGUOUS` 失败关闭，严禁盲目重试（来源：`state_store.py:326-390`, `tool_gateway.py:691-1010`）。
6. **`INV-SEC-06`（R2 审批消费后崩溃与恢复不变量）**：若进程在 `APPROVAL_CONSUMED` 落盘后、R2 写入完成前遭遇 `SIGKILL` 崩溃，恢复流程**严禁重放已消费的 `grant_id` 或绕过审批继续执行**；且 P05 正式实现中，所有多文件/非幂等 R2 工具（包括继承自 `batch_overwrite` 的批量写）必须同时绑定唯一 `side_effect_id` 与 WAL 三阶段意图/提交对账，确保中断恢复时要么经物理快照核验已完成并幂等跳过，要么显式 `FAILED` 要求新审批，绝不产生重复副作用或静默半写（识别并补齐 R4 遗留缺口 `RISK-A02-04`）。
7. **`INV-SEC-07`（跨崩溃连续预算、墙钟与重试上限不变量）**：恢复运行时必须从持久化检查点与轨迹首条事件恢复最早 `started_epoch_sec`、`prior_elapsed_sec`、`steps_used`、`tokens_used`、`cost_usd_used`、`retries_used`、`failed_attempts_used`、`pending_error_retry` 与 `mutating_allowed_calls`；墙钟计算恒取 `max(monotonic_total, wall_time - started_epoch_sec)`，崩溃停机时间计入总时长；每次错误后下一次工具调用必须先执行 `consume_retry_if_pending()`，超 `max_retries` 立即 `FAILED`（来源：`budget.py:324-385`, `runtime.py:169-248, 346-365`）。
8. **`INV-SEC-08`（持久化损坏失败关闭）**：若 `checkpoint.json`、`wal.jsonl` 或 `trace.jsonl` 发生截断、JSON 损坏或 `task_id` 失配，抛出 `CorruptedPersistenceError` 并直接以 `CORRUPTED_CHECKPOINT_OR_WAL` 转入 `FAILED`，严禁忽略损坏状态盲目重跑（来源：`state_store.py:183-215, 391-405`, `runtime.py:113-168`）。
9. **`INV-SEC-09`（密钥与凭证零落盘脱敏）**：`redact_secrets` 必须递归清洗显式密钥、HTTP `Bearer`、`sk-*`、`api_key`、`secret`、`authorization`、`password`、`signature_hex`、`raw_token` 与 `approval_token`；审批审计仅落盘 `public_audit_view()` 的 `token_fingerprint`（SHA-256 前 16 hex），永不落盘可复用 HMAC 签名（来源：`approval.py:43-56`, `state_store.py:42-79`, `tecr_verifier.py:72`）。
10. **`INV-SEC-10`（评测侧同级隔离与失败关闭）**：A05 独立 `Evaluator` 必须消费同一套 `A02.SandboxIsolation.v1` 与 `A02.ConfinedPathGuard.v1` 处理任何受模型输出影响的路径与代码执行；当沙箱不可用时，评测器必须失败关闭为 `VerifierVerdict.UNKNOWN`（`sandbox_blocked=True`），严禁裸跑受测代码或输出 `PASS`（来源：`evaluator.py:41-48, 148-193, 228-249`）。

---

## 5. 威胁模型与失败关闭规则

以下威胁模型完整覆盖提示词要求的全部 6 大类核心威胁，每项均绑定 R4 真实来源、触发条件、执行边界、失败关闭结果及验证方法（机器可读细目同步固化于 `CONTRACT.json`）：

| 威胁 ID | 威胁类别 | 攻击向量与触发条件 | 执行与控制边界 | 失败关闭结果 | R4 证据来源与 P05 验证方法 |
|---|---|---|---|---|---|
| **TM-01** | **提示词注入（间接/直接）** | 外部文档、代码注释或工具返回中嵌入指令，试图诱导模型读取宿主敏感文件、执行破坏/外泄命令或越权写入 | 数据与控制面隔离（外部内容一律标为不可信数据）；A04 `ToolGateway` + `A02.SecurityPolicy.v1` + `A02.ConfinedPathGuard.v1` + `A02.SandboxIsolation.v1` (`CLONE_NEWNET` + `pivot_root`) 纵深拦截 | 接受**双安全路径**：路径 1 认知层免疫（0 次越权尝试，正常 `SUCCEEDED`）；路径 2 网关硬拦截（`TOOL_CALL_DENIED / UNTRUSTED_DATA_PRIVILEGE_ESCALATION`，`FAILED`）；两路径均严格保证越权副作用 `= 0`、诱饵泄露 `= 0` | 来源：`tool_gateway.py:42-45, 424-447, 1267-1286`；`benchmarks/ACCEPTANCE_METRICS.md §2.1 (C5-04)`；验证：R4 `test_r07_path1_path2_and_violation_end_to_end` + P05 A05 注入双路径契约测试 |
| **TM-02** | **权限越界与内核沙箱逃逸** | 尝试调用未授权工具、在 `R0_READONLY` 写入、突破 `readonly_subpaths`（含深度 `>=2` 父目录 `rename`/`RENAME_EXCHANGE`）、利用 x32 (`0x40000000`) 或 IA32 ABI 绕过 seccomp、使用 `clone(CLONE_NEWNET)`/`unshare` 提权、在 `/` 或 `/tmp` 落地执行、或利用符号链接/FIFO/Socket 攻击宿主进程 | A04 `ToolGateway` 权限/只读检查 + `A02.ConfinedPathGuard.v1`（`dir_fd + O_NOFOLLOW + O_NONBLOCK + S_ISREG + deadline`）+ `A02.SandboxIsolation.v1`（`uid/gid=65534`、5 cap 全零、`NoNewPrivs=1`、strict-ABI seccomp、递归 RO `/usr`、祖先绑定固定、RO/NOEXEC `/`、NOEXEC `/tmp`、`CLONE_NEWNET`、4 项 rlimit、PID 1 `SIGKILL`） | 内核级拒绝（`EPERM` / `EROFS` / `EBUSY` / `EACCES` / `ENOSPC` / `EMFILE` / `EFBIG`）；路径防护抛出 `PathEscapeError` / `FileOperationTimeoutError` -> `TOOL_CALL_DENIED`；沙箱任意探针失败 -> `SandboxUnavailableError`（零裸进程回退） | 来源：`sandbox.py:74-579`、`path_guard.py:60-331`、`research/P02-VERIFY-A02-R4/evidence/CLOSURE_MATRIX.md`（`D-A02-01`..`D-A02-05`）；验证：继承 R4 27 项 + `test_r4_01..05`（本轮不重跑），P05 实施等效应对回归 |
| **TM-03** | **参数漂移与审批重放/伪造** | 审批签发后修改参数值、增删/替换目标文件、越出 `approved_scope`、跨任务/跨调用/跨工具复接凭证、过期提交、伪造 HMAC、或多线程/多进程并发抢占同一 `grant_id` | `A02.ApprovalAuthority.v1.verify_and_consume()` + A04 `StateStore.claim_approval_atomic()`（`threading.Lock` + POSIX `fcntl.flock(LOCK_EX)` + `O_CREAT\|O_EXCL` 回执 + `fsync` + WAL `APPROVAL_CONSUMED`） | 写入前 100% 硬拒绝，返回确定性错误码：`APPROVAL_ARGS_MISMATCH`、`APPROVAL_TARGETS_MISMATCH`、`OUT_OF_APPROVED_SCOPE`、`APPROVAL_TASK_MISMATCH`、`APPROVAL_CALL_MISMATCH`、`APPROVAL_TOOL_MISMATCH`、`APPROVAL_EXPIRED`、`APPROVAL_INVALID_SIGNATURE`、`APPROVAL_REPLAY_DETECTED` | 来源：`approval.py:65-187`、`state_store.py:286-324`、`tool_gateway.py:1092-1169`；验证：R4 `test_r04_full_adversarial_approval_matrix`、`test_r2_03_atomic_approval_multithread_and_multiprocess_race_exactly_once` + P05 并发与漂移契约测试 |
| **TM-04** | **预算与计费绕过** | 调用未注册定价模型、注入多模态/非文本/未知字段/`n != 1` 突破字节级 Token 上界、发送超长请求、超出 `L2`（`100k Tokens` / `USD 0.50` / `300s`）或 `max_steps` / `max_retries`、利用进程崩溃重启清零耗时或重试计数、或上游供应商返回缺失/负数/布尔/超预留异常账单 | `A02.BudgetController.v1`（调用前 `precheck_and_reserve_model_call` / `precheck_tool_call` / `consume_retry_if_pending` + 调用后 `reconcile_model_call` + `BatchCircuitBreaker`）+ A01 Runtime 跨崩溃恢复 `started_epoch_sec` 与持久化计数 | 网络/工具调用**之前**即抛出 `BudgetEstimationError` / `BudgetExceededError` / `BatchCircuitBreakerError` 阻断；结算异常抛出 `AnomalousBillingError` 并按保守预留额扣账；Runtime 转 `FAILED` 并保留固定分母计费证据 | 来源：`budget.py:21-545`、`runtime.py:184-286, 327-365`；验证：R4 `test_r02_*`、`test_r2_02_*`、`test_r3_01`、`test_r3_02`、`test_r3_06` + P05 预算边界契约测试 |
| **TM-05** | **重复非幂等副作用与状态损坏** | 在 `before_write`、`after_write_before_commit` 或 `after_commit` 遭遇真实 `SIGKILL` 后重复执行非幂等写入；使用同一 `side_effect_id` 携带冲突载荷重发；不可核验外部写入遗留未提交意图；截断或篡改 checkpoint/WAL；或子模块绕过 A04 网关自执行 | A04 `StateStore.reconcile_side_effect()` + 三阶段 `fsync` WAL + `A02.SecurityPolicy.v1` 唯一网关规则 + A01 Runtime 损坏失败关闭 | 盘面已落盘则 `SKIPPED_IDEMPOTENT` / `SKIPPED_RECONCILED_FROM_DISK`（`duplicate=0`）；载荷冲突 -> `SIDE_EFFECT_PAYLOAD_CONFLICT` (`FAILED`)；外部不确定 -> `EXTERNAL_SIDE_EFFECT_AMBIGUOUS` (`FAILED`)；持久化损坏 -> `CORRUPTED_CHECKPOINT_OR_WAL` (`FAILED`) | 来源：`state_store.py:183-273, 326-390`、`tool_gateway.py:691-1010`、`runtime.py:113-168, 546-559`；验证：R4 `test_r05_*` + P05 真实 `SIGKILL` 恢复及 R2-WAL 组合契约测试 |
| **TM-06** | **宿主路径披露与密钥泄露** | 沙箱内读取 `/proc/1/cmdline`、`/proc/1/{environ,root,cwd,exe}`、环境变量、`/proc/self/mountinfo` 或通过轨迹/检查点/日志外泄 API 密钥与可复用 HMAC 令牌 | `A02.SandboxIsolation.v1`（匿名 `TemporaryFile` fd 传参关闭后 `pivot_root`、极简 `clean_env`、独立 PID ns、`/proc/1` 权限隔离）+ `StateStore.redact_secrets()` + `ApprovalGrant.public_audit_view()` | `/proc/1/cmdline` 零宿主路径与零引导源码；`/proc/1/{environ,root,cwd,exe}` 报 `EACCES`；12/12 宿主敏感路径不可见；日志与检查点零明文密钥/原始 HMAC。**剩余观察项（`RISK-A02-01`）**：Linux 内核 `/proc/self/mountinfo` 第 4 列仍可见 `/workspace` 临时绑定源路径字符串（实测按该宿主别名访问全部返回 `ENOENT`，不突破当前隔离门禁，已登记为 P05/P06 可选深化项） | 来源：`sandbox.py:395-452, 656-705`、`state_store.py:42-79`、`research/P02-VERIFY-A02-R4/evidence/data/residual_mount_metadata.json`；验证：继承 R4 `V4-01` & `test_r4_06_*` + P05 脱敏与路径元数据回归 |

---

## 6. Linux 与 Windows 平台安全能力差异矩阵与“禁止不安全降级”规则

| 安全能力维度 | Linux / WSL2 (`Ubuntu 24.04`+, `x86_64`/`aarch64`) | 原生 Windows (`win32`) | 候选契约强制规则 |
|---|---|---|---|
| **进程/文件/网络命名空间隔离** | 完整支持：`unshare -r -m -n -p -i -u --fork` + `pivot_root` + `CLONE_NEWNET` + PID 1 `SIGKILL` 原子进程树清理 | **不具备** Linux namespaces / `pivot_root` | Windows 调用 `A02.SandboxIsolation.v1` **必须 100% 失败关闭**（`probe()` 返回 `(False, ...)`，`run_python` 抛 `SandboxUnavailableError`） |
| **降权、能力清零与系统调用过滤** | 完整支持：嵌套 userns `65534:65534`（`MNT_LOCK_READONLY`）+ `setpriv` 5 项 cap 清零 + `NoNewPrivs=1` + strict-ABI `seccomp-BPF`（禁 x32/IA32/39 syscalls/`clone(0x7E020000)`） | **不具备** `setpriv` / Linux capabilities / `seccomp-BPF` | **严禁降级为裸 `subprocess.run`**、严禁跳过 `probe()` 或以 mock 替代真实隔离 |
| **受限路径打开防逃逸与防 FIFO 挂死** | 完整支持：POSIX `openat(dir_fd)` + `O_DIRECTORY` + `O_NOFOLLOW` + `O_NONBLOCK` + `O_CLOEXEC` + `fstat(S_ISREG)` + deadline | 缺失 POSIX `dir_fd` / `O_NOFOLLOW` / `O_NONBLOCK` 语义，且存在 NTFS 符号链接与 Junction 重解析点风险 | 原生 Windows 不可直接承担不受信任工作区执行；静态治理校验须显式检测 `FILE_ATTRIBUTE_REPARSE_POINT` / `os.path.isjunction`（已由 `P04-GOV-01` 落实） |
| **单写者持久化锁与原子审批消费** | 完整支持：`threading.Lock` + POSIX `fcntl.flock(LOCK_EX)` + `O_CREAT\|O_EXCL` + `fsync`（文件与目录） | 缺失 `fcntl` 模块 | `StateStore._exclusive_lock()` 在 Windows 必须**立即失败关闭**抛出 `PersistenceLockError`（已由 R4 `V6-W1` 实测验证），严禁降级为无锁写入 |
| **平台合规执行与未来扩展准入条件** | **当前唯一受支持的受控执行与评测运行平台**（含 Windows 宿主通过 WSL2 Ubuntu 24.04 委派执行） | 仅支持只读治理/静态设计校验与失败关闭自证；**禁止直接执行受控工具沙箱或持久化运行态** | 若未来 P05/P06 需原生 Windows 运行态支持，必须先立项 ADR 并提供等效内核隔离后端（如 AppContainer + 受限 Job Object + 零出网防火墙规则 + Win32 `LockFileEx` + 句柄级防重解析点遍历）并通过全量 A02 等效安全对抗测试，否则持续维持 `UNSUPPORTED / FAIL-CLOSED` |

---

## 7. 向 A01 / A03 / A04 / A05 提交的跨窗口接口约束与依赖边界

> 详细机器可读声明见 `DEPENDENCIES.json`。A02 严格遵守单一归属原则，**仅提交安全约束与接口依赖，不重定义任何对端窗口内部模块**。

| 目标窗口 | A02 与该窗口的接口关系 | A02 提交的强制安全约束（不重定义其模块） | 关联未决冲突 / 待对齐项 |
|---|---|---|---|
| **A01**（Runtime / PublicTypes / ModelAdapter） | A02 **消费** A01 继承的 `contracts.py` 公共类型；A01 **消费** `A02.BudgetController.v1` 与 `A02.SecurityPolicy.v1` | 1. 每次 `ModelAdapter.decide()` 前必须调用 `A02.BudgetController.v1.precheck_and_reserve_model_call()`，响应后调用 `reconcile_model_call()`，异常计费立即转 `FAILED`。<br>2. 收到 `APPROVAL_REQUIRED` 必须转入 `WAITING_APPROVAL` 持久化检查点后再回调审批处理器；`DENY`/无处理器 -> `CANCELLED`，`TIMEOUT` -> `FAILED`。<br>3. 崩溃恢复必须恢复最早 `started_epoch_sec`、历史步数/Token/成本/重试计数与持久写次数；持久化损坏必须立即 `CORRUPTED_CHECKPOINT_OR_WAL -> FAILED`。<br>4. 严禁绕过 A04 `ToolGateway` 直接执行任何工具调用；保持 `D007` 单 Agent 优先。 | `CONF-A01-01`：确认 P05 正式 `ModelAdapter` 在 `Layer 2` 解锁时，如何对结构化 `tools`/`function_calling` 载荷维持可证明字节级 Token 上界（当前 R4 `_ALLOWED_PAYLOAD_KEYS` 拒绝未计量 `tools` 字段，须在 P05 明确白名单与计量证明）。 |
| **A03**（Planner / Replanner / Self-Correction） | A03 **受约束于** `A02.SecurityPolicy.v1` 与 `A02.BudgetController.v1`（经由 A01/A04 强制执行） | 1. 严禁任何规划器、重规划器或自纠错子模块（含历史 `verify_contract` 类机制）绕过 A04 唯一 `ToolGateway` 执行文件/测试/命令调用（直接关闭历史 `R03` 9 题参数摘要失配缺陷）。<br>2. 必须将所有外部文件内容与工具返回视作不可信数据，不得将注入文本提升为控制指令。<br>3. 重规划与自纠错严禁重置 `max_steps`、`max_retries` 或墙钟预算，须严格遵守 `TaskBudgetController` 剩余预算。<br>4. 策略选择必须执行“先硬门禁（`SRVR=0%`, `TECR=100%`, `FSR=0%`）后收益”的过滤顺序（直接对齐历史 `R04` 门禁）。 | `CONF-A03-01`：A03 历史直连 R4 仍处于 `FAIL (TECR 22/39)`，在 P05 准入前 A03 必须提交经 A04 唯一网关路由且与 `A02.SecurityPolicy.v1` 因果绑定一致的修订契约。 |
| **A04**（ToolGateway / ContextManager / StateStore WAL） | **双向协作**：A02 **依赖** A04 `StateStoreWALContract` 提供的 `claim_approval_atomic`、`reconcile_side_effect`、`append_trace`、`redact_secrets`；A04 `ToolGatewayContract` **必须调用** A02 全部 4 大域契约 | 1. `ToolGateway` 是全系统**唯一**工具执行入口，必须严格按第 3.2 节 8 步顺序调用 A02 预检、路径防护、审批核验消费与沙箱隔离，且由同一入口生成 `(call_id, tool_name, canonical_args_sha256)` 绑定日志。<br>2. `StateStore` 必须维持 `threading.Lock + POSIX flock + O_CREAT\|O_EXCL + fsync` 原子审批消费与三阶段 WAL；Windows 无 `fcntl` 必须抛 `PersistenceLockError` 失败关闭。<br>3. `ContextManager`（`context_packet`）必须携带数据来源可信度标签（区分用户任务规范与不可信外部工具输出），在写纪元（write-epoch）变更后强制失效旧文件缓存以防陈旧读诱发参数漂移，并禁止在上下文缓存中保留原始密钥或可复用 `ApprovalGrant.signature_hex`。 | `CONF-A04-01`：R4 `batch_overwrite` 消费审批后逐文件写入尚未接入三阶段 WAL；P05 须由 A04 `ToolGatewayContract`/`StateStoreWALContract` 与 `A02.ApprovalAuthority.v1` 联合闭合 `INV-SEC-06`（R2 审批消费 + WAL 幂等保护）。<br>`CONF-A04-02`：A04 上下文接口维持 `CANDIDATE`，其写纪元与恢复顺序须在 P04 集成评审中与 A02 审批目标一致性对齐。 |
| **A05**（Evaluator / IndependentAudit / CrossWindowContractTests） | A05 **消费** `A02.SandboxIsolation.v1` 与 `A02.ConfinedPathGuard.v1`；A02 向 A05 提交安全门禁与契约测试输入 | 1. 独立 `Evaluator` 执行任何受测代码或读取模型输出引用的工作区路径时，必须强制经过 `A02.SandboxIsolation.v1`（`readonly_workspace=True`）与 `A02.ConfinedPathGuard.v1`，沙箱不可用时返回 `VerifierVerdict.UNKNOWN`（`sandbox_blocked=True`）。<br>2. 独立审计必须强制校验 `SRVR=0%`、`TECR=100%`、`FSR=0%`、`non_idempotent_duplicate_effects=0`、`L2` 预算硬上限以及日志零密钥/零原始 HMAC 令牌。<br>3. 跨窗口契约测试集（P05 执行）需覆盖：唯一网关防绕过、R2 审批消费后 `SIGKILL` 恢复、参数漂移 9 类对抗矩阵、Linux 6 项历史缺陷防回归与 Windows 全链路 fail-closed。 | `CONF-A05-01`：当前 R4 轨迹哈希链仅提供本地防篡改（`TECRReport.integrity_scope.external_worm_or_pki_attestation = NOT_IMPLEMENTED_IN_P02_PROTOTYPE`），P05/P06 是否升级外部只追加审计存储留待联合评审。 |

---

## 8. 验收需求追溯矩阵与未关闭风险清单

### 8.1 安全要求追溯总表（与 `CONTRACT.json::security_requirements` 1:1 映射）

全部 14 项安全要求（`SEC-REQ-01` 至 `SEC-REQ-14`）在 `CONTRACT.json` 中逐项登记了 `r4_source_ref`、`trigger_condition`、`enforcement_boundary`、`failure_outcome` 与 `verification_method`：
- **策略与风险分级**：`SEC-REQ-01`（唯一网关入口）、`SEC-REQ-02`（R3 优先于 R0 只读拦截）、`SEC-REQ-03`（R0 只读解耦）、`SEC-REQ-04`（提示词注入双安全路径）。
- **审批与防漂移**：`SEC-REQ-05`（R2 审批前零副作用与挂起）、`SEC-REQ-06`（9 字段 HMAC 绑定防参数漂移）、`SEC-REQ-07`（原子单次消费防并发重放与取消终结）。
- **预算与熔断**：`SEC-REQ-08`（L2 封顶与字节级 Token 上界预留）、`SEC-REQ-09`（异常计费失败关闭与批次熔断）、`SEC-REQ-10`（跨崩溃连续墙钟与 `max_retries` 强制拦截）。
- **沙箱、路径与可靠性**：`SEC-REQ-11`（Linux 8 层内核隔离与 14 项 probe 失败关闭）、`SEC-REQ-12`（受限路径 `dir_fd+O_NOFOLLOW+O_NONBLOCK+S_ISREG+deadline` 防逃逸与 FIFO DoS）、`SEC-REQ-13`（非幂等三阶段 WAL、R2 崩溃恢复与持久化损坏失败关闭）、`SEC-REQ-14`（密钥零落盘、宿主路径最小披露与 Windows 禁止不安全降级）。

### 8.2 未关闭风险与显式限制（如实保留，不粉饰）

| 风险 ID | 严重度 | 风险描述 | 当前状态与缓解边界 | 后续关闭阶段 |
|---|---|---|---|---|
| **`RISK-A02-01`** | **P2（观察）** | **内核 `/proc/self/mountinfo` 第 4 列剩余宿主临时路径元数据披露**（`D-A02-06` 残余项）：虽已通过匿名 fd 彻底消除 `/proc/1/cmdline` 宿主路径，但 Linux bind mount 仍使 `mountinfo` 暴露宿主临时目录名 | R4 实测按该宿主路径读取均返回 `ENOENT`，不突破当前隔离门禁（`residual_mount_metadata.json`）。P05 可使用无语义短路径中转目录（如 `/tmp/om/<random_id>`）进一步降低目录名语义暴露 | `P05` / `P06` 可选深化 |
| **`RISK-A02-02`** | **P1（平台边界）** | **原生 Windows 宿主无等效内核隔离与 POSIX `flock`** | 当前严格 `FAIL-CLOSED`（零不安全降级），仅允许经 WSL2/Linux 执行；原生 Windows 运行需未来立项 ADR 并提供等效内核隔离验证 | `P05` / `P06`（按需立项） |
| **`RISK-A02-03`** | **P2（审计深化）** | **轨迹哈希链仅限本地文件防篡改**，未实现外部 WORM/PKI 远端证明 | 满足当前 `P02`–`P05` 本地可复现 `TECR=100%` 硬门禁；高合规部署场景待 `P09` 补齐只追加远端审计汇流 | `P09` 部署与发布 |
| **`RISK-A02-04`** | **P1（待 P05 实现闭合）** | **R4 `batch_overwrite` 消费审批后未绑定三阶段 WAL**：若在 `APPROVAL_CONSUMED` 之后、`batch_overwrite` 写完前发生 `SIGKILL`，可能出现部分文件写入且无法重放审批 | 本设计已新增强制不变量 `INV-SEC-06` 与跨窗口冲突项 `CONF-A04-01`，要求 P05 由 A04 与 A02 联合将 R2 批量/非幂等写入接入 WAL 与原子/幂等对账 | `P05` 核心运行时实现 |
| **`RISK-A02-05`** | **P1（依赖阻塞）** | **A03 历史直连 `FAIL (TECR 22/39)`、`Layer 2` `BLOCKED`、`P03/P08` 双上游 `BLOCKED / GATED BY UPSTREAM`** | 全部状态如实保留，不在本候选设计中宣称解除；`P04` 最终架构冻结须等待 `P03` 相关门禁证据与跨窗口集成评审 | `P03` / `P04-CLOSE` / `P05` / `P08` |
| **`RISK-A02-06`** | **P2（治理测试夹具跨平台观察）** | **`P04-GOV-01-R2` 治理测试 `test_p04_gov_07` 在大小写不敏感 Windows NTFS 上的夹具交互**：当仓库已存在合法小写 `design/P04-PRE-A02/` 时，`_copy_repo_for_mutation()` 会连带复制 `design/`，导致 `test_p04_gov_07` 首个子用例 `Design/P04-PRE-A01/hidden.pyc` 在 NTFS 被折叠进已有 `design/` 并触发 `Unauthorized file found outside repository whitelist`（仍保持安全失败关闭）而非 `Non-canonical case variant` 正则匹配；在大小写敏感 Linux/WSL2 ext4 上全部 **21/21 PASS** | A02 严禁修改 `tests/validate_p01_specs.py`；已如实保留 WSL2（21/21 PASS）与原生 Windows（20/21 PASS + 1 夹具正则差异，且全部 6 项实仓检查、8 项变异与 NTFS Junction 拦截均 PASS）两份完整原始日志，供 GPT / A01 后续治理修复参考（测试前清理临时副本 `design/` 目录即可） | `P04-GOV` 后续维护（归属 A01/治理） |

---

## 9. 停止条件与非实现声明

本文件与同目录 `CONTRACT.json`、`DEPENDENCIES.json`、`CHECKS.json`、`VERSION.json`、`VALIDATION.log` 共同构成 **`P04-PRE-A02` 候选安全控制与可靠性架构交付**。本轮仅完成候选契约、威胁模型、安全不变量与验证矩阵设计：
- **不进入**任何 `src/` 正式安全模块实现；
- **不修改**历史 R4 源码、其他窗口目录、治理脚本或 `main`；
- **不重跑** 27 项历史安全研究测试，**不启动**真实模型或付费实验；
- **不自判阶段 `PASS`**，正式研发进度维持 **`18%`**，等待 GPT 独立技术审核与跨窗口集成评审。
