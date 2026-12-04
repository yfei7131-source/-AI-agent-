# PROJECT Ω-Agent｜P02-PREP-A04 候选接口建议（`CANDIDATE / NOT FROZEN`）

> **文档状态**：`CANDIDATE / NOT FROZEN`（供 `P04` 总体架构与正式接口设计评审参考；本轮**不修改 `src/` 与 `experiments/P02-01/`**，不重复建设 `ToolGateway`、`Sandbox`、`ApprovalAuthority`、WAL 或 `AgentRuntime`）。

---

## 1. 与既有架构边界的集成切面

依据 `ARCHITECTURE.md`（V0.1）与 `experiments/P02-01/runner/`，任务内上下文与状态管理层定位于 **`AgentRuntime`、`ToolGateway`、`StateStore` 与 `ModelAdapter` 之间的无副作用适配层**（不替代任何既有模块职责）：

```mermaid
flowchart LR
  RT[AgentRuntime FSM] -->|1. 校验读缓存| CM[ContextManager 候选]
  RT -->|2. 未命中/写操作| TG[既有 ToolGateway + 沙箱 + 审批]
  TG -->|3. ToolOutcome| CM
  CM -->|4. 落盘不可变原始 Blob| ES[TaskEvidenceStore 任务隔离]
  CM -->|5. 紧凑控制面+数据面信封| MA[既有 ModelAdapter]
  CM <-->|6. 轻量 WorkingStateSnapshot| SS[既有 StateStore 检查点 + WAL]
  MA -->|7. 按需只读检索请求| ES
```

### 明确职责边界（避免重复建设）
- **不做权限/路径/沙箱/审批**：全部由 `ToolGateway` 负责；`ContextManager` 仅记录网关返回的 `status`、`error_code`、`side_effect_id` 与安全审计注释。
- **不做非幂等副作用 WAL 与磁盘对账**：全部由 `StateStore` 负责；`ContextManager` 仅维护只读视图 `side_effect_ledger` 供模型决策与恢复对齐。
- **不做跨任务长期记忆**：`TaskEvidenceStore` 与 `ContextManager` 生命周期严格绑定单一 `task_id`。

---

## 2. MVP 任务内核心候选接口（供 `P04`/`P05` 采纳）

以下接口均已在 `experiments/P02-PREP-A04/context_lab/` 经零依赖原型实测与自动化验证：

### 2.1 结构化契约数据结构

```python
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

TrustLevel = Literal["TRUSTED_SYSTEM", "TRUSTED_TASK_CONTRACT", "UNTRUSTED_TOOL_DATA"]
ErrorCategory = Literal[
    "VALIDATION", "PERMISSION_DENIED", "TRANSIENT_IO", "PERMANENT_FAULT", "BUDGET", "INTEGRITY"
]

@dataclass(frozen=True)
class TaskContract:
    """不可变控制面契约；压缩与工具数据严禁改写其中任意字段。"""
    task_id: str
    title: str
    goal: str
    risk_tier: str                  # R0_READONLY | R1_LOCAL_WRITE | R2_APPROVAL_REQUIRED | R3_FORBIDDEN
    sandbox_mount_mode: str         # READ_ONLY | READ_WRITE
    constraints: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    budget_limits: dict[str, Any]   # 遵循 L2 硬上限（100k Tokens / USD 0.50 / 300s）

@dataclass(frozen=True)
class EvidenceAnchor:
    """派生摘要/事实到不可变原始证据的密码学可验证引用锚点。"""
    evidence_id: str                # 格式: "ev:<task_id>:<seq:04d>"
    task_id: str
    source_sha256: str              # 原始证据 Blob 全量 SHA-256
    locator: str                    # "line:N" | "lines:A-B" | "row:N" | "json_path:$.a.b" | "full"
    excerpt_sha256: str             # locator 解析出切片的 SHA-256
    derivation_rule: str            # 派生规则名称及版本

@dataclass(frozen=True)
class PinnedFact:
    fact_id: str
    key: str
    value: Any
    category: str                   # constraint_evidence | anomaly | schema_rule | code_defect | conflict | side_effect
    anchor: EvidenceAnchor
    trust_level: TrustLevel = "UNTRUSTED_TOOL_DATA"
    pinned: bool = True

@dataclass(frozen=True)
class StructuredToolError:
    error_code: str
    category: ErrorCategory
    retryable: bool
    message: str                    # 已脱敏且长度受限
    evidence_id: str | None = None
    recovery_hint: str | None = None

@dataclass(frozen=True)
class StructuredToolCallInput:
    call_id: str
    task_id: str
    step: int
    tool_name: str
    arguments: dict[str, Any]
    mutates: bool = False
    target_path: str | None = None
    side_effect_id: str | None = None
    args_sha256: str = ""

@dataclass
class StructuredToolResultEnvelope:
    call_id: str
    task_id: str
    step: int
    tool_name: str
    status: str                     # OK | ERROR | DENIED | APPROVAL_REQUIRED | SKIPPED_IDEMPOTENT | CACHE_HIT
    content_format: str             # json | csv | code | text | structured
    raw_bytes: int
    raw_sha256: str | None
    evidence_id: str | None
    truncated: bool
    inline_preview: str             # 受限于 inline_truncation_bytes
    derived_summary: dict[str, Any]
    extracted_fact_ids: list[str] = field(default_factory=list)
    error: StructuredToolError | None = None
    side_effect_id: str | None = None
    trust_level: TrustLevel = "UNTRUSTED_TOOL_DATA"
    injection_signals: list[str] = field(default_factory=list)
    cache_hit: bool = False

@dataclass(frozen=True)
class EvidenceSlice:
    evidence_id: str
    task_id: str
    source_sha256: str
    locator: str
    content: str
    byte_count: int
    total_lines: int
    excerpt_sha256: str
    trust_level: TrustLevel = "UNTRUSTED_TOOL_DATA"
    retrieval_latency_ms: float = 0.0
```

### 2.2 `TaskEvidenceStoreProtocol`（任务隔离不可变证据库 + 按需读取）

```python
class TaskEvidenceStoreProtocol(Protocol):
    """严格按 task_id 隔离的不可变原始证据库；跨任务访问必须 fail-closed 抛出 CrossTaskAccessError。"""

    task_id: str

    def put_raw(
        self,
        *,
        step: int,
        call_id: str,
        tool_name: str,
        source_ref: str,
        payload: Any,
        content_format: str | None = None,
    ) -> tuple[Any, str]: ...

    def fetch_lines(self, evidence_id: str, start_line: int, end_line: int, max_bytes: int = 2048) -> EvidenceSlice: ...
    def search(
        self, evidence_id: str, query: str, *, max_hits: int = 5, context_lines: int = 1, max_bytes: int = 2048
    ) -> list[EvidenceSlice]: ...
    def query_json(self, evidence_id: str, json_path: str, max_bytes: int = 2048) -> EvidenceSlice: ...
    def query_csv_row(self, evidence_id: str, row_number: int) -> EvidenceSlice: ...
    def verify_anchor(self, anchor: EvidenceAnchor, expected_substring: str | None = None) -> tuple[bool, str]: ...
    def export_manifest(self) -> dict[str, Any]: ...
    def restore_from_manifest(self, manifest: dict[str, Any]) -> None: ...
```

### 2.3 `ContextManagerProtocol`（任务内上下文编排、读缓存与快照重建）

```python
class ContextManagerProtocol(Protocol):
    """位于 AgentRuntime 与 ModelAdapter 之间的任务内上下文与状态管理器。"""

    def check_read_cache(self, call: StructuredToolCallInput) -> StructuredToolResultEnvelope | None:
        """仅命中未修改的只读工具调用；写操作（mutates=True）必须按 write_epoch 精确失效缓存。"""
        ...

    def record_tool_result(
        self,
        *,
        call: StructuredToolCallInput,
        status: str,
        raw_output: Any,
        error: StructuredToolError | None = None,
        duration_ms: float = 0.0,
    ) -> StructuredToolResultEnvelope: ...

    def build_model_context(self) -> dict[str, Any]:
        """输出严格分离 control_plane（不可变）与 data_plane（nonce 封装、non-executable）的模型上下文。
        超出硬字节上限且无法在不丢失不可变约束前提下压缩时，必须显式抛出 PinnedBudgetOverflowError。
        """
        ...

    def export_snapshot(self) -> dict[str, Any]:
        """导出含 snapshot_sha256 与 evidence_manifest 的轻量恢复快照，供既有 StateStore.save_checkpoint 落盘。"""
        ...

    @classmethod
    def restore_from_snapshot(
        cls, snapshot: dict[str, Any], store_root: Any, explicit_secrets: list[str] | None = None
    ) -> "ContextManagerProtocol":
        """冷重启恢复并 fail-closed 核验 snapshot_sha256、全部磁盘证据 Blob 哈希及锚点一致性。"""
        ...
```

### 2.4 与 `ModelAdapter` / `StateStore` 的最小改造建议（留待 `P04`/`P05` 实施）
1. **`ModelAdapter.decide(...)` 输入升级**：将当前 `observations: list[dict[str, Any]]`（以及 `OpenAICompatibleHTTPAdapter` 内部硬编码的 `observations[-6:]`）替换为结构化 `context_packet: dict[str, Any]`（由 `ContextManager.build_model_context()` 统一构造），同时保留对只读内建元动作 `RETRIEVE_EVIDENCE`（调用 `TaskEvidenceStore` 而不产生外部工具副作用）的扩展位。
2. **`StateStore.save_checkpoint(...)` 瘦身**：检查点不再嵌入全量原始 `observations` 列表，改为存储 `context_manager.export_snapshot()`（实测体积较机制 A 降低 `88.93%`），原始大输出统一由 `TaskEvidenceStore` 一次写入、按 SHA-256 引用。
3. **`ToolGateway` 元数据补充**：`TOOL_SCHEMAS` 已有 `mutates: bool`，后续只需在 `P04` 明确区分“严格只读（`mutates=False`）”与“可能产生间接磁盘副作用的命令执行（`may_mutate=True`，如 `run_unittest`）”，即可保证读缓存 100% 零陈旧读。

---

## 3. `P06` 延后能力预留接口与准入门禁（本轮零开发）

以下接口仅为架构预留占位，**严禁在 `P05` MVP 闭环验收前提前实现**：

1. **MCP 外部工具协议适配器（`MCPEvidenceAdapterProtocol`）**
   - **最小契约**：`normalize_mcp_result(call: StructuredToolCallInput, mcp_content_blocks: list[dict[str, Any]]) -> StructuredToolResultEnvelope`
   - **强制约束**：所有 MCP 返回强制标注 `trust_level="UNTRUSTED_TOOL_DATA"`、走 `TaskEvidenceStore` 截断入库、仍由 `ToolGateway` 执行风险定级与审批门禁。
2. **可选语义检索 / RAG 钩子（`DeferredSemanticRetrieverHook`）**
   - **最小契约**：`retrieve_anchored_slices(task_id: str, query: str, top_k: int, max_bytes: int) -> list[EvidenceSlice]`
   - **准入条件**：仅当单任务证据规模导致线性搜索 `P95 > 50 ms` 或关键词/结构召回不足，且等成本对照实验证明统计显著净增益后方可启用；输出必须带 `EvidenceAnchor`。
3. **浏览器与 GUI 产物钩子（`DeferredBrowserArtifactHook`，对应 `A07`）**
   - **最小契约**：`ingest_dom_or_screenshot(task_id: str, url: str, dom_text: str, screenshot_bytes: bytes | None) -> StructuredToolResultEnvelope`
   - **准入条件**：独立沙箱 + 网页内容零信任隔离 + 遇 CAPTCHA/人机校验强制 `BLOCKED` 不绕过。
4. **跨任务长期记忆钩子（`DeferredLongTermMemoryHook`，对应 `A06`）**
   - **最小契约**：
     - `query_authorized_memory(namespace: str, query: str, max_bytes: int) -> list[dict[str, Any]]`（强制返回 `trust_level="UNTRUSTED_TOOL_DATA"` 与来源任务/时间元数据）
     - `purge_namespace(namespace: str) -> None`（支持用户可查看、可删除）
   - **准入条件**：`A05` 任务内状态恢复与跨任务零泄露长期稳定；显式用户授权开关；关闭时可零退化回退至纯任务内运行；须与 `P03` 上游 `PROJECT Ω` 真实记忆机制对齐后再冻结实现。
