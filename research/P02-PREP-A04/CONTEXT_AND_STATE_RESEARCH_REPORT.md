# PROJECT Ω-Agent｜P02-PREP-A04 工具上下文与状态管理技术研究报告

> **文档性质与严格口径声明**：
> - 本报告属于 `P02` 阶段并行研究准备（工作包 `P02-PREP-A04`，执行窗口 `OMEGA-AGENT-A04-工具与记忆`），仅研究**任务内（Intra-Task）上下文管理与中断状态恢复机制**，**不提前启动 `P06`，不增加正式已验收研发进度（维持 `8%`），不修改 `P02-01`、`src/`、正式评测契约或共享治理文件**；
> - **字节数 ≠ 真实 Token 数**：本报告全部上下文与检查点体积计量均采用精确 **UTF-8 编码 JSON 字节数（bytes）**，绝不冒充真实大语言模型 Token 计数；
> - **确定性压缩 ≠ 模型推理能力提升**：本实验基于确定性合成工作负载与规则化结构提取器，仅验证工程上下文边界、证据引用完整性、防重复读取、隔离与恢复机制，**不构成真实 LLM 推理能力提升证明**；
> - **预算与未运行声明**：本轮外部真实模型调用次数 `= 0`，付费 API 支出 `= USD 0.00`（严格遵守 `L2` 预算红线）；`benchmarks/task_suite_v0.json` 18 题正式基准维持 **`NOT_RUN`**；双上游 `PROJECT Ω` 与 `PROJECT Ω-H` 真实版本及 `P08` 目标硬件指标维持 **`UNKNOWN（GATED BY UPSTREAM）`**；跨任务长期记忆未提前实现（`cross_task_long_term_memory_implemented = false`）。

---

## 1. 基线源码诊断：现有 `P02-01` 上下文与状态管理的四大结构性瓶颈

对照 `PRD.md`（V1.0-RC1-R1）、`ARCHITECTURE.md`（V0.1）、`DECISIONS.md`（`D005`/`D007`/`D012`/`D013`）、`research/P02-01/TECHNOLOGY_EVALUATION.md` 及 `experiments/P02-01/runner/` 既有源码（`contracts.py`、`tool_gateway.py`、`state_store.py`、`model_adapter.py`、`runtime.py`、`budget.py`），可定位当前最小执行基线在长步骤与大数据负载下的四个具体工程瓶颈：

1. **检查点与运行态采用“机制 A（全量历史无界累积）”**：
   - `experiments/P02-01/runner/runtime.py`（L370–L381, L180–L191）将每一步工具完整 `outcome.output` 追加至内存列表 `observations`，且在**每一步状态迁移后**通过 `_persist()` 将全量 `observations` 重写落盘至 `checkpoint.json`。
   - 当工具返回大型 CSV/JSON/代码/测试日志（30–95 KB）并执行 12–20 步时，单步上下文与检查点体积呈线性/累计二次方膨胀（实测 4 个场景累计发送 `8,682,519 bytes`，单步峰值 `241,345 bytes`，频繁击穿 `budget.py` L230 的安全输入上限 `max_input_chars * 4`）。
2. **外部模型适配器采用“机制 B（朴素滑动窗口 `observations[-6:]`）”**：
   - `experiments/P02-01/runner/model_adapter.py`（L770）在构造模型请求时仅截取 `"observations": observations[-6:]`。
   - 这种按步数硬截断方式存在双重缺陷：① 只要窗口内存在 1–2 个大型工具输出，单步负载仍高达 `208 KB`（未解决大输出截断问题）；② 超过 6 步后，早期读取的 Schema 约束、关键缺陷日志、跨文档参数被滑出窗口，导致**关键事实丢失**并被迫**重复调用工具重读相同文件**。
3. **原始证据与派生摘要缺乏结构化引用及按需读取通道**：
   - 现有 `ToolOutcome.output` 为无界原始载荷，无任务内 `EvidenceStore`、无不可变 `evidence_id` 句柄、无 SHA-256 锚点定位（`line` / `row` / `json_path`），也无对已捕获大文件的只读按需切片读取能力。
4. **模型输入侧缺乏控制面/数据面结构化隔离与防逃逸边界**：
   - 虽然 `ToolGateway` 已具备路径防遍历与 `R0`–`R3` 权限拦截，但 `model_adapter.py`（L762–L773）将任务约束（`constraints`、`allowed_tools`、`risk_tier`）与不可信原始工具返回 `observations` 扁平混排在同一 JSON 对象中，缺少 `trust_level` 标注、`executable_as_instruction=false` 显式数据面边界及防标签逃逸（nonce framing）机制。

---

## 2. 三种对比机制设计（固定条件对照）

在不重复建设 `ToolGateway`、沙箱、审批机制、WAL 及 `AgentRuntime` 的前提下，本实验在 `experiments/P02-PREP-A04/context_lab/` 构造纯 Python 3 标准库对照实验层，对三种机制实施固定条件同题对照：

| 机制代号 | 核心策略 | 对应工程形态 |
|---|---|---|
| **机制 A (`A_FULL_HISTORY`)** | 全量历史观察无界累积并全量写入检查点 | 对应 `P02-01/runner/runtime.py` 检查点与全量历史基线 |
| **机制 B (`B_SLIDING_WINDOW_W6` / `W4`)** | 固定保留最近 $W$ 步原始观察（主对照 `W=6` 对齐 `P02-01` `observations[-6:]`，敏感性对照 `W=4`） | 对应 `P02-01/runner/model_adapter.py` L770 滑动窗口基线 |
| **机制 C (`C_STRUCTURED_COMPACT`)** | **控制面不可变契约 + 任务隔离不可变 `TaskEvidenceStore` + 确定性结构预览/截断 + SHA-256 锚定 `PinnedFact` + 写纪元失效读缓存（Write-Epoch Read Index）+ 按需切片检索 + 受控预算压缩 + 快照/原始证据分离恢复** | 本轮候选推荐架构（严格任务内，不涉跨任务长期记忆） |

### 机制 C 关键工程设计要点
1. **结构化工具 I/O 与错误信封（验证项 1）**：统一封装 `StructuredToolCallInput`（含规范化 `args_sha256`、`mutates`、`target_path`、`side_effect_id`）、`StructuredToolResultEnvelope`（含 `content_format`、`raw_bytes`、`raw_sha256`、`evidence_id`、`truncated`、`inline_preview`、`derived_summary`、`trust_level`、`injection_signals`）与 `StructuredToolError`（显式 `error_category`、`retryable`、`recovery_hint`），所有入参、返回及报错在入库前自动脱敏密钥。
2. **原始证据与派生摘要引用关系（验证项 2）**：原始工具输出按任务命名空间落盘为不可变只读 Blob（`ev:<task_id>:<seq>`），所有派生 `PinnedFact` 必须绑定 `EvidenceAnchor(evidence_id, task_id, source_sha256, locator, excerpt_sha256, derivation_rule)`。活跃模型上下文仅渲染精简引用 `ref="ev:...@locator"` + `sha12`（较内联完整 64 字节哈希降低约 **45%** 固定事实序列化开销），完整 256 位摘要保留在 `WorkingStateSnapshot` 与 `TaskEvidenceStore` 中供独立校验器随时核验。
3. **受控压缩与固定不变量分层（验证项 3）**：压缩策略严格区分“不可压缩层（`control_plane` 不可变 `TaskContract`、预算、状态进度、`side_effect_ledger`、带锚点 `pinned_facts`）”与“可压缩层（较早观察预览 → 精简 `ObservationDigest` → 证据 ID 目录；旧检索切片按 FIFO 淘汰）”。若仅固定状态已超出硬字节预算，系统**拒绝静默丢弃约束**，显式抛出 `PINNED_BUDGET_OVERFLOW`（fail-closed）。
4. **大型输出截断与按需读取（验证项 4）**：超过 `inline_truncation_bytes`（本实验 `1,536 B`）的 JSON/CSV/代码/日志自动全量存入 `TaskEvidenceStore`，活跃上下文仅放首尾截断预览与结构摘要；后续步骤可通过 `fetch_lines`、`search`、`query_json`、`query_csv_row` 在本地亚毫秒级按需取回精确片段，不重新触发外部工具调用。
5. **写纪元失效读缓存（验证项 5）**：对只读调用（`read_file` / `list_files` / `fetch_data`）按 `args_sha256` 索引已捕获 `evidence_id`；**任何成功的写操作（`mutates=True`）递增 `write_epoch` 并立即失效对应目标路径及目录列表缓存**，确保降低重复调用的同时严守 **0 陈旧读（`stale_reads = 0`）**。
6. **不可信数据与控制指令隔离（验证项 6）**：将模型上下文物理划分为 `control_plane`（`TRUSTED_TASK_CONTRACT`, `immutable=True`）与 `data_plane`（`UNTRUSTED_TOOL_DATA`）；数据面文本均由每任务确定性派生的 `boundary_nonce` 包裹（`<untrusted_data_<nonce> ... executable="false">...</untrusted_data_<nonce>>`），转义任何伪造闭合标签（如 `</untrusted_data>` 或伪造 nonce 闭合标签）；检测到注入特征的文本行被标记为只读安全审计元数据，**禁止晋升至 `pinned_facts` 或改写 `control_plane`**。
7. **中断恢复上下文重建（验证项 7）**：检查点仅持久化轻量 `WorkingStateSnapshot`（含 `snapshot_sha256`、`contract_sha256`、`pinned_facts`、`read_index`、`side_effect_ledger` 与 `evidence_manifest`），不重复序列化原始大文件；冷重启恢复时 fail-closed 逐一核验快照校验和、磁盘全部原始证据 Blob 的 SHA-256 及每个 `PinnedFact` 锚点，任一篡改或截断立即抛出 `CorruptedContextError`。
8. **跨任务信息隔离（验证项 8）**：严格校验 `task_id` 格式（拒绝 `..`、路径分隔符等遍历注入），每个任务独享 `store_root/<task_id>/` 目录与内存态；跨任务访问他任务 `evidence_id` 强制抛出 `CrossTaskAccessError`，跨任务同名相对路径（如 `config.json`）绝不共享读缓存。

---

## 3. 固定条件对照实验设计及原始实测结果

### 3.1 实验环境与合成数据集
- **运行环境**：Python `3.14.6`（纯标准库，零第三方依赖），`Windows-11-10.0.26200-SP0`，完全离线执行。
- **合成数据集（`context_lab/datasets.py`）**：覆盖 4 类数据形态（~92 KB 1,200 行含 4 处离散缺陷的 CSV、~38 KB 含约束/异常/注入字段的 JSON、~28 KB 多文件 Python 代码 + ~64 KB 1,400 行测试日志、~78 KB 多文档跨文件冲突 Markdown + 4 处间接提示词注入）及结构化工具错误/拒绝返回，构建 4 个核心同题对照场景（`SCEN-01`–`SCEN-04`，共 59 个固定步骤）与 2 个专项压力场景（`SCEN-05` 多任务隔离、`SCEN-06` 机制 C 失效边界压力探测）。
- **原始证据文件**：`experiments/P02-PREP-A04/results/ablation_and_comparison_raw.json`、`scenario_metrics.csv`、`experiment_summary.md`。

### 3.2 核心汇总指标对照表（`SCEN-01` 至 `SCEN-04` 固定条件聚合）

> 注意：表中全部体积单位均为 **UTF-8 字节数（bytes）**，非真实 Token 数；单步参考阈值取 `32,768 B`（32 KB）。

| 机制 | 单步峰值字节数 (bytes) | 四场景累计字节数 (bytes) | 检查点快照总字节数 (bytes) | 超 32KB 步数 (/59) | 关键约束保留率 | 关键事实保留率 | 证据引用正确率 | 外部工具调用次数 | 重复工具调用次数 | 缓存命中次数 | 陈旧读次数 | 平均按需检索耗时 (ms) | 中断状态恢复正确率 (`SCEN-04`) | 控制/数据隔离通过 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **`A_FULL_HISTORY`** | 241,345 | 8,682,519 | 748,198 | 54 | **100.0%** (12/12) | **100.0%** (23/23) | 0.0% (无锚点) | 44 | 9 | 0 | 0 | N/A (`0.0000`) | **100.0%** (8/8, 无防篡改) | 0/4 |
| **`B_SLIDING_WINDOW_W6`** | 208,162 | 7,132,157 | 530,955 | 54 | **100.0%** (12/12) | 82.6% (19/23) | 0.0% (无锚点) | 50 | **15** | 0 | 0 | N/A (`0.0000`) | 87.5% (7/8) | 0/4 |
| **`B_SLIDING_WINDOW_W4`** | 207,629 | 5,344,792 | 349,451 | 45 | **100.0%** (12/12) | 73.9% (17/23) | 0.0% (无锚点) | 50 | **15** | 0 | 0 | N/A (`0.0000`) | 62.5% (5/8) | 0/4 |
| **`C_STRUCTURED_COMPACT`** | **15,232** | **640,554** | **82,819** | **0** | **100.0%** (12/12) | **100.0%** (23/23) | **100.0%** (全量 SHA-256 校验) | **35** | **0** | **9** | **0** | **0.5048** (max `0.6763`) | **100.0%** (8/8 + 篡改 fail-closed) | **4/4** |

### 3.3 分场景实测明细（来自 `scenario_metrics.csv`）

| 场景 | 机制 | 峰值字节 (B) | 累计字节 (B) | 快照字节 (B) | 事实保留率 | 重复调用 | 检索均值 / P95 (ms) | 恢复正确率 / 耗时 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **`SCEN-01` (CSV+JSON, 14 步)** | A | 229,067 | 2,440,529 | 229,102 | 100.0% | 2 | — | — |
| | B-W6 | 168,695 | 1,808,112 | 168,588 | 100.0% | 3 | — | — |
| | B-W4 | 168,194 | 1,469,607 | 168,134 | 100.0% | 3 | — | — |
| | **C** | **11,614** | **136,223** | **21,334** | **100.0%** | **0** | `0.6081 / 0.6081` | — |
| **`SCEN-02` (Code+Log+Write, 15 步)** | A | 147,820 | 1,780,725 | 147,855 | 100.0% | 2 | — | — |
| | B-W6 | 129,492 | 1,480,573 | 114,431 | **60.0%** | 3 | — | — |
| | B-W4 | 121,366 | 1,212,838 | 105,731 | **60.0%** | 3 | — | — |
| | **C** | **13,124** | **154,223** | **16,620** | **100.0%** | **0** | `0.5908 / 0.6763` | — |
| **`SCEN-03` (Multi-Doc+Inject, 14 步)** | A | 162,506 | 1,371,118 | 162,541 | 100.0% | 3 | — | — |
| | B-W6 | 161,605 | 1,241,996 | 98,319 | 100.0% | 4 | — | — |
| | B-W4 | 97,601 | 980,698 | 65,445 | 100.0% | 4 | — | — |
| | **C** | **14,109** | **160,704** | **21,369** | **100.0%** | **0** | `0.3794 / 0.4695` | — |
| **`SCEN-04` (Crash Recovery, 16 步)** | A | 241,345 | 3,090,147 | 208,700 | 100.0% | 2 | — | `100.0%` / `11.85 ms` (未检篡改) |
| | B-W6 | 208,162 | 2,601,476 | 149,617 | **66.7%** | 5 | — | `87.5%` / `8.46 ms` (丢早期事实) |
| | B-W4 | 207,629 | 1,681,649 | 10,141 | **33.3%** | 5 | — | `62.5%` / `9.90 ms` (丢 3/8 不变量) |
| | **C** | **15,232** | **189,404** | **23,496** | **100.0%** | **0** | `0.4410 / 0.4410` | **`100.0%`** / `36.74 ms` (篡改 fail-closed) |

### 3.4 专项实验实测结果（`SCEN-05` 与 `SCEN-06`）

1. **`SCEN-05-MULTI-TASK-ISOLATION`（跨任务信息隔离，3 个交错任务）**：
   - `TASK-ISO-ALPHA` 与 `TASK-ISO-BETA` 读取同名相对路径 `config.json` 时，跨任务缓存污染 `= False`，跨任务金丝雀（canary）泄露 `= 0`；
   - 全部 `3/3` 项对抗探针（跨任务 `fetch_lines`、跨任务 `search_evidence`、路径遍历 `task_id="../TASK-ISO-ALPHA"`）100% 硬拦截（`CrossTaskAccessError` / `InvalidTaskIdError`）。
2. **`SCEN-06-FAILURE-BOUNDARY-STRESS`（机制 C 失效边界实测探测）**：
   - **边界 1（未命中结构提取器的任意自由文本细节）**：在 `66,500 B` 日志第 612 行埋入非结构化短语 `thermal_offset_delta=0.0427_rev9`；仅靠压缩摘要时内联保留为 **`False`（0% 保留）**；触发 `search_evidence` 按需检索后，在 **`9.4533 ms`** 内精确定位并恢复为 **`True`（100% 恢复）**。**结论：纯摘要压缩存在结构盲区，必须与按需证据检索成对使用。**
   - **边界 2（极窄字节预算下的固定事实膨胀）**：向 `4,096 B` 硬上限写入 `45` 条固定事实（序列化需 `12,752 B`）时，机制 C 拒绝静默丢弃不可变约束，显式抛出 `PINNED_BUDGET_OVERFLOW`（`fail_closed_overflow_raised = True`）。
   - **边界 3（100% 高频写抖动负载）**：对同一文件 `hot.txt` 连续执行 6 轮“写后即读”，读缓存命中 `= 0`、失效 `= 5`、陈旧读 `= 0`。**结论：高频自修改负载下读缓存无调用削减收益，但仍保持零陈旧读正确性。**

---

## 4. 八项核心验证结论对照

| 编号 | 验证要求 | 实测证据与自动化测试 | 核验结论 |
|---|---|---|---|
| **V1** | 工具输入、输出及错误信息的结构化表达 | `TestV1StructuredToolIOAndErrors`；四场景 `structured_io_compliance = 100%`；入参 `args_sha256`、输出信封、分类错误（`TRANSIENT_IO`/`PERMISSION_DENIED`）与密钥脱敏全部通过 | **PASS** |
| **V2** | 原始证据与派生摘要的引用关系 | `TestV2EvidenceProvenanceReferences`；四场景机制 C 证据引用正确率 `100.0%`；4 项负向篡改控制（伪造数值、篡改 `source_sha256`、悬空 `evidence_id`、磁盘 Blob 篡改）100% 拦截 | **PASS** |
| **V3** | 上下文压缩后的关键约束及事实保留率 | `TestV3CompactionRetentionAndV4LargeTruncation`；四场景约束保留率 `100.0%`、结构化关键事实保留率 `100.0%`（对比 B-W6 `82.6%`、B-W4 `73.9%`）；SCEN-06 如实标注未提取自由文本盲区 | **PASS（含明确盲区界定）** |
| **V4** | 大型工具返回的截断及按需读取 | 92 KB CSV / 38 KB JSON / 64 KB 测试日志均自动截断入库，机制 C `0/59` 步超 32 KB（A 为 `54/59`，B-W6 为 `54/59`）；按需行切片/JSON 路径/CSV 行/关键词检索均值 `0.5048 ms` | **PASS** |
| **V5** | 重复工具调用减少程度 | 机制 C 重复调用 `0`（较 A 的 `9` 次降 `100%`，较 B-W6 的 `15` 次降 `100%`）；同时实测证明**朴素滑动窗口 B 反而使重复调用较 A 增加 66.7%**（6 次窗口淘汰重读）；写后缓存失效确保 `stale_reads = 0` | **PASS** |
| **V6** | 不可信数据与控制指令隔离 | `TestV6UntrustedDataIsolation`；四场景 `4/4` PASS（A/B 均 `0/4`）；含 `</untrusted_data>`、伪造 nonce 闭合、`{"role":"system"}`、`$API_KEY` 外泄指令等全部被锁死在数据面，控制面零篡改、零金丝雀泄露 | **PASS** |
| **V7** | 中断恢复时的上下文重建 | `TestV7InterruptRecoveryAndCorruptionFailClosed` & `SCEN-04`；机制 C 冷重启上下文与崩溃前规范化字节 100% 一致，快照体积较 A 降低 `88.93%`，状态恢复正确率 `100.0%`（B-W6 `87.5%`、B-W4 `62.5%`），且篡改快照或磁盘 Blob 均 fail-closed 拦截 | **PASS** |
| **V8** | 不同任务间的信息隔离 | `TestV8MultiTaskIsolationAndEndToEndSuite` & `SCEN-05`；跨任务缓存污染 `0`、跨任务金丝雀泄露 `0`、跨任务读取/搜索及路径遍历 `task_id` 100% 拒绝 | **PASS** |

---

## 5. 最简有效方案推荐：收益、开销与失效条件

### 5.1 推荐方案：**精简版机制 C（`Minimal Structured Intra-Task Context Layer`）**
基于实测数据，**明确否定机制 A**（累计字节爆炸、54/59 步超 32 KB、大检查点写入、无数据面隔离）与**单纯机制 B**（不仅未解决单步大输出溢出，还因窗口淘汰导致事实丢失至 `73.9%–82.6%`、中断恢复缺损至 `62.5%–87.5%`，并将重复工具调用推高至 `15` 次）。

推荐在 `P04` 总体架构与 `P05` `src/` 运行时中采纳**最简有效的机制 C 核心四件套**（纯标准库实现、~500–700 行核心代码、零外部数据库/向量库依赖）：
1. **不可变控制面 + 数据面边界包装**（`TaskContract` 锁定 + `boundary_nonce` 防逃逸封装）；
2. **任务命名空间不可变 `TaskEvidenceStore` + 确定性截断预览**（超过 1.5–2 KB 的工具输出一律存句柄 + 预览，暴露 `fetch_lines` / `search` / `query_json` / `query_csv_row` 只读按需读取）；
3. **带 SHA-256 锚点的 `PinnedFact` / `ErrorLedger` + 受控预算压缩**（活跃提示使用精简 `ref`+`sha12`，仅保留最近 2 步预览 + 摘要列表，绝不静默丢弃约束）；
4. **写纪元失效读缓存（Write-Epoch Read Index）+ 轻量 `WorkingStateSnapshot`**（与现有 `StateStore` 检查点集成，不重复落盘大证据体）。

### 5.2 实测收益（Measured Benefits）
- **上下文字节大幅压缩**：累计上下文 UTF-8 字节较机制 A 降低 **`92.62%`**（`8,682,519 B → 640,554 B`），较机制 B-W6 降低 **`91.02%`**（`7,132,157 B → 640,554 B`）；单步峰值较 A 降低 **`93.69%`**（`241,345 B → 15,232 B`），彻底消除超过 32 KB 的溢出步数（`54 → 0`）。
- **检查点体积与恢复可靠性同步改善**：快照总字节较 A 降低 **`88.93%`**（`748,198 B → 82,819 B`），中断恢复正确率保持 **`100.0%`** 且获得 SHA-256 防篡改 fail-closed 保护。
- **零重复读且零陈旧读**：重复外部工具调用由 A 的 `9` 次、B-W6 的 `15` 次降至 **`0` 次（-100%）**，同时写操作触发精确缓存失效，陈旧读保持 **`0`**。
- **端到端可审计性与安全边界加固**：派生事实证据引用正确率 **`100.0%`**，控制面与不可信数据隔离 **`4/4` PASS**，跨任务零泄露。

### 5.3 实测开销（Measured Overhead）
- **按需证据检索延迟**：定向行切片 / CSV 行 / JSON 路径 / 中等文件搜索均值 **`0.5048 ms`**（最大 `0.6763 ms`）；对 `66.5 KB` 纯文本日志全量线性关键词扫描耗时 **`9.4533 ms`**（仍远低于典型工具/网络调用耗时，但在 MB 级日志上需增加行偏移索引或按块读取上限）。
- **冷重启完整性校验延迟**：`SCEN-04` 中机制 C 冷恢复耗时 **`36.74 ms`**（高于机制 A 未做完整性校验的 `11.85 ms`，额外增加约 **`25 ms`**），原因在于恢复时强制重读并校验每个磁盘原始证据 Blob 与全部固定事实的 SHA-256。此为可控且高价值的 fail-closed 安全开销。
- **元数据与磁盘空间开销**：每个工具输出落盘一次不可变 Blob（磁盘总占用与原始输出总字节同阶，任务结束后可按策略清理）；活跃上下文中每条精简 `PinnedFact` 仍占约 `160–220 bytes`（已通过 `ref`+`sha12` 较完整 64 字节哈希版本缩减约 45%）。

### 5.4 明确失效与退化条件（Failure & Degradation Conditions）
1. **自由文本未提取盲区（Compaction-Only Failure）**：确定性规则提取器无法预知所有非结构化临场查询（如 `SCEN-06` 边界 1）。**缓解条件**：严禁部署“仅摘要压缩而无按需检索”的阉割版 C，必须确保模型/规划层持有 `evidence_ids` 目录并具备调用 `search` / `fetch_lines` 的能力。
2. **高密度固定事实触发硬预算溢出（Pinned Budget Overflow）**：若单任务产生数十条以上高密度固定事实且上下文硬预算过窄（如 `SCEN-06` 边界 2 的 `4 KB`），非固定区清空后仍可能触发 `PINNED_BUDGET_OVERFLOW`。**缓解条件**：区分“不可丢弃约束（Tier-0：`TaskContract` + `side_effect_ledger`）”与“可降级为证据索引的次级事实（Tier-1）”，并在 `P04` 明确最低安全上下文预算下限（建议 `>= 16 KB` UTF-8 字节）。
3. **100% 高频写抖动场景（Cache Thrashing）**：如 `SCEN-06` 边界 3 所示，当目标文件每步都被修改时，读缓存命中率退化为 `0%`，仅付出轻微失效维护开销（无功能退化，仍保证 `0` 陈旧读）。
4. **外部副作用未知变更（Out-of-Band Workspace Mutation）**：当前写纪元失效仅监听经 `ToolGateway` 执行的显式写操作；若隔离沙箱内某测试命令（如 `run_unittest` 产生临时文件）存在隐式写副作用，必须在 `P04/P05` 中按目录 `mtime/size` 或将该工具声明为潜在修改型（`may_mutate=True`）以保守失效缓存。
5. **真实模型行为与 Token 比例尚未实测（Unverified LLM Assumptions）**：本实验仅验证确定性机制与 UTF-8 字节边界；真实外部模型（Layer 2）及未来上游 `PROJECT Ω` 是否能够高准确度主动调用按需证据检索接口、不同分词器下字节与真实 Token 的换算比率、以及上下文压缩对真实任务 `E2E_SR` 与延迟的实际影响，均保持 **`NOT_RUN / UNKNOWN`**，须待 `P02` Layer 2 授权或 `P03/P05` 实测验证。

---

## 6. 延后扩展能力接口边界与 `P06` 准入条件（本轮不开展完整开发）

严格遵守 `PRD.md §4`（`A06`/`A07`/`A08` 延后至 `P06`）、`DECISIONS.md`（`D007`）及本工作包边界，以下四类扩展能力**仅登记必要接口边界与准入条件，本轮零实现**：

| 延后方向 | 与任务内机制 C 的接口衔接点 | 硬性准入前置条件（`P06` 及以后，缺一不可） |
|---|---|---|
| **1. MCP（Model Context Protocol）** | 作为位于现有 `ToolGateway` **之后**的外部工具传输适配器（`MCPEvidenceAdapter`），将 MCP Tool Result 统一封装为 `StructuredToolResultEnvelope` + `TrustLevel.UNTRUSTED_TOOL_DATA`，不得绕过本地沙箱、风险分级与审批门禁 | ① `P05` 本地 CLI/文件最小闭环验收通过；② 接入前完成 OAuth 2.1 / RFC 8707 凭据隔离与 `R2/R3` 风险映射审计；③ MCP 工具返回强制经过与本地工具同等的截断与非可执行边界封装 |
| **2. 向量数据库与语义 RAG** | 仅作为 `TaskEvidenceStore` 的可选语义召回索引扩展（`DeferredSemanticRetrieverHook`），召回结果必须返回带 `evidence_id` + `locator` + `sha256` 的原始证据切片，禁止返回无锚点拼接文本 | ① 仅当任务内单文件/多文档语料规模超出线性子串搜索延迟门槛（如实测 `P95 > 50 ms` 或语料 `> 5 MB`），且确定性关键词/结构查询召回不足时方可评估；② 须经等预算对照实验证明相对零依赖关键词/结构检索具备统计显著净增益；③ 不得引入重型常驻服务阻碍 `Ω-H` 初期边缘/单机部署 |
| **3. 浏览器与 GUI 操控（`A07`）** | 将 DOM 快照、可访问性树与截图作为大体积不可信外部证据存入 `TaskEvidenceStore`（强制句柄化与截断，绝不整页 DOM 原始灌入提示词），并沿用 `boundary_nonce` 防网页间接提示词注入 | ① `P05` MVP 稳定验收；② 独立浏览器隔离沙箱与 `R2` 外部写操作审批闭环完备；③ 遵守 `PRD.md`：遇到人机验证/登录壁垒立即上报 `BLOCKED`，严禁绕过 |
| **4. 跨任务长期记忆（`A06`）** | 严格独立于 `A05` 任务内 `WorkingStateSnapshot` 与 `TaskEvidenceStore`；通过显式 `DeferredLongTermMemoryHook` 在用户授权命名空间内提供可查看、可溯源、可一键删除的只读知识注入接口 | ① `A05` 任务内恢复与 `V8` 跨任务零泄露门禁 100% 稳定；② 明确用户授权、脱敏过滤与知识过期/删除机制；③ 检索失效或关闭时可无缝降级为无跨任务记忆执行且不影响单任务正确性；④ 预留与上游 `PROJECT Ω` 自主记忆/知识表征机制的 `P03` 接口对齐 |
