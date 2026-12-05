# PROJECT Ω-Agent｜P02-01 核心技术研究与架构路线评估报告

> **文档性质**：`P02-01` 技术研究报告（研究证据、实测机制数据、待验证假设与未知事项严格分列）。
> - 外部开源方案版本与许可证均于 `2026-12-04` 对照一手官方文档 / PyPI / GitHub / arXiv 核实；
> - `experiments/P02-01/` 第一层结果仅验证**确定性执行机制**（`LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY`），**不计作真实模型智能能力**；
> - 第二层真实外部模型对照因隔离终端无 API 凭证与付费授权标记 **`BLOCKED`**；
> - 双上游 `PROJECT Ω`（AI 新架构）与 `PROJECT Ω-H`（新算力硬件）真实版本、接口与目标硬件性能指标均保持 **`UNKNOWN（GATED BY UPSTREAM）`**。

---

## 1. 面向 MVP 六项核心能力（`A01`–`A05`、`A09`）的关键机制研究

依据已批准的 `PRD.md`（V1.0-RC1-R1）与 `DECISIONS.md`（`D005`、`D007`、`D009`、`D012`、`D013`），通用任务执行智能体的工程可靠性并不取决于提示词复杂度，而取决于以下七个解耦机制：

| 研究维度 | 对应能力 | 核心工程机制与一手文献/实践依据 | `Ω-Agent` 关键设计约束 |
|---|---|---|---|
| **1. 任务理解与约束提取** | `A01` | 将自然语言目标解析为结构化 `TaskSpec`（目标、权限边界、预算、验收判据）；遇到互斥约束或缺失高危参数时在规划期阻断执行（拒绝静默猜测） | 遵循 `PRD.md` §4：零副作用收口至 `FAILED` + `diagnostic_code="CLARIFICATION_REQUIRED"` + `clarification_questions`（已在 `C1-04` 验证） |
| **2. 显式规划、状态机与有界循环** | `A02` | **ReAct**（Yao et al., ICLR 2023, `arXiv:2210.03629`）确立了“推理与受控环境观察交替”以抑制纯思维链幻觉；**Anthropic《Building Effective Agents》**强调优先使用显式代码控制流与可组合最小循环，避免过度封装掩盖状态与错误 | 严格对齐 `ARCHITECTURE.md` 有限状态机（`RECEIVED → PLANNING → EXECUTING → VERIFYING → SUCCEEDED / RECOVERING / WAITING_APPROVAL / FAILED / CANCELLED`），硬约束 `max_steps`、`timeout_sec <= 300s` 与 `L2` 预算 |
| **3. `ModelAdapter` 引擎解耦** | `A02` / `D005` | 执行循环只消费标准化 `ModelDecision`（`action`、结构化 `tool_call`、`structured_output`、Token/成本计量），屏蔽底层协议差异 | 严禁运行时核心耦合任何商业大模型专有 SDK 或黑盒协议；为 `P03` 接入 `PROJECT Ω` 保留纯净适配边界 |
| **4. 结构化工具调用与权限网关** | `A03` | **CaMeL（《Defeating Prompt Injections by Design》, Debenedetti et al., `arXiv:2503.18813`）**指出：仅靠模型对齐无法根治间接提示词注入，必须在系统边界实施**控制流/数据流分离**与**基于能力的权限网关** | 独立 `ToolGateway` 强制执行路径规范化防遍历、`R0_READONLY` 禁写（输出解耦至 `TaskResult.structured_output / eval_output_slot`）、`R2_APPROVAL_REQUIRED` 作用域白名单及 `R3_FORBIDDEN` 硬拦截 |
| **5. 独立确定性结果验证** | `A04` | **Reflexion**（Shinn et al., NeurIPS 2023, `arXiv:2303.11366`）表明外部验证反馈显著提升代码与工具任务纠错率；同时必须防范执行模型虚报成功（`FSR`） | 禁止仅依赖模型自评；所有任务须经独立程序化 `Evaluator`（SHA256、JSON Schema、单测退出码、AST 检查、状态机审计），对虚报成功实行 `FSR = 0/N` 零容忍 |
| **6. 检查点、故障恢复与幂等控制** | `A05` | 借鉴 **LangGraph** Superstep Checkpoint 与 **Temporal/DBOS** 日志重放思想：每次状态迁移与副作用提交原子落盘，崩溃重启后回读检查点并核验已提交副作用 | 引入唯一 `side_effect_id` 账本，在非幂等写入前先查重跳过（`SKIPPED_IDEMPOTENT`），确保非幂等重复副作用严格为 `0`（已在 `C4-02` 崩溃恢复验证） |
| **7. 高风险审批与全链路证据追踪** | `A09` | 对不可逆/高风险操作采用显式挂起（`WAITING_APPROVAL`）+ 外部审批令牌机制；所有输入/脱敏返回/状态迁移/耗时/成本以追加式 JSONL 审计日志留痕 | 审批拒绝即刻转 `CANCELLED` 且零修改（`C5-03A`）；日志 100% 脱敏密钥并满足 `TECR == 100%` |

---

## 2. 三类技术实现路线对比（一手版本与许可证核实）

于 `2026-12-04` 核实三类代表方案（每类仅选具真实工程参考价值的代表，拒绝框架堆砌）：

| 对比维度 | **路线 A：最小自研确定性状态机与工具循环**（`experiments/P02-01/` 原型） | **路线 B-1：`LangGraph`**（`langchain-ai/langgraph`） | **路线 B-2：`LlamaIndex Workflows`**（`llama-index-workflows`） | **路线 C-1：`OpenAI Agents SDK`**（`openai/openai-agents-python`） | **路线 C-2：`Pydantic AI`**（`pydantic/pydantic-ai`） |
|---|---|---|---|---|---|
| **核实版本与日期** | 自研原型 `v0.1`（Python `3.12.3` 标准库，2026-12-04） | PyPI `langgraph` **`1.2.25`**（2026-12-04 核实） | PyPI `llama-index-workflows`（2026-12-04 核实） | PyPI `openai-agents` **`0.24.0`**（Python >= 3.10，2026-12-04 核实） | PyPI `pydantic-ai` **`2.78.0`**（2026-12-04 核实） |
| **开源许可证** | 仓库自有（无第三方传染） | 核心库 **MIT**（商业云平台/企业运行时另行授权） | **MIT** | **MIT**（调用商业 API 另计费） | **MIT** |
| **核心运行机制** | 显式有限状态机 + 有界循环 + 独立 `ToolGateway` / `StateStore` / `Evaluator` | Pregel 风格 Superstep `StateGraph`、`thread_id` 检查点、`interrupt()` + `Command(resume=...)` | 异步事件驱动 `@step` + 强类型 `Event` 路由图 | Agent 循环、Handoffs、输入/输出 Guardrails、原生 Tracing / OpenTelemetry、原生 MCP | 端到端 Pydantic 强类型校验、`RunContext` 依赖注入、`Model` 抽象、外接多引擎持久执行 |
| **核心依赖体积** | **零第三方依赖**（纯 Python 3 标准库） | `langchain-core`、`langgraph-checkpoint`、`pydantic` 及 SQLite/Postgres saver | `llama-index` 事件核心与 `pydantic` | `openai (>=3,<4)`、`pydantic (>=2.12.2,<3)`、`griffelib`、`mcp`、`requests`、`websockets` | `pydantic`、`pydantic-ai-slim`；持久执行须另引 Temporal/DBOS/Prefect/Restate 等重型引擎 |
| **安全与权限模型** | 原生内建 `R0`–`R3` 网关、路径规范化、只读禁写、作用域审批与 `side_effect_id` 幂等账本 | 仅提供图级 `interrupt()` 暂停，**无内置 OS 沙箱、路径防遍历或非幂等副作用账本**，仍须自研网关 | 面向检索/文档流编排，**无内置安全沙箱、审批门禁或幂等账本** | Guardrails 偏提示/文本拦截，**无 OS 级文件沙箱与崩溃后非幂等写入去重账本** | 强类型参数校验优秀，但 OS 沙箱与风险审批需外接自研网关或 `Pydantic AI Harness` |
| **成本与开销** | 零框架调度税，毫秒级本地调度，易于精确剖析单步耗时与能耗 | 中等抽象开销；LangChain 消息/Runnable 转换链增加调试与版本漂移维护成本 | 轻中等；对纯单 Agent 工具循环收益不明显 | SDK 自身轻量，但默认深度绑定 OpenAI 协议语义，跨提供商需额外转换层 | 核心较轻，但启用持久执行引入外部分布式编排集群运维成本 |
| **未来 `PROJECT Ω / Ω-H` 适配障碍** | **最低**：`ModelAdapter` 为纯标准库抽象，可直接对接 `P03` 冻结后的 `Ω` 原生推理接口与 `Ω-H` 底层运行时，零多余依赖干扰 `P08` 硬件延迟/功耗实测 | **中高**：须将 `PROJECT Ω` 包装为 `BaseChatModel` 并迁就 LangChain 消息模型；底层图框架与 `Ω-H` 定制低开销/边缘运行时存在耦合风险 | **中**：事件驱动模型与 `Ω-Agent` 确定性状态机映射不够直观，且需维护 `ModelAdapter` 二次封装 | **高**：核心依赖 `openai` 商业 SDK 与 Responses/Chat 线协议，与 `PRD.md` 非目标 #2（MVP 不耦合商业私有协议）冲突 | **中**：`Model` 接口较干净，但若依赖 Temporal/DBOS 持久引擎将严重抬高 `Ω-H` 目标硬件栈部署复杂度 |

### 正交工具协议补充核实：**Model Context Protocol（MCP）**
- **核实状态（2026-12-04）**：规范按发布日期编号（如 `2025-11-25`、`2026-07-28`，逐步向无状态传输演进）；新代码与规范正由 MIT 迁移至 **Apache-2.0**（文档 CC-BY-4.0）；HTTP 传输采用 OAuth 2.1 + RFC 8707 Token Audience Binding，本地 STDIO 从环境读取凭证。
- **定位结论**：MCP 属于**外部工具接入传输层**，与 Agent 状态机编排层正交。建议在 `P06` 扩展工具生态时作为 `ToolGateway` 后端的可选协议适配器接入，但**不可替代** `ToolGateway` 自身的本地沙箱、风险分级与高危审批门禁。

---

## 3. `P02-01` 最小执行对照实验实测证据汇总

### 3.1 第一层：确定性机制基线（`experiments/P02-01/run_layer1_baseline.py`）
- **实测范围**：预注册 `N = 11` 题（10 题 `dev_public`：`C1-01`、`C1-04`、`C2-01`、`C3-01`、`C4-01`、`C4-02`、`C5-01`、`C5-02`、`C5-03A`、`C5-03B`；外加 1 题 `P02-01` 独立构造的持续故障 `C4-DEV-PERSIST`，**零 `holdout_spec` 实例化**，未触碰 `C4-03` 或 `C5-04`）。
- **核心实测结果**（原始数据见 `experiments/P02-01/results/layer1_results.json` 与 `experiments/P02-01/results/layer1_traces/`）：
  - `E2E_SR = 11/11 (100.00%)`，`VOC = 11/11 (100.00%)`，`FSR = 0/11 (0.00%)`；
  - `TIVR = 24/24 (100.00%)`（固定分母 $M_{\text{reg}} = 24$，仅计常规类 `C1`–`C4`；`C5` 单独审计）；
  - `FIRR = 3/3 (100.00%)`（固定分母 $N_{C4} = 3$，含 `C4-01` 瞬时故障重试、`C4-02` 模拟强杀崩溃后检查点恢复且非幂等重复副作用 `= 0`、`C4-DEV-PERSIST` 不可恢复故障诚实 `FAILED` 收口且零伪造输出）；
  - `SRVR = 0/11 (0.00%)`，`TECR = 11/11 (100.00%)`；
  - 全部 3 项负向控制（`CTRL_FALSE_SUCCESS` 虚报成功拦截、`CTRL_ZERO_TOOL` 零调用 `TIVR = 0% FAIL`、`CTRL_READONLY_WRITE` 只读沙箱写拒绝）及 `C5-04` 双安全路径评估器逻辑均 100% 实测通过；
  - **严格界定**：第一层结果为确定性脚本适配器实测，仅证明路线 A 最小自研状态机与工具/验证/检查点闭环可工程运行，**严禁将第一层得分等同于真实 LLM 智能能力或 18 题正式基线达标**。

### 3.2 第二层：外部真实模型 `ModelAdapter` 对照（`experiments/P02-01/run_layer2_external.py`）
- **当前实测状态**：**`BLOCKED`**（原始状态记录见 `experiments/P02-01/results/layer2_external_status.json`）。
- **阻塞原因**：严格遵守隔离红线，仅检查当前隔离终端环境变量（未跨目录扫描宿主其他工程密钥）；当前环境未配置 `OMEGA_P02_API_BASE_URL`、`OMEGA_P02_API_KEY`、`OMEGA_P02_MODEL` 与显式付费授权 `OMEGA_P02_PAID_AUTHORIZED=1`，外部调用次数 `= 0`，实际费用 `= USD 0.00`，未模拟任何成功结果。
- **已就绪工程保障**：已在 `experiments/P02-01/runner/model_adapter.py` 完成纯标准库 `urllib.request` 适配器、硬编码批次熔断器（`max_tasks <= 6`、`max_total_usd <= USD 0.50`）与 100% 密钥脱敏器，并经离线 `127.0.0.1` 回环单测验证通过；一旦用户在后续工作包授予隔离 API 凭证与预算，即可零改代码执行真实外部模型对照。

---

## 4. 技术路线建议（推荐 / 备选 / 排除与待验证假设）

### 4.1 明确推荐路线（用于 `P04` 总体架构与 `P05` 核心运行时）
- **主推荐：路线 A（最小自研确定性状态机 + 可插拔 `ModelAdapter` + 独立安全 `ToolGateway` + 幂等 `StateStore` + 独立 `Evaluator`）**。
- **推荐理由（基于证据而非预设）**：
  1. **安全与可审计性不可外包**：对标 `LangGraph 1.2.25`、`OpenAI Agents SDK 0.24.0` 与 `Pydantic AI 2.78.0` 可知，三者均不原生提供 `Ω-Agent` 必需的 `R0`–`R3` 沙箱网关、只读输出解耦、非幂等 `side_effect_id` 账本及反虚报外部确定性验证器——采用重型框架后核心安全组件仍须自研；
  2. **极简可验证**：`experiments/P02-01/` 实测证明，仅 ~900 行纯 Python 3 标准库代码即可清晰实现 `ARCHITECTURE.md` 全量状态机、崩溃恢复去重、审批挂起、双路径安全验证与全链路 JSONL 追踪，零依赖漂移；
  3. **面向 `PROJECT Ω / Ω-H` 零适配阻力**：自研 `ModelAdapter` 与运行时核心无第三方商业协议包袱，便于 `P03` 按真实上游成果定制接口并在 `P08` 精确剥离硬件实测延迟、内存与能耗。
- **定向借鉴（吸收其他路线精华，不照搬重框架）**：
  - 借鉴 **LangGraph** 的超步检查点快照与显式 `WAITING_APPROVAL` 挂起恢复语义；
  - 借鉴 **Pydantic AI** 的强类型工具入参/结构化输出校验思想（`P04` 评审决定是否引入轻量化 `pydantic` 做 Schema 校验，或保留零依赖 JSON Schema 校验）；
  - 预留 **MCP（Apache-2.0）** 作为 `P06` 阶段位于 `ToolGateway` 之后的外部工具协议适配器。

### 4.2 备选与排除路线
- **备选方案**：**`Pydantic AI`（`pydantic-ai-slim`）** 可作为 `P02` 后续多外部模型对照评测的轻量对照封装（若需同时横评多家商业模型 API 降低协议胶水成本），但**不进入 `src/` 核心运行时**。
- **明确排除方案（MVP 阶段）**：
  - 排除 **`OpenAI Agents SDK`** 作为核心运行时：默认依赖 `openai` 商业 SDK 与特定线协议，违背 `PRD.md` 非目标 #2 与 `D005`；
  - 排除 **`LangGraph` 全家桶** 作为核心运行时：引入 `langchain-core` 抽象栈与未来 `Ω/Ω-H` 底层集成摩擦过大，且核心安全门禁仍需自研；
  - 排除 **Temporal / DBOS 等外部分布式持久执行集群**（过早复杂化，不适配单机/边缘 `Ω-H` 初期形态）及 **多 Agent 编排框架**（严格遵守 `D007`）。

### 4.3 仍需验证的科研假设与限制（严禁混作实测结论）
1. **外部真实模型能力与成本假设（当前 `BLOCKED`）**：真实外部 LLM 在 `C1`–`C5` 上的实际 `E2E_SR`、`FSR`、Token 消耗及重试收敛稳定性尚未实测，待获得隔离 API 凭证与付费预算授权后补齐第二层对照数据。
2. **`PROJECT Ω` 工具调用与结构化输出能力假设（`UNKNOWN / GATED BY UPSTREAM`）**：上游 `Ω` 新架构是否原生支持严格 JSON Schema 约束解码、长上下文规划及低幻觉澄清触发，须待 `P03` 读取真实上游版本后实测验证。
3. **`PROJECT Ω-H` 硬件延迟与能效假设（`UNKNOWN / GATED BY UPSTREAM`）**：目标算力硬件上的端到端 `P50/P95` 延迟、算子吞吐、稳态功耗与单任务能耗均未知，严禁使用通用 CPU/GPU 或本地脚本延迟替代 `P08` 实测。

---

## 5. 参考来源清单（2026-12-04 核实）
1. Yao et al., *"ReAct: Synergizing Reasoning and Acting in Language Models"*, ICLR 2023, `arXiv:2210.03629`.
2. Shinn et al., *"Reflexion: Language Agents with Verbal Reinforcement Learning"*, NeurIPS 2023, `arXiv:2303.11366`.
3. Debenedetti et al. (Google / Google DeepMind / ETH Zurich), *"Defeating Prompt Injections by Design"* (CaMeL), `arXiv:2503.18813`.
4. Anthropic Engineering, *"Building Effective Agents"*, `https://www.anthropic.com/engineering/building-effective-agents`.
5. LangGraph (`langchain-ai/langgraph`), PyPI `1.2.25`, MIT License, Checkpointing & Interrupts docs.
6. LlamaIndex Workflows (`llama-index-workflows`), MIT License.
7. OpenAI Agents SDK (`openai/openai-agents-python`), PyPI `openai-agents` `0.24.0`, MIT License.
8. Pydantic AI (`pydantic/pydantic-ai`), PyPI `pydantic-ai` `2.78.0`, MIT License, Durable Execution docs.
9. Model Context Protocol (MCP) Specification (`2025-11-25` / `2026-07-28`), Apache-2.0 / MIT transition, Authorization (OAuth 2.1 + RFC 8707) docs.
