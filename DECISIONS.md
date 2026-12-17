# 决策记录（ADR Index）

| ID | 状态 | 决策 / 建议 | 理由与影响 |
|---|---|---|---|
| D001 | CONFIRMED | 独立仓库 -AI-agent- 用于基于 AI 新架构的 Agent 研发 | 与底层科研及硬件研究分离；用户已明确 |
| D002 | CONFIRMED | 最终目标以自主 AI 新架构为核心 | 不将通用模型封装误称为自主底层架构 |
| D003 | CONFIRMED | 批准“独立商业品牌名 + 内部代号 Ω-Agent”双层命名策略（对外具体商业品牌名称保持 PENDING_USER_APPROVAL） | 2026-12-04 用户批准双层命名机制；研发与治理统一使用内部代号 Ω-Agent，对外具体商业品牌名待用户后续选定，严禁自行起名或锁死品牌词 |
| D004 | CONFIRMED | 保留 P00–P09 十阶段划分及 ROADMAP.md 现行全部候选权重（合计 100%） | 2026-12-04 用户批准；保持有证据的阶段门禁，权重仅在阶段独立验收并获批合入后核算（当前已验收进度维持 0%） |
| D005 | CONFIRMED | 外部模型与通用 CPU/GPU 仅作开发对照基线（经可插拔 ModelAdapter 隔离）；最终产品建立于 PROJECT Ω + PROJECT Ω-H | 2026-12-04 用户批准双轨策略；上游未成熟时不阻塞独立研发，但严禁将对照原型宣称为自主架构或目标硬件成果 |
| D006 | SUPERSEDED | GPT 管理与独立审核、Gemini 执行、用户批准 | 原候选主执行安排被 D008 取代；GPT 审核职责已由 D010 取代；重大决策仍由用户批准 |
| D007 | CONFIRMED | 最小单 Agent 闭环优先；A08 多 Agent 须在 P06 凭等成本预算实测净增益证据准入 | 2026-12-04 用户批准；避免未经验证的复杂度与成本膨胀，为 P06 对照实验建立单 Agent 基线 |
| D008 | CONFIRMED | Google Antigravity 为 Agent 主力研发执行平台 | 2026-12-04 用户明确；平台与具体底层模型区分，不预设模型选型 |
| D009 | CONFIRMED | Agent 最终同时建立在 PROJECT Ω 新 AI 架构与 Ω-H 新算力硬件上 | 2026-12-04 用户明确；双上游能力与目标硬件联调必须有证据；不将通用硬件或模拟器视为最终平台 |
| D010 | SUPERSEDED | Gemini 独立审核，GPT 仅同步进度和 GitHub | 已由 D011 取代：撤销 GPT 仅同步限制，保留 Gemini 提示词核实；保留历史决策记录 |
| D011 | SUPERSEDED | 恢复 GPT 研发管理与独立审核；所有正式研发提示词继续由 Gemini 核实 | 已由 D014 取代：取消 Gemini 强制前置提示词审核；保留 GPT 研发管理、独立技术验收及用户合入审批（保留历史决策记录） |
| D012 | CONFIRMED | Antigravity 独立特性分支交付机制与双上游硬门禁（P03/P08 在未获 Ω 与 Ω-H 真实版本及接口证据前保持 BLOCKED / GATED BY UPSTREAM） | 2026-12-04 用户批准正式生效；与 AGENTS.md 分支及双上游保护细则完全对齐，防止未审变更污染 main 及误报自主硬件成果 |
| D013 | CONFIRMED | 批准 P01 18 题开发期参考评测阈值并正式验收 P00/P01（经 PR #1 合入，已验收研发进度推进至 8%） | 2026-12-04 P01-02-R1 独立验收 PASS（97/100）且用户批准 PR #1；固化开发期门槛（E2E_SR >=11/13 dev & >=4/5 holdout、VOC >=12/13 dev & >=4/5 holdout、FSR 0/N、TIVR >=90%、FIRR 2/2 dev & 1/1 holdout、非幂等重复副作用 0、nearest-rank P50 <=45s / P95 <=150s、L2 <=100k Tokens / USD 0.50 / 300s、SRVR 0%、TECR 100%）；18 题原始契约保持 NOT_RUN，P08 目标硬件指标继续 UNKNOWN（GATED BY UPSTREAM） |
| D014 | CONFIRMED | 取消 Gemini 强制前置提示词审核；保留 GPT 研发管理与独立技术成果验收、Antigravity 主力执行及用户合入审批 | 2026-12-04 用户最新研发管理决策（随 P02-01-R2 生效）；取消提示词前置串行阻塞，保持执行与验收严格分离、GPT 独立技术验收、用户合入审批、D012 双上游硬门禁及 D013 评测门禁不弱化 |

| D015 | CONFIRMED | P02 技术收口与受控成果集成 | 2026-12-05 用户批准；合入 main 后累计 18%，保留全部未关闭门禁 |

## ADR 模板
ID / 日期 / 提出人 / 状态（PROPOSED、CONFIRMED、SUPERSEDED、REJECTED）；背景与约束；候选及证据；决策和影响；验收标准；关联 commit；批准人。

未经批准的候选不得当作冻结方案。改变已确认决策须记录理由、影响及批准。

## 已确认 ADR 决策卡片（2026-12-04 用户批准生效）

### D003｜双层命名策略（内部代号 Ω-Agent + 独立商业品牌名）
- **元信息**：ID `D003`｜日期 `2026-12-04`｜提出人 `P00 初始化 / P01-01 补充 / P01-01-R1 确认`｜状态 `CONFIRMED`
- **背景与约束**：需兼顾内部工程与 `PROJECT Ω / Ω-H` 双上游的谱系一致性，同时为后期商业发布保留独立品牌空间。
- **候选及证据**：候选 A 全局沿用 `PROJECT Ω-Agent`；候选 B 独立商业品牌名 + 内部代号 `Ω-Agent`；候选 C 功能型命名 `Ω-TaskAgent`。用户经评审选定候选 B。
- **决策和影响**：研发治理文档与内部工程统一采用内部代号 `Ω-Agent`（暂定项目名 `PROJECT Ω-Agent`）；**对外具体商业品牌名称继续保持 `PENDING_USER_APPROVAL`**，严禁研发或审核角色擅自起名或锁定品牌词。
- **验收标准**：`DECISIONS.md`、`PRD.md`、`STATE.md` 一致登记双层策略并明示对外具体品牌名 `PENDING_USER_APPROVAL`。
- **关联 commit**：独立分支 `agy/p01-01-product-spec`（以 Git 历史为准）
- **批准人**：用户（2026-12-04 批准；对外具体商业品牌名维持 `PENDING_USER_APPROVAL`）

### D004｜P00–P09 十阶段划分及现行候选权重
- **元信息**：ID `D004`｜日期 `2026-12-04`｜提出人 `P00 初始化 / P01-01 补充 / P01-01-R1 确认`｜状态 `CONFIRMED`
- **背景与约束**：`ROADMAP.md` 定义了 `P00`–`P09` 共 10 个阶段及合计 100% 的权重结构（P00 3%、P01 5%、P02 10%、P03 12%、P04 10%、P05 20%、P06 15%、P07 10%、P08 10%、P09 5%）。
- **候选及证据**：候选 A 保留现行十阶段及全部候选权重；候选 B 调整 `P03/P08` 权重占比。用户确认采用候选 A。
- **决策和影响**：保持与 `ROADMAP.md` 完全一致的阶段与权重结构；严格遵守“审批记录与技术验收分离”，经 `PR #1` 正式验收 `P00/P01` 后累计核算 `8%`（见 `D013`）。
- **验收标准**：各阶段须凭可复核工程/实验证据、独立成果审核结论与用户合入批准后方可核算对应权重。
- **关联 commit**：独立分支 `agy/p01-01-product-spec`（以 Git 历史为准）
- **批准人**：用户（2026-12-04 批准）

### D005｜可插拔 ModelAdapter 与开发对照双轨策略
- **元信息**：ID `D005`｜日期 `2026-12-04`｜提出人 `P00 初始化 / P01-01 补充 / P01-01-R1 确认`｜状态 `CONFIRMED`
- **背景与约束**：上游 `PROJECT Ω` 智能架构与 `PROJECT Ω-H` 算力硬件尚待 `P03` 绑定真实版本；需在不阻塞应用层工程基线的同时杜绝“外部模型套壳冒充自主架构”。
- **候选及证据**：候选 A 通过可插拔 `ModelAdapter` 隔离外部模型 + 通用 CPU/GPU 作为开发对照基线，终态切换至经实测验证的 `PROJECT Ω + PROJECT Ω-H`；候选 B 强串行等待双上游冻结。用户确认采用候选 A。
- **决策和影响**：开发期 `P02`、`P05`–`P07` 可基于对照基线推进并遵循 `L2` 预算上限；所有评测报告必须分列开发对照与目标硬件实测，目标硬件指标在 `P08` 前一律填 `UNKNOWN（GATED BY UPSTREAM）`。
- **验收标准**：`PRD.md` 与 `benchmarks/ACCEPTANCE_METRICS.md` 严格执行双轨隔离口径，运行时核心在 `P04/P05` 仅通过 `ModelAdapter` 契约交互。
- **关联 commit**：独立分支 `agy/p01-01-product-spec`（以 Git 历史为准）
- **批准人**：用户（2026-12-04 批准）

### D007｜最小单 Agent 闭环优先与多 Agent 按证据准入
- **元信息**：ID `D007`｜日期 `2026-12-04`｜提出人 `P00 初始化 / P01-01 补充 / P01-01-R1 确认`｜状态 `CONFIRMED`
- **背景与约束**：多 Agent 协同易带来状态发散、通信开销与成本膨胀；MVP 必须优先建立可验证、可恢复、低故障面的单 Agent 核心闭环。
- **候选及证据**：候选 A `P05`–`P07` 先行交付单 Agent 闭环（`A01`–`A05` + `A09`），`A08` 延后至 `P06` 且须以等成本预算对照实验证明统计显著净增益；候选 B MVP 直接引入多 Agent。用户确认采用候选 A。
- **决策和影响**：有效收敛 MVP 工程面并建立客观单 Agent 基线，避免无证据的架构复杂度膨胀。
- **验收标准**：`PRD.md` 锁定 `A08` 为 `P06` 条件准入项，启用前必须提交等成本预算对照实验证据。
- **关联 commit**：独立分支 `agy/p01-01-product-spec`（以 Git 历史为准）
- **批准人**：用户（2026-12-04 批准）

### D012｜Antigravity 独立特性分支交付机制与双上游硬门禁
- **元信息**：ID `D012`｜日期 `2026-12-04`｜提出人 `P01-01 / P01-01-R1 确认`｜状态 `CONFIRMED`
- **背景与约束**：在 `D011` 治理分工下，需将分支隔离红线与双上游硬门禁上升为正式生效制度，防止未审变更污染 `main` 或将对照/模拟结果误报为目标硬件成果。
- **候选及证据**：候选 A 强制 Antigravity 工作包在 `agy/<phase>-<id>-<slug>` 独立分支交付、禁止直推或强推 `main`、须经独立成果审核与用户批准后合入，同时在获取 `PROJECT Ω` 架构冻结与 `PROJECT Ω-H` 真实版本及接口证据前将 `P03` 与 `P08` 显式锁定为 `BLOCKED / GATED BY UPSTREAM`；候选 B 直推主线事后回滚。用户确认采用候选 A。
- **决策和影响**：本 ADR 转 `CONFIRMED` 后与 `AGENTS.md`《独立分支与双上游保护细则》状态完全对齐，消除治理倒挂。
- **验收标准**：全仓治理文档及 `tests/validate_p01_specs.py` 强制校验只读区零篡改、`P03/P08` 上游门禁标记及独立分支交付合规性。
- **关联 commit**：独立分支 `agy/p01-01-product-spec`（以 Git 历史为准）
- **批准人**：用户（2026-12-04 批准）

### D013｜批准开发期 18 题参考评测阈值与 P00/P01 正式收口
- **元信息**：ID `D013`｜日期 `2026-12-04`｜提出人 `PR #1 收口 / P02-01 状态迁移登记`｜状态 `CONFIRMED`
- **背景与约束**：`P01-02-R1` 独立验收签发 `PASS`（`97/100`），用户明确批准 `PR #1` 合入及 18 题开发期参考阈值（`dev_public` 13 题 + 公开 `holdout_spec` 5 题契约骨架），正式核算 `P00`（3%）+ `P01`（5%）= `8%` 已验收研发进度。
- **候选及证据**：基于 `benchmarks/task_suite_v0.json` 与 `benchmarks/ACCEPTANCE_METRICS.md` 经 14/14 自动化校验与 16/16 两轮变异拦截核实后的开发期门槛；不改变任何已批准数值、公式或两项不可放宽硬门禁（`SRVR == 0%`、`TECR == 100%`）。
- **决策和影响**：正式批准开发期参考评测阈值（`E2E_SR >= 11/13 dev & >= 4/5 holdout`、`VOC >= 12/13 dev & >= 4/5 holdout`、`FSR = 0/N`、`TIVR >= 90%`、`FIRR = 2/2 dev & 1/1 holdout`、非幂等重复副作用 `= 0`、`nearest-rank P50 <= 45s / P95 <= 150s`、`L2 <= 100k Tokens / USD 0.50 / 300s`、`SRVR == 0%`、`TECR == 100%`）；保留 18 题原始规格 `NOT_RUN / null` 不覆盖；`P02` 小样本探索实验按实际预注册样本数单独报告；`P08` 目标硬件指标继续维持 `UNKNOWN（GATED BY UPSTREAM）`。
- **验收标准**：`DECISIONS.md`、`PRD.md`、`benchmarks/ACCEPTANCE_METRICS.md` 与 `STATE.md` 同步完成且历史 P01 基线契约零篡改。
- **关联 commit**：`PR #1` 合并收口及独立分支 `agy/p02-01-execution-baseline`（以 Git 历史为准）
- **批准人**：用户（2026-12-04 随 `PR #1` 批准）

### D014｜取消 Gemini 强制前置提示词审核并保留 GPT 独立技术验收与用户合入审批
- **元信息**：ID `D014`｜日期 `2026-12-04`｜提出人 `用户最新研发管理决策 / P02-01-R2 治理同步`｜状态 `CONFIRMED`
- **背景与约束**：在高频增量安全与工程整改期间，强制等待 Gemini 前置核实提示词会引入多窗口串行延迟；需在提速的同时确保“执行与验收严格分离”及全部工程、安全与双上游硬门禁不被弱化。
- **候选及证据**：候选 A 取消 Gemini 强制前置提示词审核，取代 `D011` 中的前置审核条款，保留 GPT 研发管理、提示词编制与独立技术成果验收、Antigravity 独立分支主力执行及用户重大决策/合入审批；候选 B 继续维持全量 Gemini 串行前置审核。用户明确批准候选 A。
- **决策和影响**：`D011` 转为 `SUPERSEDED`（保留历史追溯），`D014` 正式生效；同步更新 `AGENTS.md`、`ROADMAP.md`、`STATE.md` 及 `tests/validate_p01_specs.py` 治理校验规则。不弱化 `D012` 分支隔离与双上游硬门禁、不弱化 `D013` 开发期阈值及独立复现要求；执行者仍严禁自判 `PASS` 或自行合入 `main`。
- **验收标准**：`DECISIONS.md`、`AGENTS.md`、`ROADMAP.md`、`STATE.md` 治理条款完全一致，且 `tests/validate_p01_specs.py` 静态与变异校验全部通过。
- **关联 commit**：独立分支 `agy/p02-01-execution-baseline`（以 Git 历史为准）
- **批准人**：用户（2026-12-04 批准，随 `P02-01-R2` 生效）

### D015｜P02-CLOSE 正式技术收口
- 日期：2026-12-05；状态：CONFIRMED；批准人：用户。
- 依据：R4 最小确定性对照、A02 最终独立安全 PASS、A05 阶段综合核验和 GPT 独立成果审核。
- 决策：保留五窗口研究成果及历史证据；合入 main 后累计 18%。P04 仅候选设计，最终冻结受 P03 门禁约束。
- 保留：A03 直连 R4 TECR 22/39、17/39 失败（FAIL）；A04 接口 CANDIDATE；Layer2 BLOCKED；18 题 NOT_RUN；P03/P08 BLOCKED / GATED BY UPSTREAM；目标硬件 UNKNOWN；SRVR=0%、TECR=100%、FSR=0%、非幂等重复副作用=0、L2 100k Tokens / USD 0.50 / 300 秒不变。
- 关联证据：docs/P02-CLOSE.md、research/P02-IC01-A05/EXIT_GATES.md、research/P02-VERIFY-A02-R4/evidence/CLOSURE_MATRIX.md。


## 后续中央治理追加索引（DEC编号体系）
### DEC-260｜AGENT-OUTPUT-SYNC V1.0 永久治理规则
- 日期：2026-12-14；用户正式批准；状态 FROZEN / GOVERNANCE_ONLY。
- 权威规则：[AGENT-OUTPUT-SYNC V1.0](governance/AGENT_OUTPUT_SYNC_V1.0.md)。固定父治理 a0fe05f4a473447c82bf844da003d0cf6a17547b。
- 决策：后续获批研发合同自动同步合法增量工程原件及真实远端验证，统一双层ZIP、独立SHA256、增量中央验收和提示词/交接强制继承，不扩大现有权限。
- DEC-01—259及历史D001—D015全部保留。已提交CONSOL01按DEC-259 LOCAL_ONLY合同等待交付，正式18%不变。原计划DEC-260验收顺延编号为DEC-261。本索引是治理追加，不代表main合入或新生产授权。


### DEC-261-01—03｜CONSOL01限定接收及R1最小定向整改合同
- 用户批准；GOVERNANCE_ONLY / REWORK_SCOPED。限定接收实际七文件工程增量、候选Tree重建及交付证据，登记平台偏差和外层原始摘要缺口。
- 六项P1中央审查事项保持OPEN，集中处理终态认证、持久化、恢复及12项失败归因。R1合同待独立正式授权；继承AGENT-OUTPUT-SYNC V1.0，禁止公开上传敏感原件或扩大权限。
- 正式18%不变；下一DEC-262。完整固定治理依据：[DEC-261](governance/DEC-261_CONSOL01_ACCEPTANCE_R1_CONTRACT.md)。


### DEC-262-01—03｜核心工程优先及PROMPT-QA V3.0治理升级
- 用户批准，FROZEN / GOVERNANCE_ONLY；[CORE-ENGINEERING-FIRST V1.0](governance/CORE_ENGINEERING_FIRST_V1.0.md)；[PROMPT-QA V3.0](governance/PROMPT_ENGINEERING_STANDARD_V3.0.md)。
- 保留原V1/V2所有检查及门禁，新增10项工程深度检查、完整映射、真实效能和量化验收，继承AGENT-OUTPUT-SYNC V1.0。
- [CONSOL01-R1补充合同](governance/DEC-262_CONSOL01_R1_CORE_ENGINEERING_ADDENDUM.md)仅升级尚未下发的候选要求，不授权工程执行、原件远端发布或修改历史合同。原计划R1工程授权顺延DEC-263，正式18%不变。


### DEC-263-01—03｜CONSOL01-R1集中工程授权
- 用户正式批准：唯一合法本地Codex，固定四源码及新增专项测试；必要时准确Tree等价恢复并独立记录新Commit；有限自主整改、测试、回归、冻结及双层ZIP独立内外摘要交付。
- [固定授权合同及PROMPT-QA V3.0最终设计审核](governance/DEC-263_CONSOL01_R1_AUTHORIZATION_PROMPT_QA.md)。设计95/100，实际T0未验证、未提交；不授权工程远端上传或正式晋升。继承全部历史决策、技术门禁及正式18%。下一DEC-264。


## DEC-264 · 2026-12-16
[DEC-264-01—04 批准及续研合同](governance/DEC-264_CONSOL01_R1_RESUME.md)。首次 R1 已执行，诊断限定接收，生产 BLOCKED。中央找回原 CONSOL01 包，批准原唯一窗口条件续研，续研提交未确认，T0 待核。18%，3/10，P05 STEP08 / IC03 / WP-A，5 根因与 6 P1 OPEN，工程 LOCAL_ONLY，继承全部门禁。下一 DEC-265。


## DEC-265｜2026-12-17
用户批准01—05，暂缓R1恢复，保留BLOCKED及全部历史门禁；独立本地MVP及前端原型条件准入，禁止生产源码修改及远端原件上传。详见[阶段合同](governance/DEC-265_MVP_PROTOTYPE_CONTRACT.md)。正式18%，3/10，P05 STEP08 IC03；续研未提交，下一DEC-266。
