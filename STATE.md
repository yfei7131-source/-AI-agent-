# 项目状态

- 项目：PROJECT Ω-Agent（暂定）
- 路线：V1.0 候选
- 当前阶段：P00-02 / P01-01（独立分支 `agy/p01-01-product-spec`）
- 当前状态：REVIEW（P00-02 立项边界草案及 P01-01 产品需求与评测规范已在独立分支完成编制，当前状态 REVIEW，待 GPT 独立成果审核及负责人批准）
- 发布状态：NOT FROZEN / NOT RELEASED
- 已验收研发进度：0%（尚无阶段正式合入验收；P00 候选权重 3% 与 P01 候选权重 5% 均待 GPT 独立成果审核及用户批准后核算；不将文档编制视为工程功能完成）
- 已实现功能：无可运行 Agent；无实测任务成功率（基准任务集全部条目执行状态为 NOT_RUN；目标硬件指标为 UNKNOWN）。
- 上游：PROJECT Ω（最终智能架构）及 PROJECT Ω-H（最终算力硬件）；用户已确认双上游依赖，具体适配 commit、硬件可用性与接口尚未核实，P03 与 P08 在获得双上游真实版本与接口证据前保持 BLOCKED / GATED BY UPSTREAM。
- 主力研发执行平台：Google Antigravity（用户确认）。
- GPT：恢复研发管理、任务设计、提示词编制/优化、独立成果审核及验收、进度和 GitHub 同步。
- Gemini：每轮正式研发提示词下发前独立核实；待核实的提示词不得作为正式执行指令。
- 当前基线：本文件所在 Git commit；以 Git 历史为准，不在文件内自引用 commit。

## 已完成的准备工作
七项根目录文件和六个工作目录的用途定义；形成候选路线、产品需求、架构与治理规则。初始化 commit e4683bf9b0daa31a18a5a1d0b68c634a4e96bda6 已通过远程回读核查。2026-12-04 补充确认 Antigravity 主力研发及 Ω + Ω-H 双基础。D010 中 GPT 仅同步的限制已由 D011 撤销；保留 Gemini 提示词核实。当前独立分支 `agy/p01-01-product-spec` 已完成 P01-01 候选产出：`AGENTS.md` 独立分支与双上游保护细则、`DECISIONS.md`（新增 `D012` 提案及 `D003`/`D004`/`D005`/`D007`/`D012` 决策卡片）、`PRD.md`（V1.0-RC1 候选定稿）、`benchmarks/task_suite_v0.json`、`benchmarks/ACCEPTANCE_METRICS.md`、`tests/validate_p01_specs.py` 与 `docs/P01-01_DELIVERY.md`；离线标准库规范校验已通过，所有基准执行评测项保持 NOT RUN。

## 未决事项
待 GPT 独立成果审核及用户批准（PENDING_USER_APPROVAL）：ADR `D003`（项目正式名称）、`D004`（阶段制及权重）、`D005`（双轨 ModelAdapter 对照策略）、`D007`（单 Agent 先行与多 Agent 增益门禁）、`D012`（独立分支交付与双上游硬门禁）；`PRD.md` 中首发任务场景优先级、单任务 Token/耗时预算档位与 P01–P07 里程碑周期；`benchmarks/ACCEPTANCE_METRICS.md` 中 `PROPOSED_THRESHOLD` 开发期候选阈值；以及双上游 `PROJECT Ω / Ω-H` 真实版本、接口与硬件成熟度核实（当前状态 UNKNOWN）。

## 下一步
移交 GPT 执行 P00-02 立项边界与 P01-01 产品/评测规范的独立成果审核，并提请用户对 `PENDING_USER_APPROVAL` 决策项拍板；经审核通过并批准合入 `main` 后，由 GPT 编制、Gemini 独立核实下一阶段正式指令以启动 P02 技术研究与对照基线（P03 与 P08 在获得双上游真实证据前继续保持 BLOCKED / GATED BY UPSTREAM；严禁提前编写 P05 运行时代码）。

## 更新规则
每个工作包结束更新状态、实际证据路径、测试结果、缺陷、阻塞、决策与下一步。未知值写 UNKNOWN；未运行写 NOT RUN。不得将模型自评视为通过。
