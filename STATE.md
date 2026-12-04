# 项目状态

- 项目：PROJECT Ω-Agent（内部代号 `Ω-Agent`；对外具体商业品牌名称 `PENDING_USER_APPROVAL`）
- 路线：V1.0 候选
- 当前阶段：P00-02 / P01-01-R1（独立分支 `agy/p01-01-product-spec`）
- 当前状态：REVIEW（已在独立分支完成 `P01-01-R1` 最小增量闭环整改，闭环 `P1-01`–`P1-05` 与 `P2-01`–`P2-04` 并落盘用户已批准决策；待独立成果复验及用户批准合入 `main`）
- 发布状态：NOT FROZEN / NOT RELEASED
- 已验收研发进度：0%（审批记录与技术验收严格分离；尚无阶段正式合入验收，`P00` 候选权重 3% 与 `P01` 候选权重 5% 均待独立成果复验及用户批准合入 `main` 后核算；不将文档编制视为工程功能完成）
- 已实现功能：无可运行 Agent；无实测任务成功率（基准任务集全部 18 项条目执行状态为 NOT_RUN、实测指标为 null；目标硬件指标为 UNKNOWN）。
- 上游：PROJECT Ω（最终智能架构）及 PROJECT Ω-H（最终算力硬件）；用户已确认双上游依赖及 `D012` 硬门禁，具体适配 commit、硬件可用性与接口尚未核实，P03 与 P08 在获得双上游真实版本与接口证据前保持 BLOCKED / GATED BY UPSTREAM。
- 主力研发执行平台：Google Antigravity（用户确认）。
- GPT：恢复研发管理、任务设计、提示词编制/优化、独立成果审核及验收、进度和 GitHub 同步。
- Gemini：每轮正式研发提示词下发前独立核实；待核实的提示词不得作为正式执行指令。
- 当前基线：本文件所在 Git commit；以 Git 历史为准，不在文件内自引用 commit。

## 已完成的准备工作
七项根目录文件和六个工作目录的用途定义；形成候选路线、产品需求、架构与治理规则。初始化 commit e4683bf9b0daa31a18a5a1d0b68c634a4e96bda6 已通过远程回读核查。2026-12-04 补充确认 Antigravity 主力研发及 Ω + Ω-H 双基础；D010 中 GPT 仅同步的限制已由 D011 撤销并保留 Gemini 提示词核实。2026-12-04 用户批准 `D003`（双层命名策略，具体商业品牌名维持 `PENDING_USER_APPROVAL`）、`D004`、`D005`、`D007`、`D012` 转为 `CONFIRMED`，并确认首发场景优先级（`S1 + S2` 优先、`S3` 紧随）、开发期预算上限（`L2`：`100k Tokens` / `USD 0.50` / `300s`）及候选周期节奏（`T2`：`P01`–`P07` `14–18 周`，受门禁约束）。当前独立分支 `agy/p01-01-product-spec` 已完成 `P01-01-R1` 整改：`DECISIONS.md`、`PRD.md`、`benchmarks/task_suite_v0.json`（18 题：`dev_public` 13 题 + `holdout_spec` 5 题契约骨架）、`benchmarks/ACCEPTANCE_METRICS.md`、`benchmarks/README.md`、`tests/validate_p01_specs.py`（结构化校验 + 8 组隔离变异拦截测试）、`docs/P01-01_DELIVERY.md` 与 `.gitattributes`；离线自包含工程包及标准库校验全部通过，所有基准执行评测项保持 NOT RUN。

## 未决事项
仍待后续批准或冻结事项：对外具体商业品牌名称（`PENDING_USER_APPROVAL`）；候选 MVP 交互形态（`PROPOSED / CANDIDATE`：`P05`–`P06` 优先 CLI / 本地结构化 API、`P07` 交付轻量任务会话界面）；`benchmarks/ACCEPTANCE_METRICS.md` 中除 `SRVR == 0%` 与 `TECR == 100%` 两项硬门禁外的开发期定量验收候选阈值（`PROPOSED_THRESHOLD`）；以及双上游 `PROJECT Ω / Ω-H` 真实版本、接口与硬件成熟度核实（`UNKNOWN / GATED BY UPSTREAM`）。

## 下一步
将 `agy/p01-01-product-spec` 最新提交及 `P01-01-R1` 完整离线工程交付包移交独立成果复验，并提请用户审核确认量化阈值及批准合入 `main`；合入完成前严禁提前启动 `P02` 或编写 `src/` 下的 Agent Runtime 代码；`P03` 与 `P08` 在获得双上游真实证据前继续保持 `BLOCKED / GATED BY UPSTREAM`。

## 更新规则
每个工作包结束更新状态、实际证据路径、测试结果、缺陷、阻塞、决策与下一步。未知值写 UNKNOWN；未运行写 NOT RUN。不得将模型自评视为通过。
