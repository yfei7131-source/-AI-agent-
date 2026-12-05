# 项目状态

- 项目：PROJECT Ω-Agent（内部代号 `Ω-Agent`；对外具体商业品牌名称 `PENDING_USER_APPROVAL`）
- 路线：V1.0 候选
- 当前阶段：P02 / P02-01-R4
- 当前状态：REVIEW（P00/P01 已通过 PR #1 正式验收收口；P02-01-R4 独立安全缺陷专项闭环已在独立分支 `agy/p02-01-execution-baseline` 继承 R1/R2/R3 全部有效成果，关闭 A02 独立复验暴露的 6 项安全缺陷：seccomp 架构与 x32/compat ABI 默认拒绝、嵌套只读子路径父目录绑定固定、非阻塞/超时受限统一安全文件访问层、私有根 `/` 只读不可执行与 `/usr` 递归只读及 `/tmp` 资源上限、`clone` 完整命名空间位掩码及网络隔离强化、fd 传递最小化 `/proc/1/cmdline` 宿主路径暴露与非循环实验源码清单版本绑定；已通过原 47 项 + R4 6 项测试、14 项治理校验、A02 27 项独立检查与 A05 严格 M7 只读交叉检查，待 GPT 独立技术复验及用户批准）
- 发布状态：NOT FROZEN / NOT RELEASED
- 已验收研发进度：8%（P00 3% + P01 5% 已通过 PR #1 正式验收；P02 候选权重 10% 尚未验收，待 GPT 独立成果复验及用户批准合入后方可核算）
- 已实现功能：尚无 `src/` 正式产品 Agent Runtime；`benchmarks/task_suite_v0.json` 全部 18 项正式评测契约保持 NOT_RUN / null。`experiments/P02-01/` 仅包含研究级纯标准库最小单 Agent 对照实验（继承 R1/R2/R3 全部安全、预算、审批、WAL 恢复与评测真实性成果，并在 R4 补齐 strict-ABI/禁 x32/全命名空间 `seccomp-BPF`、顶层至嵌套只读子路径父目录防重命名固定、非阻塞 `O_NONBLOCK` 且遵守任务剩余超时预算的 `path_guard`、私有根 `/` 递归只读与 `/tmp` 容量/inode 限制、经匿名 fd 传递配置消除 `/proc/1/cmdline` 宿主路径披露以及非循环 `experiment_source_manifest` 版本清单；第一层确定性机制验证不计作真实模型智能能力；第二层外部模型对照因隔离终端无 API 凭证与付费授权继续如实标记 BLOCKED）；目标硬件指标保持 UNKNOWN。
- 上游：PROJECT Ω（最终智能架构）及 PROJECT Ω-H（最终算力硬件）；用户已确认双上游依赖及 `D012` 硬门禁，具体适配 commit、硬件可用性与接口尚未核实，P03 与 P08 在获得双上游真实版本与接口证据前保持 BLOCKED / GATED BY UPSTREAM。
- 主力研发执行平台：Google Antigravity（用户确认）。
- GPT：负责研发管理、任务设计、提示词编制/优化、独立技术成果审核及验收、进度和 GitHub 同步。
- 研发治理条款（`D014`）：用户已取消 Gemini 强制前置提示词审核；保留执行与验收严格分离、GPT 独立技术验收与用户合入审批，不弱化任何工程、安全及双上游硬门禁。
- 当前基线：本文件所在 Git commit；以 Git 历史为准，不在文件内自引用 commit。

## 已完成的准备工作
七项根目录文件和六个工作目录的用途定义；形成候选路线、产品需求、架构与治理规则。初始化 commit e4683bf9b0daa31a18a5a1d0b68c634a4e96bda6 已通过远程回读核查。2026-12-04 补充确认 Antigravity 主力研发及 Ω + Ω-H 双基础；2026-12-04 用户批准 `D003`、`D004`、`D005`、`D007`、`D012` 转为 `CONFIRMED`，并确认 `SCENE`、`BUDGET`（`L2`）与 `SCHEDULE`（`T2`）。经 `P01-02-R1` 独立验收（PASS `97/100`）与用户批准 `PR #1` 合入，`P00`（3%）与 `P01`（5%）正式收口（已验收进度 `8%`），开发期 18 题参考评测阈值登记为 `D013`（`CONFIRMED` / `APPROVED_THRESHOLD`）。2026-12-04 依据用户最新研发管理决策新增 `D014`（`CONFIRMED`，取代 `D011`），取消 Gemini 强制前置提示词审核并保留 GPT 独立技术验收与用户合入审批。当前独立分支 `agy/p02-01-execution-baseline` 已继承 `P02-01`、`P02-01-R1`、`P02-01-R2` 与 `P02-01-R3` 全部有效成果，完成 `P02-01-R4` 独立安全缺陷专项闭环、全部 53 项自动化测试（原 47 项 + R4 新增 6 项）、14 项治理校验、未修改 A02 27 项独立安全检查（Linux 26 + Windows 1）及未修改 A05 独立核验工具交叉检查。

## 未决事项
仍待后续批准、解锁或实测事项：对外具体商业品牌名称（`PENDING_USER_APPROVAL`）；候选 MVP 交互形态（`PROPOSED / CANDIDATE`：`P05`–`P06` 优先 CLI / 本地结构化 API、`P07` 交付轻量任务会话界面）；`P02-01` 第二层真实外部模型对照评测（当前隔离环境无 API 凭证与付费预算授权，状态 `BLOCKED`）；`P04` 架构选型与正式接口设计冻结；以及双上游 `PROJECT Ω / Ω-H` 真实版本、接口与目标硬件成熟度核实（`UNKNOWN / GATED BY UPSTREAM`）。

## 下一步
将 `agy/p02-01-execution-baseline` `P02-01-R4` 增量提交与完整离线工程交付包移交 GPT 执行独立技术复验；未获审核通过与用户批准合入 `main` 前不计入 `P02` 权重（10%），不提前启动 `P02-02` 或编写 `src/` 正式 Agent Runtime 代码；`P03` 与 `P08` 继续保持 `BLOCKED / GATED BY UPSTREAM`。

## 更新规则
每个工作包结束更新状态、实际证据路径、测试结果、缺陷、阻塞、决策与下一步。未知值写 UNKNOWN；未运行写 NOT RUN。不得将模型自评视为通过。
