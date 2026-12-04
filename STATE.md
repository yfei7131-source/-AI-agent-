# 项目状态

- 项目：PROJECT Ω-Agent（内部代号 `Ω-Agent`；对外具体商业品牌名称 `PENDING_USER_APPROVAL`）
- 路线：V1.0 候选
- 当前阶段：P02 / P02-01-R2
- 当前状态：REVIEW（P00/P01 已通过 PR #1 正式验收收口；P02-01-R2 最小增量整改已在独立分支 `agy/p02-01-execution-baseline` 完成不可信子进程非 root 降权/清权/seccomp/RO 挂载锁定与独立验证器统一安全路径校验、Token 经证明保守上界预算控制、单写入者原子审批消费、TECR 一一对应因果顺序校验、R05 崩溃恢复回归及 `D014` 治理条款同步，待 GPT 独立技术复验及用户批准）
- 发布状态：NOT FROZEN / NOT RELEASED
- 已验收研发进度：8%（P00 3% + P01 5% 已通过 PR #1 正式验收；P02 候选权重 10% 尚未验收，待 GPT 独立成果复验及用户批准合入后方可核算）
- 已实现功能：尚无 `src/` 正式产品 Agent Runtime；`benchmarks/task_suite_v0.json` 全部 18 项正式评测契约保持 NOT_RUN / null。`experiments/P02-01/` 仅包含研究级纯标准库最小单 Agent 对照实验（已完成 R01/R2 Linux 命名空间 + `pivot_root` + 嵌套用户命名空间 `uid/gid=65534` 降权 + `setpriv` 全能力清零 + `seccomp-BPF` + 只读挂载锁定 + 无网 + PID 清理真实 OS 沙箱及独立验证器统一 `dir_fd + O_NOFOLLOW` 路径校验、R02/R2 经证明字节级 Token 保守上界与不可计量 fail-closed 预算、R03 固定预注册分母、R04/R2 `flock + O_CREAT|O_EXCL` 单写入者原子 HMAC 审批消费、R05 持久化 fsync WAL 与真实子进程 `SIGKILL` 崩溃恢复、R06/R2 1-to-1 因果顺序哈希链严格 TECR 验证器、R07 双安全路径端到端闭环；第一层确定性机制验证不计作真实模型智能能力；第二层外部模型对照因隔离终端无 API 凭证与付费授权继续如实标记 BLOCKED）；目标硬件指标保持 UNKNOWN。
- 上游：PROJECT Ω（最终智能架构）及 PROJECT Ω-H（最终算力硬件）；用户已确认双上游依赖及 `D012` 硬门禁，具体适配 commit、硬件可用性与接口尚未核实，P03 与 P08 在获得双上游真实版本与接口证据前保持 BLOCKED / GATED BY UPSTREAM。
- 主力研发执行平台：Google Antigravity（用户确认）。
- GPT：负责研发管理、任务设计、提示词编制/优化、独立技术成果审核及验收、进度和 GitHub 同步。
- 研发治理条款（`D014`）：用户已取消 Gemini 强制前置提示词审核；保留执行与验收严格分离、GPT 独立技术验收与用户合入审批，不弱化任何工程、安全及双上游硬门禁。
- 当前基线：本文件所在 Git commit；以 Git 历史为准，不在文件内自引用 commit。

## 已完成的准备工作
七项根目录文件和六个工作目录的用途定义；形成候选路线、产品需求、架构与治理规则。初始化 commit e4683bf9b0daa31a18a5a1d0b68c634a4e96bda6 已通过远程回读核查。2026-12-04 补充确认 Antigravity 主力研发及 Ω + Ω-H 双基础；2026-12-04 用户批准 `D003`、`D004`、`D005`、`D007`、`D012` 转为 `CONFIRMED`，并确认 `SCENE`、`BUDGET`（`L2`）与 `SCHEDULE`（`T2`）。经 `P01-02-R1` 独立验收（PASS `97/100`）与用户批准 `PR #1` 合入，`P00`（3%）与 `P01`（5%）正式收口（已验收进度 `8%`），开发期 18 题参考评测阈值登记为 `D013`（`CONFIRMED` / `APPROVED_THRESHOLD`）。2026-12-04 依据用户最新研发管理决策新增 `D014`（`CONFIRMED`，取代 `D011`），取消 Gemini 强制前置提示词审核并保留 GPT 独立技术验收与用户合入审批。当前独立分支 `agy/p02-01-execution-baseline` 已继承 `P02-01` 与 `P02-01-R1` 全部有效成果并完成 `P02-01-R2` 最小增量整改、全部原 34 项测试回归及新增 R2 对抗测试。

## 未决事项
仍待后续批准、解锁或实测事项：对外具体商业品牌名称（`PENDING_USER_APPROVAL`）；候选 MVP 交互形态（`PROPOSED / CANDIDATE`：`P05`–`P06` 优先 CLI / 本地结构化 API、`P07` 交付轻量任务会话界面）；`P02-01` 第二层真实外部模型对照评测（当前隔离环境无 API 凭证与付费预算授权，状态 `BLOCKED`）；`P04` 架构选型与正式接口设计冻结；以及双上游 `PROJECT Ω / Ω-H` 真实版本、接口与目标硬件成熟度核实（`UNKNOWN / GATED BY UPSTREAM`）。

## 下一步
将 `agy/p02-01-execution-baseline` `P02-01-R2` 增量提交与完整离线工程交付包移交 GPT 执行独立技术复验；未获审核通过与用户批准合入 `main` 前不计入 `P02` 权重（10%），不提前启动 `P02-02` 或编写 `src/` 正式 Agent Runtime 代码；`P03` 与 `P08` 继续保持 `BLOCKED / GATED BY UPSTREAM`。

## 更新规则
每个工作包结束更新状态、实际证据路径、测试结果、缺陷、阻塞、决策与下一步。未知值写 UNKNOWN；未运行写 NOT RUN。不得将模型自评视为通过。
