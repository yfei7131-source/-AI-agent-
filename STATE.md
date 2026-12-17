# 项目状态

- 项目：PROJECT Ω-Agent（内部代号 `Ω-Agent`；对外具体商业品牌名称 `PENDING_USER_APPROVAL`）
- 路线：V1.0 候选
- 当前阶段：P02 / P02-CLOSE
- 当前状态：PASS（D015 用户批准；P02 技术验收及正式合入收口，P04 候选设计为下一工作阶段，未启动正式 Runtime）
- 发布状态：NOT FROZEN / NOT RELEASED
- 已验收研发进度：18%（P00 3% + P01 5% 已通过 PR #1 正式验收；P02 10% 依 D015 在本集成 PR 合入 main 后正式生效；候选分支本身不计权）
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
P02-CLOSE 后开展 P04 候选架构设计；最终冻结须取得 P03 相关门禁证据。A03 直连 R4 TECR 22/39（17/39 失败）保持 FAIL，A04 接口保持 CANDIDATE，均不得直接进入正式 Runtime；Layer2 保持 BLOCKED，18 题保持 NOT_RUN，P03/P08 保持 BLOCKED / GATED BY UPSTREAM。详见 docs/P02-CLOSE.md。

## 更新规则
每个工作包结束更新状态、实际证据路径、测试结果、缺陷、阻塞、决策与下一步。未知值写 UNKNOWN；未运行写 NOT RUN。不得将模型自评视为通过。


## 中央治理当前状态补充（DEC-260｜2026-12-14）
以上P02/main内容为历史正式验收基线记录，不代表当前工程候选及中央研发状态。当前正式验收仍为18%（3/10），研发阶段 P05 STEP08 / IC03 / WP-A，CONSOL01已由用户提交 / WAIT_DELIVERY，授权唯一Codex按DEC-259固定合同执行；实际T0及结果未独立验证，不重复下发。原始工程固定Commit 055cff85f4f1ac7c65642920faa607aa9a56459a / Tree 329c43496e816c5c4fe0091c82dd9b8b078935cb，原始Git归档 CLOSED_SCOPED。新永久规则 [AGENT-OUTPUT-SYNC V1.0](governance/AGENT_OUTPUT_SYNC_V1.0.md)（DEC-260）用于后续获批任务，现有工程合同LOCAL_ONLY不追溯改变。仓库公开，私有证据原件归档 WAIT；五核心根因OPEN、formal Runtime WAIT、B2 HOLD、real LLM BLOCKED、official 18 NOT_RUN、PERF-R1 WAIT、Antigravity HOLD。继承所有其余历史门禁。最新提交回执固定于 a0fe05f4a473447c82bf844da003d0cf6a17547b，下一研发决策 DEC-261（CONSOL01交付后中央验收）。此补充只更新中央治理状态，不晋升正式阶段或修改main。


## 中央治理状态追加｜DEC-261（2026-12-14）
CONSOL01实际工程交付限定接收，REWORK_SCOPED。四份生产源码、三份专项测试、22/22清单、21/21索引、892文件候选Tree cdff7caec7918d778c8cdf199aa3dc14d3e28a80 已有中央独立重建证据；报告本地Commit 411003a5aa323ac56e340a1308a40be49f9e827d 原始对象待核，工程原件LOCAL_ONLY，外层原始独立SHA256缺失。六项中央P1审查事项OPEN，历史12项失败记录及4跳过保留。正式18%不变，P05 STEP08 / WP-A。R1仅合同候选，NOT_AUTHORIZED，下一DEC-262。继承[DEC-261合同](governance/DEC-261_CONSOL01_ACCEPTANCE_R1_CONTRACT.md)及[AGENT-OUTPUT-SYNC V1.0](governance/AGENT_OUTPUT_SYNC_V1.0.md)。当前CONSOL01不重复下发；B2 HOLD、正式Runtime WAIT、real LLM BLOCKED、official 18 NOT_RUN、PERF-R1 WAIT、私有原件归档WAIT。历史门禁及main保持不变。


## 中央治理状态追加｜DEC-262（2026-12-14）
CORE-ENGINEERING-FIRST V1.0与PROMPT-QA V3.0正式规则冻结，后续任务强制继承，同时保留AGENT-OUTPUT-SYNC V1.0。CONSOL01 REWORK_SCOPED，五根因及六P1 OPEN，R1尚未下发/NOT_AUTHORIZED；新增[核心工程补充合同](governance/DEC-262_CONSOL01_R1_CORE_ENGINEERING_ADDENDUM.md)，最终完整执行提示词须V3复评及正式授权。下一决策DEC-263（R1授权），不新增工程窗口。正式进度18%、3/10、P05 STEP08 / WP-A不变。原始工程归档 CLOSED_SCOPED，当前892文件候选LOCAL_ONLY，原始外层独立SHA256缺失，私有原件归档WAIT，正式Runtime WAIT、B2 HOLD、real LLM BLOCKED、official 18 NOT_RUN、PERF-R1 WAIT、Antigravity HOLD，所有其他历史门禁保持。规则：[CORE](governance/CORE_ENGINEERING_FIRST_V1.0.md)；[QA V3](governance/PROMPT_ENGINEERING_STANDARD_V3.0.md)。


## 中央治理状态追加｜DEC-263（2026-12-14）
用户批准唯一合法本地Codex执行CONSOL01-R1、必要时独立Tree等价恢复以及限定自主工程与本地增量交付。详见[DEC-263授权及V3审核](governance/DEC-263_CONSOL01_R1_AUTHORIZATION_PROMPT_QA.md)。DESIGN_QUALIFIED / CONDITIONAL_T0 / NOT_SUBMITTED；实际关键候选输入及本地环境待核实，不得提前开工；未授权远端工程上传。正式18%、3/10、P05 STEP08 / WP-A；CONSOL01 REWORK_SCOPED，5根因及6 P1 OPEN；全部历史门禁保留。下一DEC-264。


## DEC-264 · 2026-12-16
[DEC-264-01—04 批准及续研合同](governance/DEC-264_CONSOL01_R1_RESUME.md)。首次 R1 已执行，诊断限定接收，生产 BLOCKED。中央找回原 CONSOL01 包，批准原唯一窗口条件续研，续研提交未确认，T0 待核。18%，3/10，P05 STEP08 / IC03 / WP-A，5 根因与 6 P1 OPEN，工程 LOCAL_ONLY，继承全部门禁。下一 DEC-265。


## DEC-265｜2026-12-17
用户批准01—05，暂缓R1恢复，保留BLOCKED及全部历史门禁；独立本地MVP及前端原型条件准入，禁止生产源码修改及远端原件上传。详见[阶段合同](governance/DEC-265_MVP_PROTOTYPE_CONTRACT.md)。正式18%，3/10，P05 STEP08 IC03；续研未提交，下一DEC-266。
