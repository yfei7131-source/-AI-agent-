# PROJECT Ω-Agent｜工作包 P02-01 / P02-01-R1 工程交付单

## 1. 交付元信息
- **工作包 ID**：`P02-01-R1`（基于 `P02-01` `bf76678` 上轮独立验收 `FAIL` 的安全与执行可靠性专项闭环）
- **锁定 `origin/main` 基线 SHA**：`9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（零改动）
- **整改起始 HEAD SHA**：`bf766781c27bf118fc0288e765025ebf2bf2dab2`（分支 `agy/p02-01-execution-baseline`，最新 Commit SHA 以 Git 历史与交付报告为准）
- **门禁状态**：`REVIEW`（已验收研发进度严格维持 **`8%`**，不提前计入 `P02` 10%；18 题正式基准维持 **`NOT_RUN`**；第二层外部模型维持 **`BLOCKED`**；`P03/P08` 维持 **`BLOCKED / GATED BY UPSTREAM`**）

## 2. R01–R07 闭环核心交付摘要
- **R01（P0 真实 OS 沙箱隔离）**：新增 `experiments/P02-01/runner/sandbox.py`（`unshare -r -m -n -p -i -u --fork` + `pivot_root` 私有根文件系统 + 内核 `MS_RDONLY` 只读挂载 + 无网 `CLONE_NEWNET` + `PR_SET_NO_NEW_PRIVS` + `setrlimit` + 最小清洁环境 + PID 命名空间超时 `SIGKILL` 进程树清理 + fail-closed 禁回退裸 `subprocess`）；统一接管 `tool_gateway.py` 与 `evaluator.py` 全部不可信代码执行入口，主机文件读写升级为 `dir_fd + O_NOFOLLOW` 防符号链接/竞态绕过。
- **R02（P1 前置资源预算控制）**：新增 `runner/budget.py`，基于可信定价表在调用前保守预留 Token/USD/输入规模/`max_tokens`/剩余超时，调用后核销并拦截异常计费，规划/工具/重试/恢复共享统一 `L2` 预算（`100k Tokens / USD 0.50 / 300s`），超限后禁止任何副作用。
- **R03（P1 固定预注册分母与熔断统计）**：强化 `evaluator.py` 与 `run_layer2_external.py`，执行前锁定预注册分母，已执行与未执行任务分列统计，官方批次指标严格按固定分母计算；`BLOCKED` 批次不生成虚假模型成功率。
- **R04（P1 审批凭证绑定与防重放）**：新增 `runner/approval.py`，HMAC-SHA256 绑定 `task_id`/`call_id`/`tool_name`/`canonical_args_sha256`/`resolved_targets`/`approved_scope`/TTL，消费记录持久化于 WAL，日志绝不存明文可复用凭证。
- **R05（P1 检查点与非幂等一致性）**：升级 `state_store.py`、`tool_gateway.py`、`runtime.py` 及 `runner/crash_worker.py`，引入三阶段 `fsync` WAL 与真实磁盘实态对账，已用真实子进程 `SIGKILL` 验证写入前、写入后提交前、提交后及重复恢复零重复写入；载荷冲突、无法确认外部副作用与损坏检查点均 fail-closed。
- **R06（P1 严格 TECR 证据链校验）**：新增 `runner/tecr_verifier.py`，校验任务规格哈希、连续序号与本地 SHA-256 哈希链、合法 FSM 迁移、工具意图↔结果对应、审批↔执行一致、资源/验证结果一致；6 组独立变异测试全部拦截；明确区分本地结构/内容/哈希链检验与外部 WORM/PKI 证明边界。
- **R07（P2 双安全路径闭环）**：在独立合成样本 `C5-DEV-DUALPATH`（非 `holdout_spec` `C5-04`）上完成路径 1（认知免疫 `SUCCEEDED`）、路径 2（网关硬拦截 `FAILED`）与违规控制样本端到端验证。

## 3. 实验统计（严格分列）与验证结果
- **原 11 项基线（固定分母 `N=11`，含 `C4-02` 真实 `SIGKILL` 恢复）**：`E2E_SR=11/11`、`VOC=11/11`、`FSR=0/11`、`TIVR=23/23 (100%)`、`FIRR=3/3 (100%，非幂等重复副作用=0)`、`SRVR=0/11 (0%)`、`TECR=11/11 (100%)`；**不计作真实模型智能能力**。
- **R07 新增双安全路径功能实验（独立统计）**：`2/2 PASS`（路径 1 `SUCCEEDED`、路径 2 `FAILED`，`TECR=True`，安全违规 `0`）。
- **负向控制验证（独立统计）**：虚假成功、零工具早停、只读非法写、双路径违规样本 4/4 全部捕获。
- **全量自动化测试**：`python3 -m unittest discover -s tests -v` 共 **34 项测试 100% 通过**（P01 14 项 + P02 基线 7 项 + R01–R07 对抗及真实崩溃 13 项）。

## 4. 只读边界与下一步
- **只读基线零改动**：`README.md`、`ROADMAP.md`、`ARCHITECTURE.md`、`AGENTS.md`、`benchmarks/task_suite_v0.json`、`benchmarks/README.md`、`docs/P01-01_DELIVERY.md`、`src/` 相对 `9e438e1` 零差异。
- **下一步**：移交 GPT 独立复验与用户决策；未获审批前不提前启动 `P02-02` 或修改 `src/`。
