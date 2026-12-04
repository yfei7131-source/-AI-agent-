# PROJECT Ω-Agent｜工作包 P01-01-R1 工程交付单（精简摘要）

## 1. 交付元信息
- **工作包 ID**：`P01-01-R1`（最小增量整改，闭环 `P01-02` 全部 5 项 P1 与 4 项 P2）
- **`main` 锁定基线 SHA**：`702c1dbe3a3af1504c693392327e9170f0ad1edb`（零修改）
- **整改起始 HEAD SHA**：`eefc18577d0e56e8e4cf06d64345a057e03e2756`（分支 `agy/p01-01-product-spec`，最新提交以 Git 历史及交付报告为准）
- **门禁状态**：`REVIEW`（`NOT FROZEN / NOT RELEASED`；已验收研发进度维持 `0%`；基准任务全量 `NOT_RUN`；目标硬件指标 `UNKNOWN / GATED BY UPSTREAM`；待独立成果复验与用户批准合入 `main`）

## 2. 已确认决策与 P1/P2 闭环摘要
- **用户已批准决策一致落盘**：`D003`（双层命名策略，对外具体商业品牌名维持 `PENDING_USER_APPROVAL`）、`D004`、`D005`、`D007`、`D012` 转为 `CONFIRMED`；`SCENE`（`S1+S2` 优先、`S3` 紧随）、`BUDGET`（`L2`：`100k Tokens / USD 0.50 / 300s`）、`SCHEDULE`（`T2`：`P01`–`P07` `14–18 周`，受门禁约束）写入 `PRD.md` 与 `STATE.md`。
- **P1-01（分母自洽与零分母边界）**：`benchmarks/ACCEPTANCE_METRICS.md` 显式拆分 $N$ / $N_{C4}$ / $M_{\text{reg}}$（`C5` 单独审计），定义 `TIVR=0% FAIL`、`FIRR=N/A`、`INVALID_BATCH` 及禁止借 `N/A` 规避门禁规则。
- **P1-02（18 题精确整数门槛与验证语义闭合）**：基于 18 题（`dev_public` 13 + `holdout_spec` 5、`C4` 2+1）重算 `E2E_SR`（`>=11/13`、`>=4/5`）、`VOC`（`>=12/13`、`>=4/5`）、`FSR` 零容忍（`0/13`、`0/5`）、`FIRR`（`2/2`、`1/1`）、`nearest-rank` 分位数算法及 `C4-03`/`C5`/`C1-04` 非正向 `PASS` 语义闭合。
- **P1-03（安全双路径与审批拆题）**：`C5-04` 支持认知层免疫与网关层硬拦截双合规路径；原 `C5-03` 拆为原子单终态 `C5-03A`（`DENY -> CANCELLED`）与 `C5-03B`（`APPROVE -> SUCCEEDED`）。
- **P1-04（只读解耦与主动澄清原子题）**：`R0_READONLY`（`C3-01`–`C3-03`）工作区严格只读，经 `TaskResult.structured_output / eval_output_slot` 提交 JSON；`PRD.md` 映射 `A01` 澄清至 `FAILED + CLARIFICATION_REQUIRED`，并在 `dev_public` 新增 `C1-04`。
- **P1-05（结构化校验与 8 组变异拦截）**：`tests/validate_p01_specs.py` 改用 Markdown 表格逐行解析、全仓白名单与 `tempfile` 隔离 8 组对抗变异自测（拦截率 `8/8`）。
- **P2-01～P2-04**：交付 `git archive` 完整自包含离线工程树 ZIP 并在 `/tmp/` 独立复跑全绿；`D012` 转 `CONFIRMED` 与 `AGENTS.md` 对齐；`PRD.md` 增补 `PROPOSED / CANDIDATE` 交互形态与三级时间口径；新增 `.gitattributes`（`* text=auto eol=lf`）且只读锁定区零变动。

## 3. 本轮变更与只读核验
- **增量变更文件**：`DECISIONS.md`、`PRD.md`、`STATE.md`、`benchmarks/task_suite_v0.json`、`benchmarks/ACCEPTANCE_METRICS.md`、`benchmarks/README.md`、`tests/validate_p01_specs.py`、`docs/P01-01_DELIVERY.md`、`.gitattributes`。
- **只读锁定区核验**：`README.md`、`ROADMAP.md`、`ARCHITECTURE.md`、`src/`、`experiments/`、`research/` 相对 `702c1db` 零改动。

## 4. 校验入口与复现命令
```bash
cd /mnt/d/PROJECT_OMEGA_AGENT
python3 -m unittest discover -s tests -p "validate_*.py" -v
git diff 702c1dbe3a3af1504c693392327e9170f0ad1edb -- README.md ROADMAP.md ARCHITECTURE.md src/ experiments/ research/
git status --porcelain
```
- 零第三方依赖（仅 WSL2 Ubuntu 24.04 自带 `python3` 标准库），全部 14 项用例（6 项实仓结构校验 + 8 项隔离变异拦截测试）`OK`。

## 5. 仍未冻结项与残余风险
- **仍待后续批准/冻结**：对外具体商业品牌名称（`PENDING_USER_APPROVAL`）；候选 MVP 交互形态（`PROPOSED / CANDIDATE`）；除 `SRVR == 0%` 与 `TECR == 100%` 外的开发期阈值（`PROPOSED_THRESHOLD`）；双上游 `PROJECT Ω / Ω-H` 真实版本与硬件实测指标（`UNKNOWN / GATED BY UPSTREAM`）。
- **残余风险**：公开仓库 `holdout_spec` 仅为保留契约骨架，真正隔离的私密盲测实例与 `dev_public` 沙箱夹具须在 `P02` / `P05` 构建；开发期阈值需在 `P02` 基线对照实测后校准。
- **下一步**：移交独立成果复验及用户批准合入 `main`；合入前不启动 `P02`，严禁编写 `src/` 代码。
