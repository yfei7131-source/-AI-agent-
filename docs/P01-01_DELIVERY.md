# PROJECT Ω-Agent｜工作包 P01-01 工程交付单

## 1. 交付元信息
- **工作包 ID**：`P01-01`（REV2，对齐 `702c1db` / `D011` 治理模型）
- **起始基线 SHA**：`702c1dbe3a3af1504c693392327e9170f0ad1edb`
- **交付分支**：`agy/p01-01-product-spec`（最新 Commit SHA 以该分支 Git 历史及最终交付汇报为准）
- **执行平台**：Google Antigravity（独立目录 `/mnt/d/PROJECT_OMEGA_AGENT`，零第三方包依赖）
- **门禁状态**：`REVIEW`（规范静态自检通过；实测评测 `NOT_RUN`；硬件相关指标 `UNKNOWN / GATED BY UPSTREAM`；待 **GPT 独立成果审核** 及 **用户批准**，严禁自判 `PASS` 或合入 `main`）

## 2. 文件变更清单（严格遵守所有权边界）

| 类别 | 文件路径 | 交付内容摘要 |
|---|---|---|
| 修改 | `AGENTS.md` | 完整保留 `D011` 角色与交接链，增补独立特性分支交付与双上游硬门禁保护细则 |
| 修改 | `DECISIONS.md` | 保留 `D001`–`D011`（`D011` `CONFIRMED`），顺延新增 `D012`（`PROPOSED`），补充 5 张 `PROPOSED` ADR 卡片 |
| 修改 | `STATE.md` | 同步分支 `REVIEW` 状态与产物证据路径，已验收进度保持 `0%`，不自引用当前分支 commit |
| 修改 | `PRD.md` | 深化为 V1.0-RC1 候选定稿：双轨后端边界、三类核心场景、`NON-GOALS`、`A01`–`A09` 矩阵、四级风险与 4 项 `PENDING_USER_APPROVAL` 表 |
| 修改 | `benchmarks/README.md` | 补全评测目录说明、`task_suite_v0.json` 字段契约与离线校验入口命令 |
| 新增 | `benchmarks/task_suite_v0.json` | 5 大类别共 16 个代表性种子任务规格（11 `dev_public` + 5 `holdout_spec`），MVP 六项能力全覆盖，全量 `NOT_RUN` / `null` |
| 新增 | `benchmarks/ACCEPTANCE_METRICS.md` | 全样本分母铁律、7 项核心指标数学定义、开发期 `PROPOSED_THRESHOLD` 与 P08 `UNKNOWN（GATED BY UPSTREAM）` 双轨表 |
| 新增 | `tests/validate_p01_specs.py` | 纯 Python 3 标准库自动校验器（12 项测试用例覆盖任务集 Schema、治理一致性、防伪造与只读区锁保护） |
| 新增 | `docs/P01-01_DELIVERY.md` | 本工程交付单（严格控制在 120 行以内） |
| 新增 | `.gitignore` | 仅忽略 `__pycache__/` 与 `*.pyc` |

- **锁定只读区核验**：`README.md`、`ROADMAP.md`、`ARCHITECTURE.md`、`src/`、`experiments/`、`research/` 均与 `702c1db` 零改动。

## 3. 可运行校验入口与复现命令
- **校验入口**：`tests/validate_p01_specs.py`（依赖仅限 WSL2 Ubuntu 24.04 自带 `python3` 标准库：`json`、`pathlib`、`re`、`unittest`、`hashlib`）
- **复现命令**：
  ```bash
  cd /mnt/d/PROJECT_OMEGA_AGENT
  python3 -m unittest discover -s tests -p "validate_*.py" -v
  git diff origin/main -- README.md ROADMAP.md ARCHITECTURE.md src/ experiments/ research/
  ```
- **预期结果**：全部 12 项 `unittest` 校验用例 `OK`；只读锁定区 `git diff` 输出为空。

## 4. 门禁自检状态
- **已通过规范与治理静态校验**：任务集结构与 5 类 >=3 / 总数 >=15 约束、MVP 能力全覆盖、`R3_FORBIDDEN` 拦截判据与 `R2_APPROVAL_REQUIRED` 审批判据、反伪造 `NOT_RUN` / `null` 约束、`D011`/`D012` 与 `STATE.md` 0% 进度约束、锁定只读基线 SHA256 零篡改。
- **未运行项（`NOT_RUN`）**：尚无 P05 可运行 Agent，全部 16 项基准任务执行与指标采集状态均为 `NOT_RUN`。
- **上游阻塞未知项（`UNKNOWN / GATED BY UPSTREAM`）**：`PROJECT Ω` 与 `PROJECT Ω-H` 真实上游 commit、算子/接口契约、目标硬件实测延迟/吞吐/功耗/能效均维持 `UNKNOWN`，`P03` 与 `P08` 保持硬门禁阻塞。

## 5. 待 GPT 审核与用户批准清单（`PENDING_USER_APPROVAL`）
1. **ADR 冻结决策（5 项）**：`D003`（项目正式名称）、`D004`（P00–P09 阶段与权重）、`D005`（双轨 `ModelAdapter` 策略）、`D007`（单 Agent 先行与多 Agent 增益门禁）、`D012`（独立分支交付机制与双上游硬门禁）。
2. **`PRD.md` 产品与管理参数（4 项）**：项目正式名称、首发核心场景优先级（推荐 `S1+S2`）、开发期单任务 Token/成本预算档位（推荐 `L2`）、P01–P07 周期节奏（推荐 `T2`）。
3. **`benchmarks/ACCEPTANCE_METRICS.md`**：开发期对照基线全部 `PROPOSED_THRESHOLD` 候选阈值。

## 6. 残余风险与下一步
- **残余风险**：
  1. 双上游 `PROJECT Ω / Ω-H` 冻结时间与真实接口尚未核实，`P03` / `P08` 存在外部阻塞风险；
  2. `task_suite_v0.json` 的 `dev_public` 具体沙箱夹具文件与 `holdout_spec` 盲测实例化脚本留待 `P02` / `P05` 评测 harness 阶段构建，当前仅冻结规格契约；
  3. 开发期阈值（`PROPOSED_THRESHOLD`）尚无真实对照跑分校准，需在 `P02` 基线对照实测后复核微调。
- **下一步**：移交 **GPT** 执行 `P00-02 / P01-01` 独立成果审核并提请用户批准上述待决清单；经审核签发 `PASS` 且用户批准合入 `main` 后，按 `D011` 流程（GPT 编制 → Gemini 独立核实）下发 `P02` 正式指令。
