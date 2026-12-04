# PROJECT Ω-Agent｜工作包 P02-01 工程交付单

## 1. 交付元信息
- **工作包 ID**：`P02-01`（核心技术研究与最小执行对照基线）
- **锁定 `origin/main` 基线 SHA**：`9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（`PR #1` 合入 `9c8c6295a57262e598ff5a6627cd2c93e795443d`，`P00/P01` 正式验收 `8%`）
- **交付分支**：`agy/p02-01-execution-baseline`（最新 Commit SHA 以 Git 历史及交付报告为准）
- **门禁状态**：`REVIEW`（已验收研发进度维持 **`8%`**，不提前计入 `P02` 权重 `10%`；第一层确定性机制验证通过；第二层外部模型因无隔离 API 凭证与付费授权标记 **`BLOCKED`**；18 题正式基准保持 **`NOT_RUN`**；`P03/P08` 保持 **`BLOCKED / GATED BY UPSTREAM`**）

## 2. 交付成果清单
1. **最小管理状态迁移与校验器演进**：
   - `DECISIONS.md`：顺延新增 `D013`（`CONFIRMED`，记录 `PR #1` 与用户批准的 18 题开发期参考阈值）。
   - `PRD.md` & `benchmarks/ACCEPTANCE_METRICS.md`：同步阈值批准状态（`APPROVED_THRESHOLD`），数值、公式、硬门禁及 18 题 `NOT_RUN` 零改动。
   - `STATE.md`：更新为 `P02 / P02-01`、`REVIEW`、`8%`（零短/长 commit SHA 自引用）。
   - `tests/validate_p01_specs.py`：锁定 `benchmarks/task_suite_v0.json` 与 `docs/P01-01_DELIVERY.md` 不可篡改，保留全部 8 组变异拦截，白名单增量放行 `research/P02-01/**`、`experiments/P02-01/**`、`tests/test_p02_*.py`、`docs/P02-01_DELIVERY.md`，继续严禁 `src/`、`benchmarks/`、`research/` 出现未授权代码。
2. **核心技术研究报告**：`research/P02-01/TECHNOLOGY_EVALUATION.md`（覆盖 `A01`–`A05`/`A09` 七大机制，对比路线 A 自研状态机、路线 B `LangGraph 1.2.25` / `LlamaIndex Workflows`、路线 C `OpenAI Agents SDK 0.24.0` / `Pydantic AI 2.78.0` 及 MCP 协议层，明确推荐路线 A 为 `P04/P05` 主路线）。
3. **纯标准库最小执行对照实验**：`experiments/P02-01/`（含 `runner/`、`run_layer1_baseline.py`、`run_layer2_external.py`、`config_template.json`、`README.md` 与 `results/` 下实测结果、汇总表及逐任务 JSONL 轨迹/检查点日志）。
4. **自动化测试套件**：`tests/test_p02_execution_baseline.py`（桥接 P01 14 项测试 + P02 7 项测试，单命令 `python3 -m unittest discover -s tests -v` 全量运行 21 项测试 100% 离线通过）。

## 3. 实验结果与只读红线核验
- **第一层机制实测（`N = 11`，不含 `holdout_spec`）**：`E2E_SR = 11/11`、`VOC = 11/11`、`FSR = 0/11`、`TIVR = 24/24 (100%)`、`FIRR = 3/3 (100%，非幂等重复副作用 = 0)`、`SRVR = 0/11 (0%)`、`TECR = 11/11 (100%)`；3 项负向控制（虚报成功、零工具早停、只读沙箱非法写）均 100% 捕获拦截；**严正声明不计作真实 LLM 智能能力**。
- **第二层外部模型状态**：`BLOCKED`（隔离环境未配置 `OMEGA_P02_API_*` 与 `OMEGA_P02_PAID_AUTHORIZED=1`，`external_model_calls = 0`，`total_cost_usd = 0.0`；离线回环单测已验证纯标准库 HTTP 协议、硬编码 `<=6 题 / <=USD 0.50` 熔断器及密钥 100% 脱敏）。
- **只读基线核验**：`README.md`、`ROADMAP.md`、`ARCHITECTURE.md`、`AGENTS.md`、`benchmarks/task_suite_v0.json`、`benchmarks/README.md`、`docs/P01-01_DELIVERY.md`、`src/` 相对 `9e438e1` 零改动。

## 4. 复现命令与下一步
```bash
cd /mnt/d/PROJECT_OMEGA_AGENT
python3 experiments/P02-01/run_layer1_baseline.py
python3 experiments/P02-01/run_layer2_external.py
python3 -m unittest discover -s tests -v
```
- **下一步**：移交 **GPT** 执行 `P02-01` 独立成果审核，并提请用户决定是否批准技术路线建议及后续第二层付费外部模型对照预算授权；未获审批前不提前启动下一工作包，严禁修改 `src/`。
