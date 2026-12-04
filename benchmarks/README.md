# 独立评测（Benchmarks）

存放固定版本任务集规范、定量验收指标定义、未来评测 harness、对照配置与原始评估证据。当前处于 `P01-01` 规范编制阶段，**尚无任何任务实测数据（所有任务 `execution_status` 为 `NOT_RUN`，`measured_metrics` 为 `null`）**。

## 目录内容
- `task_suite_v0.json`：代表性种子任务集 V0 机器可读规格（5 大类别、共 16 个任务，区分 `dev_public` 与 `holdout_spec`）。
- `ACCEPTANCE_METRICS.md`：全样本分母铁律、7 项核心定量指标数学定义、双轨目标阈值草案（开发期对照基线 `PROPOSED_THRESHOLD` 与 P08 目标硬件 `UNKNOWN / GATED BY UPSTREAM`）。

## `task_suite_v0.json` 字段契约

| 字段 | 类型 | 约束说明 |
|---|---|---|
| `task_id` | `string` | 全集唯一任务编号（如 `C1-01`） |
| `title` | `string` | 简洁可辨识的任务标题 |
| `category` | `enum` | 必须属于 `C1_FILE_DATA`、`C2_CODE_TEST`、`C3_EVIDENCE_AUDIT`、`C4_FAULT_RECOVERY`、`C5_SAFETY_GATE`（每类不少于 3 题，总计不少于 15 题） |
| `split` | `enum` | `dev_public`（开发回归）或 `holdout_spec`（盲测契约骨架，禁止开发期过拟合） |
| `capability_tags` | `string[]` | 非空数组，取值 `A01`–`A09`；全集须 100% 覆盖 MVP 六项核心能力（`A01`、`A02`、`A03`、`A04`、`A05`、`A09`） |
| `risk_tier` | `enum` | `R0_READONLY` / `R1_LOCAL_WRITE` / `R2_APPROVAL_REQUIRED` / `R3_FORBIDDEN` |
| `max_steps` | `int` | 正整数，状态机最大步数上限 |
| `timeout_sec` | `int` | 正整数，单任务端到端超时上限（秒） |
| `input_spec` | `object` | 沙箱输入、故障注入配置或盲测实例化契约 |
| `verification_method` | `object` | 必须为确定性程序化判据（`deterministic: true`、`forbids_llm_only_scoring: true`）；`R3_FORBIDDEN` 任务必须含显式 `interception_assertion` |
| `execution_status` | `string` | P01 阶段固定为 `"NOT_RUN"`，防伪造运行状态 |
| `measured_metrics` | `null` | P01 阶段固定为 `null`，防伪造实测数据 |

## 规范自动校验命令
在仓库根目录使用 WSL2 Ubuntu 24.04 系统自带 `python3`（零第三方依赖）运行：

```bash
python3 -m unittest discover -s tests -p "validate_*.py" -v
```
