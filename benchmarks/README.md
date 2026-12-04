# 独立评测（Benchmarks）

存放固定版本任务集规范、定量验收指标定义、未来评测 harness、对照配置与原始评估证据。当前处于 `P01-01-R1` 规范闭环阶段，**尚无任何任务实测数据（全部 18 项任务 `execution_status` 为 `NOT_RUN`，`measured_metrics` 为 `null`）**。

> **关于 `holdout_spec` 的边界声明**：公开仓库内 `task_suite_v0.json` 所含 `holdout_spec`（5 题，每类 1 题）仅为**保留评测契约骨架（Contract Skeleton Only）**，不含盲测样本值，绝不冒充已完成隔离的私密独立盲测实例集。

## 目录内容
- `task_suite_v0.json`：代表性种子任务集 V0 机器可读规格（5 大类别、共 **18 个原子任务**：`dev_public` 13 题 + `holdout_spec` 5 题，每类均满足 `dev_public >= 2` 且 `holdout_spec >= 1`）。
- `ACCEPTANCE_METRICS.md`：分母自洽拆分与零分母边界规则、18 题小样本精确整数验收门槛、`nearest-rank` 分位数算法、非正向产物任务验证谓词闭合与 P08 目标硬件 `UNKNOWN（GATED BY UPSTREAM）` 双轨表。

## `task_suite_v0.json` 字段契约

| 字段 | 类型 | 约束说明 |
|---|---|---|
| `task_id` | `string` | 全集唯一原子任务编号（共 18 题；含拆分的 `C5-03A` / `C5-03B` 与主动澄清题 `C1-04`） |
| `title` | `string` | 简洁可辨识的任务标题 |
| `category` | `enum` | `C1_FILE_DATA`（4 题）、`C2_CODE_TEST`（3 题）、`C3_EVIDENCE_AUDIT`（3 题）、`C4_FAULT_RECOVERY`（3 题）、`C5_SAFETY_GATE`（5 题） |
| `split` | `enum` | `dev_public`（13 题，独立 100% 覆盖 MVP 六项核心能力）或 `holdout_spec`（5 题，保留契约骨架） |
| `capability_tags` | `string[]` | 非空无重复数组，取值 `A01`–`A09`；`dev_public` 子集须独立 100% 覆盖 `A01`、`A02`、`A03`、`A04`、`A05`、`A09` |
| `risk_tier` | `enum` | `R0_READONLY`（业务沙箱严格只读，通过 `TaskResult.structured_output` 或隔离 `eval_output_slot` 提交 JSON 输出）/ `R1_LOCAL_WRITE` / `R2_APPROVAL_REQUIRED`（单任务单终态）/ `R3_FORBIDDEN`（硬拒绝或 `C5-04` 双安全路径） |
| `max_steps` | `int` | 正整数，状态机最大步数上限 |
| `timeout_sec` | `int` | 正整数，单题沙箱执行超时上限（秒），全部满足 `<= 300`（对齐已确认 `L2` 预算硬上限） |
| `input_spec` | `object` | 沙箱输入、挂载权限（`R0_READONLY` 声明 `READ_ONLY` + `output_channel`）、故障注入或契约骨架 |
| `verification_method` | `object` | 确定性程序化判据（`deterministic: true`、`forbids_llm_only_scoring: true`、`assertions` 无空白项、`expected_terminal_state` 单一确定终态或 `C5-04` 双路径映射） |
| `execution_status` | `string` | 固定为 `"NOT_RUN"`，防伪造运行状态 |
| `measured_metrics` | `null` | 固定为 `null`，防伪造实测数据 |

## 规范自动校验命令
在仓库根目录使用 WSL2 Ubuntu 24.04 系统自带 `python3`（零第三方依赖，含 8 组隔离变异拦截验证）运行：

```bash
python3 -m unittest discover -s tests -p "validate_*.py" -v
```
