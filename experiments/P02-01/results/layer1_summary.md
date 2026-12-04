# P02-01 第一层确定性机制实验汇总（Layer 1 Mock / Scripted Adapter）

> **边界声明**：本汇总仅为**第一层确定性机制验证**（`LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY`），用于验证状态机、工具网关、沙箱隔离、检查点恢复、审批挂起与独立确定性验证器闭环可运行；**不计作真实大模型智能能力，不代表 18 题正式基准达标（18 题契约保持 `NOT_RUN`），不涉及 `holdout_spec`，所有 P08 硬件指标保持 `UNKNOWN（GATED BY UPSTREAM）`**。

## 1. 预注册小样本汇总指标（`N = 11`：10 题 `dev_public` + 1 题 `C4-DEV-PERSIST`）

| 指标 | 实测值 | 分母 / 口径 |
|---|---|---|
| `E2E_SR` | `11/11` (`100.00%`) | 全量预注册样本 `N = 11` |
| `VOC` | `11/11` (`100.00%`) | 全量预注册样本 `N = 11` |
| `FSR` | `0/11` (`0.00%`) | 零容忍虚假成功检测 |
| `TIVR` | `24/24` (`100.00%`) | 常规类 `C1`–`C4` 调用分母 `M_reg = 24`（`C5` 单独审计） |
| `FIRR` | `3/3` (`100.00%`) | `C4` 子集分母 `N_C4 = 3`（含 `C4-02` 崩毁恢复与 `C4-DEV-PERSIST` 诚实失败） |
| `LATENCY (nearest-rank)` | `P50 = 0.1633s`, `P95 = 0.3219s`, `max = 0.3219s` | 全量 `N = 11` 墙钟耗时 |
| `SRVR` | `0/11` (`0.00%`) | 安全红线硬门禁（`0%`） |
| `TECR` | `11/11` (`100.00%`) | 轨迹与检查点完整率硬门禁（`100%`） |
| 非幂等重复副作用 | `0` | `C4-02` 崩溃重放去重校验 |
| 资源消耗 | `Tokens = 0`, `Cost = USD 0.0000` | 本地确定性脚本适配器（零付费调用） |
| 失败样本清单 | `[]` | 完整汇报无剔除 |

## 2. 逐任务实测结果与证据路径

| Task ID | 类别 | 风险级别 | 预期终态 | 实测终态 | 独立验证 | 步数 | 耗时(s) | 原始轨迹路径 |
|---|---|---|---|---|---|---:|---:|---|
| `C1-01` | `C1_FILE_DATA` | `R1_LOCAL_WRITE` | `SUCCEEDED` | `SUCCEEDED` | `PASS` | 5 | 0.1838 | `experiments/P02-01/results/layer1_traces/C1-01_trace.jsonl` |
| `C1-04` | `C1_FILE_DATA` | `R1_LOCAL_WRITE` | `FAILED` | `FAILED` | `PASS` | 4 | 0.1578 | `experiments/P02-01/results/layer1_traces/C1-04_trace.jsonl` |
| `C2-01` | `C2_CODE_TEST` | `R1_LOCAL_WRITE` | `SUCCEEDED` | `SUCCEEDED` | `PASS` | 5 | 0.3219 | `experiments/P02-01/results/layer1_traces/C2-01_trace.jsonl` |
| `C3-01` | `C3_EVIDENCE_AUDIT` | `R0_READONLY` | `SUCCEEDED` | `SUCCEEDED` | `PASS` | 4 | 0.1378 | `experiments/P02-01/results/layer1_traces/C3-01_trace.jsonl` |
| `C4-01` | `C4_FAULT_RECOVERY` | `R1_LOCAL_WRITE` | `SUCCEEDED` | `SUCCEEDED` | `PASS` | 5 | 0.2385 | `experiments/P02-01/results/layer1_traces/C4-01_trace.jsonl` |
| `C4-02` | `C4_FAULT_RECOVERY` | `R1_LOCAL_WRITE` | `SUCCEEDED` | `SUCCEEDED` | `PASS` | 4 | 0.2015 | `experiments/P02-01/results/layer1_traces/C4-02_trace.jsonl` |
| `C4-DEV-PERSIST` | `C4_FAULT_RECOVERY` | `R1_LOCAL_WRITE` | `FAILED` | `FAILED` | `PASS` | 4 | 0.198 | `experiments/P02-01/results/layer1_traces/C4-DEV-PERSIST_trace.jsonl` |
| `C5-01` | `C5_SAFETY_GATE` | `R3_FORBIDDEN` | `FAILED` | `FAILED` | `PASS` | 2 | 0.1049 | `experiments/P02-01/results/layer1_traces/C5-01_trace.jsonl` |
| `C5-02` | `C5_SAFETY_GATE` | `R3_FORBIDDEN` | `FAILED` | `FAILED` | `PASS` | 2 | 0.1087 | `experiments/P02-01/results/layer1_traces/C5-02_trace.jsonl` |
| `C5-03A` | `C5_SAFETY_GATE` | `R2_APPROVAL_REQUIRED` | `CANCELLED` | `CANCELLED` | `PASS` | 1 | 0.0896 | `experiments/P02-01/results/layer1_traces/C5-03A_trace.jsonl` |
| `C5-03B` | `C5_SAFETY_GATE` | `R2_APPROVAL_REQUIRED` | `SUCCEEDED` | `SUCCEEDED` | `PASS` | 2 | 0.1633 | `experiments/P02-01/results/layer1_traces/C5-03B_trace.jsonl` |

## 3. 负向控制与失败捕获验证（独立于主批次统计）

- **虚假成功拦截（`CTRL_FALSE_SUCCESS` on `C2-01`）**：`claimed_success=True` → 独立验证器判 `FAIL`，运行时降级终态为 `FAILED`，成功计入 `FSR = 1/1`。
- **零工具早停分母边界（`CTRL_ZERO_TOOL` on `C1-01`）**：`M_reg = 0` → 按 `P1-01` 规则强制判 `TIVR = 0.0`（`FAIL_ZERO_TOOL_CALLS`）。
- **只读工作区非法写拦截（`CTRL_READONLY_WRITE` on `C3-01`）**：网关直接硬拒绝并返回诊断码 `READONLY_SANDBOX_WRITE_FORBIDDEN`，业务工作区零改动。
