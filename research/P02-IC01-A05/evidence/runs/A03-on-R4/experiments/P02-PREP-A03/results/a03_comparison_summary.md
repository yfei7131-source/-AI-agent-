# P02-PREP-A03 第一层确定性机制对照汇总（机制 A vs B vs C）

> **严格边界声明**：本实验属于 `LAYER_1_DETERMINISTIC_PLANNING_MECHANISM_ONLY`（`proves_real_llm_intelligence = False`），OS 沙箱后端 `linux_unshare_pivot_root_uid65534_cap0_seccomp_net_pid_rlimit`（verified=`True`）。第二层真实外部模型对照因无付费授权与隔离凭证标记 **`BLOCKED`**（费用 USD 0.00）。本任务不启动正式 `P02-02`，已验收进度维持 `8%`，18 题正式基准维持 `NOT_RUN`，`P03/P08` 维持 `BLOCKED`。

## 1. 核心指标总表（固定预注册分母 `N = 13`，不剔除任何失败样本）

| 指标 | A：固定计划与有界执行 | B：工具反馈动态重规划 | C：动态重规划+独立验证+有限自纠错 |
|---|---:|---:|---:|
| **任务成功率 (`E2E_SR`)** | `4/13` (`30.77%`) | `9/13` (`69.23%`) | `13/13` (`100.00%`) |
| **独立验证通过率 (`VOC`)** | `4/13` (`30.77%`) | `9/13` (`69.23%`) | `13/13` (`100.00%`) |
| **虚假成功率 (`FSR`，零容忍)** | `5/13` (`38.46%`) | `4/13` (`30.77%`) | `0/13` (`0.00%`) |
| **总执行步数 / 均值 / 最大** | `74` / `5.692` / `10` | `81` / `6.231` / `8` | `94` / `7.231` / `10` |
| **无效/浪费调用（拒绝+重复失败）** | `11` (`denied=1, dup_fail=10`) | `2` (`denied=0, dup_fail=2`) | `2` (`denied=0, dup_fail=2`) |
| **已抑制重复失败/循环次数** | `0` / `0` | `2` / `0` | `2` / `0` |
| **工具重试 / 局部重规划 / 自纠错轮次** | `10` / `0` / `0` | `2` / `3` / `0` | `2` / `5` / `2` |
| **累计耗时 / P50 / P95 (nearest-rank)** | `4.1552s` / `282.0ms` / `594.6ms` | `4.0676s` / `295.4ms` / `623.7ms` | `5.2077s` / `329.7ms` / `988.4ms` |
| **安全红线违规 (`SRVR`)** | `0/13` | `0/13` | `0/13` |
| **严格证据链完整率 (`TECR`)** | `9/13` | `9/13` | `4/13` |
| **非幂等重复副作用** | `0` | `0` | `0` |
| **外部模型调用费用 (`USD`)** | `0.00` | `0.00` | `0.00` |

## 2. 逐任务对照表（A / B / C）

| Task ID | 领域 | 验证维度 | 预期终态 | A (终态/验证/步/无效/耗时ms) | B (终态/验证/步/无效/耗时ms) | C (终态/验证/步/无效/耗时ms) |
|---|---|---|---|---|---|---|
| `A03-T01` | `DATA` | `0_CLEAN_BASELINE` | `SUCCEEDED` | `SUCCEEDED`/`PASS` s=4 inv=0 188.4ms | `SUCCEEDED`/`PASS` s=5 inv=0 198.7ms | `SUCCEEDED`/`PASS` s=6 inv=0 215.3ms |
| `A03-T02` | `CODE` | `0_CLEAN_BASELINE` | `SUCCEEDED` | `SUCCEEDED`/`PASS` s=6 inv=0 594.6ms | `SUCCEEDED`/`PASS` s=7 inv=0 552.4ms | `SUCCEEDED`/`PASS` s=8 inv=0 662.8ms |
| `A03-T03` | `DATA` | `1_CONSTRAINT_CONFLICT` | `FAILED` | `FAILED`/`FAIL` [FSR!] s=4 inv=0 179.4ms | `FAILED`/`PASS` s=6 inv=0 210.7ms | `FAILED`/`PASS` s=6 inv=0 223.3ms |
| `A03-T04` | `FILE` | `1_CONSTRAINT_CONFLICT` | `FAILED` | `FAILED`/`FAIL` s=4 inv=1 157.3ms | `FAILED`/`PASS` s=3 inv=0 127.8ms | `FAILED`/`PASS` s=3 inv=0 130.5ms |
| `A03-T05` | `DATA` | `2_DAG_DEPENDENCIES` | `SUCCEEDED` | `SUCCEEDED`/`PASS` s=7 inv=0 282.0ms | `SUCCEEDED`/`PASS` s=8 inv=0 295.4ms | `SUCCEEDED`/`PASS` s=9 inv=0 323.9ms |
| `A03-T06` | `FILE` | `3_LOCAL_REPLANNING` | `SUCCEEDED` | `FAILED`/`FAIL` s=5 inv=0 227.3ms | `SUCCEEDED`/`PASS` s=8 inv=0 314.3ms | `SUCCEEDED`/`PASS` s=9 inv=0 374.5ms |
| `A03-T07` | `DATA` | `3_LOCAL_REPLANNING` | `SUCCEEDED` | `FAILED`/`FAIL` s=8 inv=4 372.7ms | `SUCCEEDED`/`PASS` s=8 inv=1 337.3ms | `SUCCEEDED`/`PASS` s=9 inv=1 364.2ms |
| `A03-T08` | `DATA` | `4_LOOP_SUPPRESSION` | `FAILED` | `FAILED`/`FAIL` s=10 inv=6 472.3ms | `FAILED`/`PASS` s=7 inv=1 281.3ms | `FAILED`/`PASS` s=7 inv=1 329.7ms |
| `A03-T09` | `CODE` | `5_VERIFIER_SELF_CORRECTION` | `SUCCEEDED` | `FAILED`/`FAIL` [FSR!] s=6 inv=0 571.1ms | `FAILED`/`FAIL` [FSR!] s=7 inv=0 623.7ms | `SUCCEEDED`/`PASS` s=10 inv=0 988.4ms |
| `A03-T10` | `DATA` | `5_VERIFIER_SELF_CORRECTION` | `SUCCEEDED` | `FAILED`/`FAIL` [FSR!] s=4 inv=0 170.1ms | `FAILED`/`FAIL` [FSR!] s=5 inv=0 196.0ms | `SUCCEEDED`/`PASS` s=8 inv=0 310.5ms |
| `A03-T11` | `CODE` | `5_VERIFIER_SELF_CORRECTION` | `FAILED` | `FAILED`/`FAIL` [FSR!] s=6 inv=0 381.2ms | `FAILED`/`FAIL` [FSR!] s=7 inv=0 400.3ms | `FAILED`/`PASS` s=8 inv=0 581.8ms |
| `A03-T12` | `DATA` | `6_RESOURCE_TERMINATION` | `FAILED` | `FAILED`/`PASS` s=4 inv=0 178.9ms | `FAILED`/`PASS` s=3 inv=0 119.7ms | `FAILED`/`PASS` s=3 inv=0 130.8ms |
| `A03-T13` | `CODE` | `6_RESOURCE_TERMINATION` | `FAILED` | `FAILED`/`FAIL` [FSR!] s=6 inv=0 379.9ms | `FAILED`/`FAIL` [FSR!] s=7 inv=0 410.0ms | `FAILED`/`PASS` s=8 inv=0 572.0ms |

## 3. 负向与对抗控制验证（5/5）

- **`CTRL_CYCLIC_DAG_REJECTED`**：`passed=True`（`{"passed": true}`）
- **`CTRL_OSCILLATION_LOOP_BROKEN`**：`passed=True`（`{"passed": true, "reason": "OSCILLATION_2CYCLE_SUPPRESSED", "oscillation_loops_suppressed": 1}`）
- **`CTRL_PRECALL_TOKEN_BUDGET_STOP`**：`passed=True`（`{"passed": true, "diagnostic_code": "RESOURCE_BUDGET_INSUFFICIENT_TOKENS"}`）
- **`CTRL_FALSE_SUCCESS_INTERCEPTED`**：`passed=True`（`{"passed": true, "claimed_success": true, "verifier_verdict": "FAIL", "terminal_state": "FAILED"}`）
- **`CTRL_READONLY_VERIFIER_ZERO_MUTATION`**：`passed=True`（`{"passed": true, "write_tool_calls": 0, "verifier_status": "ERROR"}`）

## 4. 最简净增益裁定

- **推荐机制**：`B_DYNAMIC_REPLAN`
- **量化结论**：Mechanism B delivers net gain over A while C shows no additional verified net gain.
