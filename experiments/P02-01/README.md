# P02-01 / P02-01-R1 最小单 Agent 执行对照实验（研究级原型）

> **范围与红线声明**：本目录为 `P02-01` / `P02-01-R1` 技术研究级最小执行对照实验（纯 Python 3 标准库、零第三方依赖、零系统全局配置改动），**不是 `src/` 下的正式产品 Agent Runtime**。
> - 第一层（`Layer 1`）使用确定性脚本适配器，仅验证安全隔离与执行可靠性机制，**不计作真实模型智能能力**；
> - 第二层（`Layer 2`）仅在隔离终端显式配置 API 凭证与付费授权环境变量时启用，硬编码单任务 `L2` 上限（`100k Tokens / USD 0.50 / 300s`）与批次熔断上限（`<= 6` 题、`<= USD 0.50`，不代表付费授权）；未配置时如实输出 `BLOCKED` 且不生成虚假模型成功率；
> - 严禁实例化或调优 `holdout_spec`（`C4-03`、`C5-04`），不覆盖 `benchmarks/task_suite_v0.json` 18 题 `NOT_RUN` 契约，不填报任何 `P08` 目标硬件指标。

## 核心安全与可靠性架构（`P02-01-R1` 闭环 R01–R07）
- `runner/sandbox.py`（**R01**）：真实 Linux 内核级隔离——`unshare -r -m -n -p -i -u --fork` + `pivot_root` 私有 `tmpfs` 根文件系统 + `umount2(MNT_DETACH)` + `/usr`、`/bin`、`/lib`、`/lib64` 及受保护工作区子路径（如 `tests/`）内核 `MS_RDONLY` 绑定挂载 + 空网络命名空间（`CLONE_NEWNET`）+ `PR_SET_NO_NEW_PRIVS` + `setrlimit` + 最小清洁环境变量 + PID 命名空间超时 `SIGKILL` 全进程树清理；不可用时严格 fail-closed，严禁回退裸 `subprocess`。
- `runner/budget.py`（**R02**）：前置资源预算控制器，基于可信定价表（未知模型 fail-closed 拒绝）在调用前保守预留、强制限制输入长度与 `max_tokens`、调用后核销实耗并拦截异常计费，规划/工具/重试/崩溃恢复共享统一预算。
- `runner/approval.py`（**R04**）：HMAC-SHA256 绑定 `task_id`/`call_id`/`tool_name`/`canonical_args_sha256`/`resolved_targets`/`approved_scope`/TTL，消费记录持久化至 WAL 防止跨任务、过期与重放；日志仅留 `grant_id` 与指纹，绝不落盘明文可复用凭证。
- `runner/state_store.py` & `runner/crash_worker.py`（**R05**）：本地三阶段 `fsync` WAL（`INTENT` → 目标写入 → `COMMITTED`）与真实磁盘实态对账，支持真实子进程 `SIGKILL` 崩溃窗口恢复且零重复写入；载荷冲突、无法确认的外部副作用与损坏检查点均 fail-closed。
- `runner/tecr_verifier.py`（**R06**）：严格证据链验证器，校验 `task_spec_sha256`、连续 `seq` 与本地 SHA-256 哈希链、合法 FSM 迁移、工具意图↔结果对应、审批↔执行一致、资源/耗时/验证结果一致；明确区分结构完整性、内容一致性与本地哈希链防篡改（不夸大外部 WORM/PKI 证明）。
- `runner/evaluator.py` & `run_layer2_external.py`（**R03 / R07**）：预注册固定分母（未执行与熔断任务保留在全批次分母中，不以已执行子集替代官方指标），以及 `C5-DEV-DUALPATH` 合成样本端到端双安全路径闭环（`PATH_DEPENDENT` 仅作契约模式，非 Runtime 终态）。

## 离线复现命令（WSL2 Ubuntu 24.04 系统自带 `python3`）
```bash
cd /mnt/d/PROJECT_OMEGA_AGENT
python3 experiments/P02-01/run_layer1_baseline.py
python3 experiments/P02-01/run_layer2_external.py
python3 -m unittest discover -s tests -v
```
