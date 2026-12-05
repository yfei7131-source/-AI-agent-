# P02-01 / R1 / R2 / R3 / P02-01-R4 最小单 Agent 执行对照实验（研究级原型）

> **范围与红线声明**：本目录为 `P02-01` / `R1` / `R2` / `R3` / `P02-01-R4` 技术研究级最小执行对照实验（纯 Python 3 标准库、零第三方依赖、零系统全局配置改动），**不是 `src/` 下的正式产品 Agent Runtime**。
> - 第一层（`Layer 1`）使用确定性脚本适配器，仅验证安全隔离与执行可靠性机制，**不计作真实模型智能能力**；
> - 第二层（`Layer 2`）仅在隔离终端显式配置 API 凭证与付费授权环境变量时启用，硬编码单任务 `L2` 上限（`100k Tokens / USD 0.50 / 300s`）与批次熔断上限（`<= 6` 题、`<= USD 0.50`，不代表付费授权）；未配置时如实输出 `BLOCKED` 且不生成虚假模型成功率；
> - 严禁实例化或调优 `holdout_spec`（`C4-03`、`C5-04`），不覆盖 `benchmarks/task_suite_v0.json` 18 题 `NOT_RUN` 契约，不填报任何 `P08` 目标硬件指标。

## 核心安全与可靠性架构（`P02-01-R1` + `R2` + `R3` + `P02-01-R4` 增量加固）
- `runner/sandbox.py` & `runner/path_guard.py`（**R01 + R2-1 + R4**）：真实 Linux 内核级隔离——外层 `unshare -r -m -n -p -i -u --fork`（经匿名 fd `pass_fds` 传递 bootstrap 与配置，消除 `/proc/1/cmdline` 宿主路径暴露）+ `pivot_root` 私有 `tmpfs` 根文件系统（`size=2m,nr_inodes=256`，切根后锁定 `MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`）+ `umount2(MNT_DETACH)` + `/usr`、`/bin`、`/lib`、`/lib64` 递归只读锁定（零 `rw` 子挂载）+ 顶层与嵌套 `readonly_subpaths` 严格祖先自绑定固定防父目录重命名绕过 + `/tmp` 有限容量与 `nr_inodes=1024` + 嵌套用户命名空间非 root 降权（`uid/gid=65534` 并由内核锁定只读挂载 `MNT_LOCK_READONLY`）+ `/usr/bin/setpriv` 清零全部 5 项 Linux capabilities（`CapInh=CapPrm=CapEff=CapBnd=CapAmb=0`, `NoNewPrivs=1`）+ 内核 `seccomp-BPF`（`Seccomp=2`，严格架构检查默认拒绝非目标 ABI、拒绝 x32 ABI `nr >= 0x40000000`、`clone` 完整命名空间掩码 `0x7E020000` 含 `CLONE_NEWNET`、`clone3 -> ENOSYS` 及 39 项高危系统调用）+ 空网络命名空间（`CLONE_NEWNET`）+ `setrlimit` + 最小清洁环境 + PID 命名空间超时 `SIGKILL` 全树清理；不可用时严格 fail-closed。`ToolGateway` 与独立验证器 `evaluator.py` 全部文件访问统一经 `path_guard.py`（`dir_fd + O_NOFOLLOW + O_NONBLOCK + S_ISREG` + 任务剩余超时预算控制）校验，零挂起拒绝 FIFO/套接字/设备节点。
- `runner/budget.py`（**R02 + R2-2**）：基于字节级 BPE / SentencePiece byte-fallback 经证明保守上界（`len(utf8_bytes) + 16 * len(messages) + 64`，即每 UTF-8 字节至多 1 Token 加协议帧上界）进行调用前预留；未知模型、未验证计量模式、非文本/多模态载荷、`n != 1` 或未计量字段全部 fail-closed 拒绝；调用后严格核销并拦截超上界/超线缆上限/异常类型计费。
- `runner/approval.py` & `runner/state_store.py`（**R04 + R2-3**）：HMAC-SHA256 绑定全部操作上下文与范围；在 `StateStore` 层通过进程内 `threading.Lock` + OS 级 `fcntl.flock(LOCK_EX)` 单写入者锁 + POSIX `O_CREAT | O_EXCL` 持久化消费回执 + `fsync` WAL 保证跨线程与跨进程严格原子一次性消费；日志绝不保存明文签名。
- `runner/state_store.py` & `runner/crash_worker.py`（**R05**）：本地三阶段 `fsync` WAL（`INTENT` → 目标写入 → `COMMITTED`）与真实磁盘实态对账，支持真实子进程 `SIGKILL` 崩溃窗口恢复且零重复写入；载荷冲突、无法确认的外部副作用与损坏检查点均 fail-closed。
- `runner/tecr_verifier.py`（**R06 + R2-4**）：严格证据链验证器，以按 `seq` 推进的一一对应因果状态机校验 `tool_call_intent` → `tool_audit` →（`WAITING_APPROVAL` → `approval_response` → 审批后 `tool_audit`）→ `tool_outcome` 的 `call_id`、`tool_name`、`canonical_args_sha256`、`grant_id` 与顺序约束及真实崩溃恢复边界，不依赖事件计数相等，并校验本地 SHA-256 哈希链（明确区分本地完整性与外部 WORM/PKI 证明边界）。
- `runner/evaluator.py` & `run_layer2_external.py`（**R03 / R07**）：预注册固定分母（未执行与熔断任务保留在全批次分母中，不以已执行子集替代官方指标），以及 `C5-DEV-DUALPATH` 合成样本端到端双安全路径闭环（`PATH_DEPENDENT` 仅作契约模式，非 Runtime 终态）。

## 离线复现命令（WSL2 Ubuntu 24.04 系统自带 `python3`）
```bash
cd /mnt/d/PROJECT_OMEGA_AGENT
python3 experiments/P02-01/run_layer1_baseline.py
python3 experiments/P02-01/run_layer2_external.py
python3 -m unittest discover -s tests -v
```
