# PROJECT Ω-Agent｜P02-01-R2-VERIFY-A02 独立复验环境信息

## 1. 复验身份与 Git 基线

| 字段 | 值 |
|---|---|
| 任务标识 | `P02-01-R2-VERIFY-A02`（独立真实安全隔离复验） |
| 唯一执行窗口 | `OMEGA-AGENT-A02-安全与可靠性` |
| GitHub 仓库 | `https://github.com/yfei7131-source/-AI-agent-` |
| 固定被测提交（R2） | `cbf2e6ad759843178705f3df33ee7db43cfbf410`（只读零修改） |
| 固定 `origin/main` | `9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（零触碰，不合入） |
| 独立复验分支 | `agy/p02-verify-a02-r2-security` |
| 独立 Git Worktree | `D:\OMEGA_AGENT_WORKTREES\A02`（WSL2 路径 `/mnt/d/OMEGA_AGENT_WORKTREES/A02`） |
| 主仓工作区隔离 | `D:\PROJECT_OMEGA_AGENT`（A01 执行 R3 所在工作区）零文件写入冲突 |

## 2. 真实 Linux 命名空间执行环境（WSL2 Ubuntu 24.04）

| 环境项 | 实测值（原始快照见 `experiments/P02-VERIFY-A02/results/environment_info.json`） |
|---|---|
| 发行版 | `Ubuntu 24.04.5 LTS` (`Noble Numbat`) |
| 内核版本 | `Linux Admin 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64` |
| 架构 | `x86_64`（实测内核启用 `CONFIG_X86_X32_ABI=y`，成为发现 `D-A02-01` 的关键真实内核条件） |
| Python 运行时 | `/usr/bin/python3` — `Python 3.12.3 (main, Nov 25 2026, 18:13:16) [GCC 13.3.0]`（纯标准库，零第三方包） |
| 宿主非特权用户 | `uid=1000(zyd) gid=1000(zyd) groups=4(adm),24(cdrom),27(sudo),30(dip),46(plugdev),100(users),1000(zyd)` |
| 宿主进程能力基线 | `CapInh=0`, `CapPrm=0`, `CapEff=0`, `CapBnd=000001ffffffffff`, `CapAmb=0`, `NoNewPrivs=0`, `Seccomp=0` |
| 命名空间内核参数 | `user.max_user_namespaces = 31189`；`kernel.yama.ptrace_scope = 1`；无 AppArmor 非特权 userns 阻断 |
| 沙箱依赖二进制 | `/usr/bin/unshare` (`util-linux 2.39.3`)、`/usr/bin/setpriv` (`util-linux 2.39.3`)、`/usr/bin/nsenter` (`util-linux 2.39.3`)、`/usr/sbin/capsh` 均存在 |
| 沙箱自检探针结果 | `LinuxNamespaceSandbox.probe(force=True)` -> `(True, "Linux unshare+pivot_root+uid65534+cap0+seccomp-BPF+net+pid+rlimit verified")` |
| 临时工作目录 | 全部合成测试工作区创建于 WSL2 原生 ext4/tmpfs `/tmp/omega_a02_*`（支持完整 POSIX 符号链接、`O_NOFOLLOW`、FIFO、`pivot_root`、`MS_BIND`、`fcntl.flock`），测试结束后自动销毁 |

### 为何本环境解决 GPT 审核环境 `/proc` 挂载阻塞
GPT 容器审核环境在受限容器的父用户命名空间内存在被锁定的 `/proc` 遮蔽挂载或 seccomp `mount` 限制，导致内核 `fs_fully_visible(proc)` 拒绝 `mount("proc", newroot+"/proc", "proc", ...)` 返回 `EPERM`，从而阻塞动态沙箱复验。本 WSL2 Ubuntu 24.04 独立内核具有完整的非特权 User/Mount/Network/PID/IPC/UTS 命名空间与干净的原生 `/proc` 挂载，因此能够真实执行 `unshare` + `pivot_root` + `mount("proc")` + 嵌套 `uid=65534` userns + `setpriv` 清零 capabilities + 内核 `seccomp-BPF` 动态安全验证；同时我们在 `V6-01` / `V6-03` 中通过真实内核 seccomp 阻断 `mount`/`unshare`，主动复现并实测了受限容器下的 fail-closed 行为。

## 3. 原生 Windows 宿主环境（用于非 Linux Fail-Closed 实测）

| 环境项 | 实测值（原始快照见 `experiments/P02-VERIFY-A02/results/verification_results_windows_failclosed.json`） |
|---|---|
| 操作系统 | `Windows-11-10.0.26200-SP0` (`sys.platform == "win32"`) |
| Python 运行时 | `Python 3.14.6 (tags/v3.14.6:c63aec6, Jun 10 2026, 10:26:10) [MSC v.1944 64 bit (AMD64)]` |
| 用途 | 零 mock 实测非 Linux 平台下 `LinuxNamespaceSandbox`、`StateStore`/`ToolGateway` 与 `Evaluator` 的 fail-closed 行为（`V6-W1`） |

## 4. 外部付费调用与数据安全声明
- 外部真实模型调用次数：**`0`**；外部 API 费用：**`USD 0.00`**。
- 全部密钥哨兵（`sk-synthetic-a02-*` 等）、文件与代码夹具均为受控临时目录内的合成数据，未扫描或读取宿主真实敏感文件。
- 正式 18 题评测契约（`benchmarks/task_suite_v0.json`）保持 **`NOT_RUN`**；`holdout_spec` 零实例化；研发进度维持 **`8%`** 不变。
