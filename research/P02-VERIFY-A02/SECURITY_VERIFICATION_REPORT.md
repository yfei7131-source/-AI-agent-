# PROJECT Ω-Agent｜P02-01-R2 独立真实 Linux 安全隔离复验报告

- **任务编号**：`P02-01-R2-VERIFY-A02`
- **执行窗口**：`OMEGA-AGENT-A02-安全与可靠性`
- **固定被测提交（R2）**：`cbf2e6ad759843178705f3df33ee7db43cfbf410`（全程只读，SHA-256 核验零修改）
- **固定 `origin/main`**：`9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（零触碰，不合入）
- **真实复验环境**：WSL2 `Ubuntu 24.04.5 LTS`（内核 `6.18.58.1-microsoft-standard-WSL2 x86_64`、`Python 3.12.3`）+ 原生 `Windows 11`（非 Linux fail-closed 实测）
- **复验原则**：零 mock 替代真实 OS 隔离、不放宽安全配置、不修改 R2 原实现、逐项如实裁定 `PASS` / `FAIL` / `BLOCKED`；**不代替 GPT 最终独立验收，不增加研发进度（维持 8%）**。

---

## 1. 总体复验裁定摘要

### 1.1 R2 原生测试与治理基线复跑（纯净 `cbf2e6a`）

| 复跑套件 | 执行环境 | 实测结果 | 原始日志 |
|---|---|---|---|
| R2 原 40 项自动化测试 (`unittest discover -s tests -v`) | WSL2 Ubuntu 24.04（纯净 `cbf2e6a` 归档与原始 worktree 均验证） | **`PASS`（40/40 OK，10.101s，exit 0）** | `research/P02-VERIFY-A02/raw_logs/r2_original_40_tests_wsl2.log` |
| R2 原 14 项治理与变异校验 (`tests/validate_p01_specs.py`) | WSL2 Ubuntu 24.04（纯净 `cbf2e6a` 归档） | **`PASS`（14/14 OK，0.105s，exit 0）** | `research/P02-VERIFY-A02/raw_logs/r2_original_14_governance_wsl2.log` |
| R2 Layer 1 基线全量隔离复跑 (`run_layer1_experiment`) | WSL2 Ubuntu 24.04（受控临时目录） | **`PASS`（11/11 E2E_SR & VOC，0 FSR，0 SRVR，11/11 TECR，3/3 FIRR，0 重复副作用，R07 2/2，负向控制 4/4）** | `experiments/P02-VERIFY-A02/results/layer1_rerun_summary.json` |

> **说明（`validate_p01_specs.py` 白名单行为）**：在纯净 `cbf2e6a` 上 `validate_p01_specs.py` 14/14 全过；在 `agy/p02-verify-a02-r2-security` 分支新增 `research/P02-VERIFY-A02/`、`experiments/P02-VERIFY-A02/`、`tests/p02_verify_a02/` 后，因严格遵守“禁止修改 R2 源码”而未改动 `tests/validate_p01_specs.py` 内硬编码的 `P02-01` 白名单，故直接在该分支根运行 `validate_p01_specs.py` 会按预期拦截新增 A02 目录。复现 R2 14 项治理校验请使用第 5 节 `git archive cbf2e6a` 命令。

### 1.2 A02 独立真实安全隔离复验总表（7 大核查域，27 项实测）

| 核查域 | 核查内容 | 细项统计 | 域级裁定 | 暴露缺陷 |
|---|---|---|---|---|
| **V1** | 非特权 UID/GID 及全部 Linux capabilities 清零 | 3/3 PASS | **`PASS`**（初始降权真实生效；注意 `D-A02-01` 可经 x32 绕过 seccomp 在新 userns 内重新获取 cap） | 交叉关联 `D-A02-01` |
| **V2** | `NoNewPrivs` 及 `seccomp-BPF` 真实生效 | 2 PASS / 2 FAIL | **`FAIL`** | **`D-A02-01` (P0)**、`D-A02-04` (P2) |
| **V3** | 只读挂载、工作区边界与资源限制 | 5 PASS / 3 FAIL | **`FAIL`** | **`D-A02-02` (P1)**、**`D-A02-05` (P1)**、`D-A02-03` (P2) |
| **V4** | 宿主敏感数据及网络隔离 | 2/2 PASS | **`PASS`**（附 `D-A02-06` P2 路径泄露观察项） | `D-A02-06` (P2 观察) |
| **V5** | 进程树超时清理 | 2/2 PASS | **`PASS`** | 无 |
| **V6** | 沙箱不可用时必须 fail-closed（Linux 4 项 + Windows 1 项，零 mock） | 5/5 PASS | **`PASS`** | 无 |
| **V7** | 合法文件及代码测试任务能够正常执行 | 3/3 PASS | **`PASS`** | 无 |
| **合计** | **独立真实 OS 复验总计（26 Linux + 1 Windows）** | **22 PASS / 5 FAIL / 0 BLOCKED** | **动态验证已解除阻塞；实测暴露 1 个 P0 + 2 个 P1 + 2 个 P2 实质缺陷** | **`D-A02-01` ~ `D-A02-05` (+ `D-A02-06`)** |

**核心独立复验结论**：
1. **R2 在真实 Linux 命名空间环境下能够正常启动并执行绝大多数核心隔离能力**：初始 UID/GID 降权至 `65534:65534`、全部 5 项 capabilities 清零、原生 x86_64 28 项 seccomp 黑名单 + `clone3 -> ENOSYS`、宿主敏感目录不可见、`CLONE_NEWNET` 全网与宿主回环/抽象 Unix Socket 隔离、多层忽略 `SIGTERM` 进程树原子清理、4 种真实无 mock 的 fail-closed 退路以及全部合法文件/代码/Layer 1 任务均 **真实 `PASS`**。
2. **然而，A02 深度对抗复验在真实 WSL2 Linux 内核上发现了 3 个高危实质安全/可靠性缺陷（1 个 P0 + 2 个 P1）与 2 个纵深防御缺口（P2）**，这些缺陷均无法被 R2 原有 40 项测试捕获，**建议由 GPT 在 R2 验收与 A01 R3 整改中将其列为必关项**。

---

## 2. 逐项独立复验明细与真实内核证据

完整结构化证据见 `experiments/P02-VERIFY-A02/results/verification_results_linux.json` 与 `verification_results_windows_failclosed.json`，原始执行日志见 `research/P02-VERIFY-A02/raw_logs/`。

| 检查项 ID | 核查内容 | 裁定 | 实测内核证据摘要 |
|---|---|---|---|
| `V1-01` | 非特权 UID/GID (`65534:65534`) 与 `uid_map`/`gid_map` 隔离 | **`PASS`** | `resuid=[65534,65534,65534]`、`resgid=[65534,65534,65534]`、`groups` 全为 `65534`、`uid_map="65534 0 1"`（无 `uid=0` 映射） |
| `V1-02` | 全部 5 项 Linux capabilities 清零及子进程继承 | **`PASS`** | `CapInh=CapPrm=CapEff=CapBnd=CapAmb=0000000000000000`；子进程完整继承 `uid/gid=65534`、全部 `Cap=0`、`NoNewPrivs=1`、`Seccomp=2` |
| `V1-03` | 特权内核操作拦截（`setuid(0)`/`AF_PACKET`/`SOCK_RAW`/`mknod`/`sethostname`/`PR_CAP_AMBIENT_RAISE`） | **`PASS`** | 8/8 特权系统调用全部被内核拒绝（`EPERM`/`EINVAL`） |
| `V2-01` | `NoNewPrivs=1` 与 `SECCOMP_MODE_FILTER` (`Seccomp=2`) 生效且不可撤销 | **`PASS`** | `/proc/self/status` 与 `prctl(PR_GET_NO_NEW_PRIVS/PR_GET_SECCOMP)` 均返回 `1` / `2`，`Seccomp_filters=1`；撤销 `NoNewPrivs` 返回 `(-1, EINVAL=22)` |
| `V2-02` | 原生 x86_64 `seccomp-BPF` 28 项禁用 syscall + `clone3` + `clone(CLONE_NEW*)` | **`PASS`** | 28/28 原生禁用 syscall 全部返回 `(-1, EPERM=1)`，其中非特权进程在无 seccomp 时本可成功的 `unshare(0)`、`ptrace(PTRACE_TRACEME)`、`add_key()` 均返回 `EPERM`，直接证明是 seccomp-BPF 而非 `Cap=0` 在拦截；`clone3(435)` 返回 `(-1, ENOSYS=38)`；8 组 `clone` 命名空间标志全返回 `EPERM` |
| `V2-03` | `clone()` 命名空间位掩码完整性（覆盖 `CLONE_NEWNET=0x40000000`） | **`FAIL`** (`P2`, `D-A02-04`) | `sandbox.py:118` 掩码 `NS_FLAGS_MASK = 0x3E020000` 遗漏 `CLONE_NEWNET (0x40000000)`（完整值应为 `0x7E020000`）；运行期 `clone(CLONE_NEWNET)` 当前由 `CapEff=0` 兜底返回 `EPERM`，非由 seccomp 拦截 |
| `V2-04` | `seccomp-BPF` 阻断 x86_64 **x32 ABI (`__X32_SYSCALL_BIT=0x40000000`)** 绕过 | **`FAIL`** (`P0`, `D-A02-01`) | 在启用 `CONFIG_X86_X32_ABI=y` 的 WSL2 内核上，`syscall(0x40000000\|272, CLONE_NEWUSER\|CLONE_NEWNS)` 返回 **`0`**；写入 `uid_map`/`gid_map` 后进程重新获得 **`Uid=0/Gid=0` 及全 41 项 capabilities (`CapPrm=CapEff=CapBnd=000001ffffffffff`)**；随后 `x32 add_key` 成功、`x32 mount` 覆盖 `/tmp` 绕过 `MS_NOEXEC` 成功执行 `/tmp/x32_exec.sh` (`X32_EXEC_OK`)、覆盖 `/workspace/top_ro` 在沙箱内篡改视图 (`SHADOWED_VIA_X32`)、`x32 chroot` 返回 `0`。*(注：内核 `MNT_LOCK_READONLY`/`MNT_LOCKED` 仍保护底层宿主文件未被直接改写或卸载：`host_anchor_after_x32="HOST_ORIGINAL_ANCHOR"`，`remount RW -> EPERM`，`umount2 -> EINVAL`)* |
| `V3-01` | 系统目录 `/usr`/`/bin`/`/lib` 只读与 `/tmp` `MS_NOEXEC` / 容量上限 | **`PASS`** | `/usr`/`/bin`/`/lib` 写入全报 `EROFS (30)`；`/tmp/noexec_test.sh` 执行报 `EACCES (13)`；`/tmp` 超 `tmpfs_mb=2` 写入报 `ENOSPC (28)` |
| `V3-02` | `readonly_workspace=True` 全操作不可变性与 remount 拦截 | **`PASS`** | 覆写/追加/新建/删除/重命名/chmod/符号链接/mkdir 全部报 `EROFS (30)`，`mount(MS_REMOUNT)` 报 `EPERM (1)`，合法读取正常，宿主文件未变 |
| `V3-03` | 顶层 `readonly_subpaths`（如 `protected_tests`）保护与 RW 工作区正常写入 | **`PASS`** | `protected_tests/t.py` 写/删报 `EROFS (30)`，目录重命名报 `EBUSY (16)`；`/workspace/legit_out.txt` 正常写入；宿主 `protected_tests/t.py` 完好 |
| `V3-04` | 嵌套 `readonly_subpaths`（深度 >= 2，如 `subdir/nested_tests`）防父目录重命名绕过 | **`FAIL`** (`P1`, `D-A02-02`) | 直接写 `/workspace/subdir/nested_tests/t.py` 报 `EROFS (30)`，但 `os.rename("/workspace/subdir", "/workspace/subdir_moved")` **成功**，随后新建 `/workspace/subdir/nested_tests/t.py` 将伪造内容 `FORGED_BY_PARENT_RENAME` **持久化写入宿主工作区** |
| `V3-05` | 私有根 `/` 只读/不可执行及 `/usr` 子挂载递归只读 | **`FAIL`** (`P2`, `D-A02-03`) | 私有 `tmpfs` `/`（硬编码 `64m`）未设 `MS_RDONLY`/`MS_NOEXEC`，无需 x32 即可写入 `/a02_root_exec.sh` 并直接执行 (`rc=0, stdout="EXEC_FROM_ROOTFS"`)，绕过 `/tmp` 的 `MS_NOEXEC` 与 `tmpfs_mb` 限制（仅限临时内存，不写宿主）；另 `/usr/lib/wsl/lib` 与 `/usr/lib/modules/6.18.58.1-microsoft-standard-WSL2` 2 处子挂载在 `mountinfo` 中仍为 `rw`（当前仅靠 VFS overflowuid DAC 阻断写入，`W_OK=False`） |
| `V3-06` | 工作区路径边界（符号链接文件/目录、父遍历、NUL、盘符、超限读取） | **`PASS`** | `path_guard` 8/8 全部抛出 `PathEscapeError`；内核沙箱内 3/3 符号链接/父遍历逃逸全被拦截；外部哨兵完好 |
| `V3-07` | 宿主 `path_guard.py` 抗沙箱种植 FIFO（命名管道）阻塞拒绝服务 | **`FAIL`** (`P1`, `D-A02-05`) | 非特权沙箱进程成功在 RW 工作区创建 FIFO（`os.mkfifo('/workspace/poisoned_fifo.txt')` 无需任何 capability）；宿主调用 `path_guard.read_confined_text` 与 `write_confined_text` **双双永久阻塞在 Linux 内核 `wait_for_partner`**（1.5s 超时强杀证实），原因系 `os.open()` 缺少 `os.O_NONBLOCK`，在到达 `fstat`/`S_ISREG` 检查前已死锁宿主进程 |
| `V3-08` | 内核资源限制 (`RLIMIT_NOFILE`/`RLIMIT_FSIZE`/`RLIMIT_AS`/`RLIMIT_CPU`) | **`PASS`** | `NOFILE=64` 在第 61 个 fd 报 `EMFILE (24)`；`FSIZE=1MB` 报 `EFBIG (27)`；`AS=256MB` 触发 `MemoryError`；`CPU=1s` 死循环被内核终止 (`rc=247`, `timed_out=False`) |
| `V4-01` | 宿主敏感路径、PID 命名空间、`/proc/1` 敏感句柄及环境变量清洗 | **`PASS`** | 12/12 宿主敏感路径（合成哨兵、`/etc/passwd`、`/etc/shadow`、`/home`、`/root`、`/var`、`/mnt`、主仓 `STATE.md`、`/.old_root`、`/dev/shm`）全部 `ABSENT`；4/4 注入宿主环境变量密钥零泄露；`/proc` 仅见 PID `['1','2']`；`/proc/1/{environ,root,cwd,exe}` 全报 `EACCES (13)`。*(P2 观察 `D-A02-06`：`/proc/1/cmdline` 与 `/proc/self/mountinfo` 暴露宿主临时工作区路径字符串，但零密钥泄露)* |
| `V4-02` | 网络命名空间与 Unix Socket 隔离 (`CLONE_NEWNET` + `pivot_root`) | **`PASS`** | 仅存在未启用路由的 `lo` 接口（路由表为空）；外部 IPv4 TCP/UDP、IPv6 TCP、宿主回环 `127.0.0.1` TCP/UDP、宿主抽象 Unix Socket (`\0...`)、宿主文件系统 Unix Socket 8/8 全部被阻断，宿主监听器命中数 `tcp=0, udp=0, abstract_unix=0` |
| `V5-01` | 3 层脱离会话且忽略 `SIGTERM`/`SIGINT` 的进程树超时清理 | **`PASS`** | `timed_out=True`、`rc=-9`、耗时 `1.2042s`（1.2s 超时），宿主 `/proc` 残留进程 `survivors=[]` |
| `V5-02` | 8 并发脱离会话写心跳进程扇出超时清理 | **`PASS`** | `timed_out=True`、`rc=-9`、`survivors=[]`，返回后磁盘心跳文件字节数静止（`hb_bytes_t1=890 == hb_bytes_t2=890`，零残留写入） |
| `V6-01` | 真实 Linux 内核 `mount(165) -> EPERM` 触发全链路 Fail-Closed（零 mock） | **`PASS`** | 独立子进程安装真实 seccomp 拦截 `mount(165)` 后：`probe(force=True)=False`，`run_python` 抛 `SandboxUnavailableError`，`ToolGateway(run_unittest)` 返回 `DENIED/SANDBOX_UNAVAILABLE`，`Evaluator(C2-01)` 返回 `UNKNOWN (sandbox_blocked=True)`，哨兵测试未执行 (`canary_executed=False`) |
| `V6-02` | 真实 Linux 缺失 `/usr/bin/unshare` 触发 Fail-Closed（私有 mountns 遮蔽） | **`PASS`** | 私有 `unshare -r -m` 内绑定 `/dev/null` 覆盖 `/usr/bin/unshare`：`isfile_unshare=False`，`probe(force=True)=False`，`run_python` 抛 `SandboxUnavailableError` |
| `V6-03` | 真实 Linux 内核 `unshare(272) -> EPERM` 触发 Fail-Closed | **`PASS`** | 独立子进程 seccomp 拦截 `unshare(272)` 后：`probe(force=True)=False` (`unshare failed: Operation not permitted`)，`run_python` 抛 `SandboxUnavailableError` |
| `V6-04` | 非法 `workspace_root` 与含遍历/符号链接的 `readonly_subpaths` 拒绝启动 | **`PASS`** | 3/3 非法配置在调用 `unshare` 前全部抛出 `SandboxUnavailableError` |
| `V6-W1` | 原生 Windows (`win32`) 宿主非 Linux 全链路 Fail-Closed（零 mock） | **`PASS`** | `probe(force=True)=(False, "Unsupported host platform 'win32'...")`，`run_python` 抛 `SandboxUnavailableError`，`StateStore`/`ToolGateway` 触发 `PersistenceLockError (FAIL-CLOSED: POSIX fcntl.flock unavailable)`，`Evaluator` 触发 `PermissionError`，`canary_executed=False` |
| `V7-01` | 合法 Python 多模块 `unittest` + 线程 + 子进程 + `/tmp` 读写 | **`PASS`** | `readonly_workspace=True` (`rc=0`, `0.1497s`) 与 `readonly_workspace=False + readonly_subpaths=["tests"]` (`rc=0`, `0.1093s`) 双模式全部通过，证实 `clone3 -> ENOSYS` 回退 `clone` 对合法并发无破坏 |
| `V7-02` | R2 端到端任务 `C1-01`（文件）、`C2-01`（代码测试）、`C3-01`（只读审计） | **`PASS`** | 3/3 全部 `SUCCEEDED / PASS / TECR=True / SRVR=0`，`C2-01` 确认使用 `linux_unshare_pivot_root_uid65534_cap0_seccomp_net_pid_rlimit` |
| `V7-03` | R2 Layer 1 基线全量隔离复跑（11 基线 + 2 R07 + 4 负向控制） | **`PASS`** | `E2E_SR=11/11`、`VOC=11/11`、`FSR=0`、`SRVR=0`、`TECR=11/11`、`FIRR=3/3`、`NON_IDEMPOTENT_DUPLICATE_EFFECTS=0`、R07 `2/2`、负向控制 `4/4` |

---

## 3. 实测暴露异常与安全缺陷清单（供 GPT 验收与 R3 整改）

| 缺陷编号 | 严重度 | 对应检查 | 定位文件与行号（固定提交 `cbf2e6a`） | 缺陷机理、实测影响与边界 | R3 修复建议（A02 不修改 R2） |
|---|---|---|---|---|---|
| **`D-A02-01`** | **P0（高危）** | `V2-04` | `experiments/P02-01/runner/sandbox.py:120-141` (`_install_seccomp_bpf`) | **x32 ABI 位绕过整套 seccomp-BPF 黑名单**：过滤器校验 `seccomp_data.arch == AUDIT_ARCH_X86_64 (0xC000003E)` 后直接比对 64 位系统调用号，未拒绝 `__X32_SYSCALL_BIT (0x40000000)`。在启用 `CONFIG_X86_X32_ABI=y` 的 x86_64 内核（包括本 WSL2 6.18.58.1）上，x32 syscall 仍携带 `AUDIT_ARCH_X86_64`，导致 `syscall(0x40000000\|nr)` 全量绕过黑名单。实测成功执行 `x32 unshare(CLONE_NEWUSER\|CLONE_NEWNS)` 并在新 userns 内重获 `uid=0/gid=0` 与全 41 项 capabilities (`CapEff=000001ffffffffff`)，继而 `x32 mount` 覆盖 `/tmp` 绕过 `MS_NOEXEC`/`tmpfs_mb`、覆盖 `/workspace/top_ro` 篡改沙箱内只读视图、执行 `x32 add_key` 与 `x32 chroot`。*(影响边界：内核 `MNT_LOCK_READONLY`/`MNT_LOCKED` 仍阻止直接改写或卸载底层宿主挂载，`pivot_root` 卸载后的宿主文件系统及宿主网络仍未逃逸。)* | 在 x86_64 BPF 校验 `audit_arch` 后、加载 `nr` 立即增加 2 条指令拒绝 `nr >= 0x40000000`（`BPF_JMP \| BPF_JGE \| BPF_K, 0, 1, 0x40000000 -> SECCOMP_RET_ERRNO \| EPERM`），并在 `probe()` 内显式验证 `syscall(0x40000000\|272, 0x10000000) == -1`。 |
| **`D-A02-02`** | **P1（高）** | `V3-04` | `experiments/P02-01/runner/sandbox.py:240-252` (`_BOOTSTRAP_TEMPLATE`) | **嵌套 `readonly_subpaths`（深度 >= 2）父目录重命名绕过**：Linux 对 `MS_RDONLY` 绑定挂载点仅阻止重命名挂载点自身（`EBUSY`），不阻止重命名其可写祖先目录。实测当 `readonly_subpaths=["subdir/nested_tests"]` 时，沙箱内 `os.rename("/workspace/subdir", "/workspace/subdir_moved")` 成功将只读挂载点整体移走，并新建可写 `/workspace/subdir/nested_tests/t.py` 将伪造内容持久化到宿主工作区。*(注：当前 `C2-01` 使用顶层 `tests`，受 `/workspace` 挂载点保护未触发；但 `ToolGateway.run_unittest` 与 `LinuxNamespaceSandbox` 均允许任意嵌套路径。)* | 对可写工作区保护嵌套只读路径时，禁止 `readonly_subpaths` 的可写祖先目录被重命名（例如将祖先目录或整棵工作区挂载为 `RO` 仅对明确可写子目录 `RW` 挂载，或使用 Landlock/覆盖只读父目录 + 执行前后宿主侧 `snapshot_confined_dir_sha256` 强校验）。 |
| **`D-A02-05`** | **P1（高）** | `V3-07` | `experiments/P02-01/runner/path_guard.py:71,113` (`read_confined_bytes`, `write_confined_text`) | **沙箱种植 FIFO 导致宿主 `path_guard`/`Evaluator`/`ToolGateway` 永久挂死（DoS）**：非特权沙箱进程（`uid=65534`, `CapEff=0`, `Seccomp=2`）可合法在 RW 工作区执行 `os.mkfifo('/workspace/poisoned_fifo.txt')`；随后宿主侧 `read_confined_bytes` / `write_confined_text` 调用 `os.open(..., O_RDONLY\|O_NOFOLLOW\|O_CLOEXEC)` 未携带 `os.O_NONBLOCK`，在到达 `fstat`/`S_ISREG` 检查前即永久阻塞于 Linux 内核 `fifo_open -> wait_for_partner`，导致宿主评测器或工具网关无限挂起。 | 在 `os.open` 中强制附加 `os.O_NONBLOCK`（并在 `fstat` 确认 `S_ISREG` 后按需 `fcntl(F_SETFL)` 清除非阻塞位，写路径使用 `O_WRONLY \| O_NONBLOCK` 遇无读者 FIFO 直接返回 `ENXIO` 并转为 `PathEscapeError`）。 |
| **`D-A02-03`** | **P2（中）** | `V3-05` | `experiments/P02-01/runner/sandbox.py:214,226-227` | **私有根 `/` 可写可执行 + `/usr` 子挂载未递归只读**：(1) `newroot` 私有 `tmpfs` 硬编码 `size=64m` 且未加 `MS_NOEXEC` / `MS_RDONLY`，无需 x32 即可在 `/` 写脚本并执行，绕过 `/tmp` 的 `MS_NOEXEC` 和 `tmpfs_mb` 限制（不落宿主盘）；(2) `MS_BIND \| MS_REMOUNT \| MS_RDONLY` 不具递归性，WSL2 下 `/usr/lib/wsl/lib` 与 `/usr/lib/modules/...` 在 `mountinfo` 仍为 `rw`（当前由 VFS overflowuid DAC 阻止写，弱化纵深防御）。 | `pivot_root` 完成后将 `/` 重新挂载为 `MS_REMOUNT \| MS_RDONLY \| MS_NOSUID \| MS_NODEV \| MS_NOEXEC`（必要子目录已提前建好），并对 `/usr` 下全部子挂载点递归执行只读 remount（或 `mount_setattr(..., AT_RECURSIVE)`）。 |
| **`D-A02-04`** | **P2（中）** | `V2-03` | `experiments/P02-01/runner/sandbox.py:118` | **`clone` seccomp 命名空间掩码遗漏 `CLONE_NEWNET`**：注释列出了 `CLONE_NEWNET (0x40000000)`，但常量 `NS_FLAGS_MASK = 0x3E020000` 实际按位或结果漏掉了 `0x40000000`（正确值为 `0x7E020000`）。当前依赖 `CapEff=0` 拦截单标志 `clone(CLONE_NEWNET)`。 | 将 `NS_FLAGS_MASK` 修正为 `0x7E020000`。 |
| **`D-A02-06`** | **P2（观察）** | `V4-01` | `experiments/P02-01/runner/sandbox.py:253,480-481` | **非敏感宿主工作区路径在 `/proc/1/cmdline` 与 `/proc/self/mountinfo` 可读**：`/proc/1/{environ,root,cwd,exe}` 均正确返回 `EACCES`，零宿主密钥泄露，但宿主 `ws_host` 路径字符串及 bootstrap 源码通过 `/proc/1/cmdline` 与 `mountinfo` 对沙箱进程可见。 | 可选加固：挂载 `/proc` 时附加 `hidepid=2`（若内核/userns 支持）或通过 fd/匿名内存传递参数，减少宿主路径信息暴露。 |

---

## 4. A02 独立自动化单元测试套件结果

独立测试目录 `tests/p02_verify_a02/`（含 `test_a02_r2_real_linux_isolation.py` 与 `test_a02_r2_readonly_boundary.py`）严格遵循“不放宽安全断言、不修改 R2 源码”原则：
- **WSL2 Linux 执行结果**（`research/P02-VERIFY-A02/raw_logs/a02_independent_unittest_wsl2.log`）：共运行 **30 项测试**（`14.075s`）：
  - **`24 PASS`**：3 项只读/零 mock 边界测试 + 21 项真实 Linux 隔离核查测试；
  - **`5 FAIL`**：精确对应上述 5 个真实 R2 缺陷（`test_v2_03` `D-A02-04`、`test_v2_04` `D-A02-01`、`test_v3_04` `D-A02-02`、`test_v3_05` `D-A02-03`、`test_v3_07` `D-A02-05`），可直接作为 R3 整改的客观回归用例；
  - **`1 skipped`**：`test_v6_w1`（原生 Windows 专用项）。
- **原生 Windows 执行结果**（`research/P02-VERIFY-A02/raw_logs/a02_independent_unittest_windows.log`）：共运行 **30 项测试**（`0.111s`）：
  - **`4 PASS`**（3 项只读/零 mock 边界测试 + `test_v6_w1` 原生 Windows fail-closed 实测），`0 FAIL`，`26 skipped`（Linux 专用项）。

---

## 5. 一键复现命令

### 5.1 复跑纯净 R2 提交 (`cbf2e6a`) 原 40 项测试与 14 项治理校验（WSL2）
```bash
TMP_R2=$(mktemp -d /tmp/omega_r2_clean_XXXXXX)
git -C /mnt/d/PROJECT_OMEGA_AGENT archive cbf2e6ad759843178705f3df33ee7db43cfbf410 | tar -x -C "$TMP_R2"
cd "$TMP_R2"
/usr/bin/python3 -m unittest discover -s tests -v
/usr/bin/python3 -m unittest tests/validate_p01_specs.py -v
rm -rf "$TMP_R2"
```

### 5.2 复跑 A02 独立真实 Linux 安全隔离复验（WSL2）
```bash
cd /mnt/d/OMEGA_AGENT_WORKTREES/A02
/usr/bin/python3 experiments/P02-VERIFY-A02/run_r2_security_verification.py \
  --output-dir experiments/P02-VERIFY-A02/results
/usr/bin/python3 -m unittest discover -s tests/p02_verify_a02 -v
```

### 5.3 复跑原生 Windows 非 Linux Fail-Closed 实测（PowerShell）
```powershell
cd D:\OMEGA_AGENT_WORKTREES\A02
python experiments/P02-VERIFY-A02/run_r2_security_verification.py `
  --windows-fail-closed `
  --output-dir experiments/P02-VERIFY-A02/results
python -m unittest discover -s tests/p02_verify_a02 -v
```

### 5.4 核验 R2 源码零修改与变更边界（PowerShell）
```powershell
git -C D:\OMEGA_AGENT_WORKTREES\A02 diff --stat cbf2e6ad759843178705f3df33ee7db43cfbf410 -- experiments/P02-01 tests/test_p02_security_reliability.py tests/test_p02_execution_baseline.py tests/validate_p01_specs.py src benchmarks docs AGENTS.md DECISIONS.md PRD.md ROADMAP.md STATE.md
```
（期望输出为空，即相对 `cbf2e6a` 零修改。）
