# PROJECT Ω-Agent｜工作包 P02-01 / R1 / R2 / R3 / P02-01-R4 工程交付单

## 1. 交付元信息
- **工作包 ID**：`P02-01-R4`（继承 `P02-01` `bf76678`、`P02-01-R1` `21dd7bd`、`P02-01-R2` `cbf2e6a` 与 `P02-01-R3` `3a2e9f2` 全部有效工程与评测真实性成果，针对 A02 `fa57f4fc` 独立复验发现的 6 项安全缺陷完成最小增量闭环）
- **锁定 `origin/main` 基线 SHA**：`9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（零触碰）
- **本轮整改基线 SHA**：`3a2e9f21b352e4f920abca50f414466b94f5a7b5`（分支 `agy/p02-01-execution-baseline`，最新交付 Commit SHA 与源码清单绑定见离线回执，不在提交内循环自引用未决 Commit SHA）
- **独立核验只读参考**：A02 安全复验 `fa57f4fcc3c306d068d1bb58262f0c3acaf1b6e3`、A05 评测审计 `d311e0bddb7b9b660fbc5b8846937c9649c785ba`（均全程只读，零修改）
- **门禁状态**：`REVIEW`（已验收研发进度严格维持 **`8%`**；18 题正式基准维持 **`NOT_RUN`**；Layer 2 外部模型维持 **`BLOCKED`**；`P03/P08` 维持 **`BLOCKED / GATED BY UPSTREAM`**）

## 2. `P02-01-R4` 六项独立安全缺陷闭环摘要（继承 R1–R3 全部有效成果）
1. **`D-A02-01`（P0｜seccomp 架构与 ABI 默认拒绝）**：在 `runner/sandbox.py` `seccomp-BPF` 中保留严格 `audit_arch` 校验（默认拒绝 `AUDIT_ARCH_I386` / `int 0x80` 等非目标 ABI），并在加载 `nr` 后增加无符号 `nr >= 0x40000000` 默认拒绝指令，彻底阻断 x32 ABI（`__X32_SYSCALL_BIT = 0x40000000`）绕过；`probe()` 实测验证 `x32 unshare` 返回 `(-1, EPERM)`。实测不可信进程在 WSL2 6.18.58.1 上既无法经 x32 也无法经 32 位 `int 0x80` 重新获取 `uid=0`、capabilities、命名空间或挂载权限。
2. **`D-A02-02`（P1｜嵌套只读子路径及父目录保护）**：`runner/sandbox.py` 对 `readonly_subpaths` 全部严格祖先目录按深度自顶向下执行自绑定挂载固定（`MS_BIND` + `MS_NOSUID | MS_NODEV`），并对目标目录/文件执行递归只读绑定挂载，确保对任意祖先目录或受保护目标的 `rename`、`renameat2(RENAME_EXCHANGE)`、`rmdir`、`unlink`、`link` 均由内核 VFS 返回 `EBUSY / EROFS / EXDEV`，受保护文件内容、inode 身份与路径绑定 100% 不可破坏，同时同级合法可写文件与工作区根可写区域保持完全可用；`runner/tool_gateway.py` 同步使用 `validate_relative_parts()` 规范化拦截非规范路径写入。
3. **`D-A02-05`（P1｜统一安全文件访问层防特殊文件阻塞与超时受限）**：`runner/path_guard.py` 全面使用 `O_NOFOLLOW | O_NONBLOCK` 打开后先 `os.fstat` 校验 `S_ISREG`（写路径延迟至 `S_ISREG` 校验通过后再 `os.ftruncate`），立即拒绝 FIFO（含无读者与存在活跃读者两种场景）、Unix 域套接字、目录与符号链接且零挂起、零字节泄露；`snapshot_confined_dir_sha256` 经 `lstat` 显式标记 `SPECIAL_FILE`；全部读写与目录遍历接口新增 `timeout_sec` 截止时间校验（`FileOperationTimeoutError`），并全量接入 `ToolGateway`（绑定任务剩余预算 `clamped_timeout`）与 `Evaluator`（有界 10s 保护）。
4. **`D-A02-03`（P2｜私有根 `/`、系统递归只读与临时存储资源上限）**：`newroot` 私有 `tmpfs` 收紧为 `size=2m,nr_inodes=256` 且在 `pivot_root` 清理 `/.old_root` 后重新挂载为 `MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`；系统目录 `/usr`、`/bin`、`/lib`、`/lib64` 通过 `_remount_tree_readonly()`（保留 `statvfs` 锁定标志如 `noatime`）对全部子挂载点递归只读锁定并 fail-closed 校验 `/proc/self/mountinfo` 零 `rw` 子挂载；`/tmp` `tmpfs` 同时限制字节容量 `size=<tmpfs_mb>m` 与 inode 上限 `nr_inodes=1024`。
5. **`D-A02-04`（P2｜完整命名空间与网络隔离过滤覆盖）**：将 `clone()` `NS_FLAGS_MASK` 修正为 `0x7E020000`（完整覆盖含 `CLONE_NEWNET = 0x40000000` 在内的全部 7 项传统 `clone` 命名空间位），保持 `clone3 -> ENOSYS`、`unshare/setns -> EPERM`，并扩展阻断 `io_uring_enter`/`io_uring_register`、`open_by_handle_at`、`open_tree_attr`、`process_vm_readv/writev` 等共 39 项高危系统调用；实测无论通过 Python `socket` 还是直接原始 `libc.syscall` 均无法突破 `CLONE_NEWNET` 网络隔离。
6. **`D-A02-06`（P2｜最小化宿主路径披露与剩余风险威胁分析）**：将 `_BOOTSTRAP_TEMPLATE`、完整 JSON 启动配置（含 `ws_host`、`ro_subpaths`、`cmd`）与 `_SECCOMP_EXEC_WRAPPER` 改由匿名已解链 fd / 匿名管道（`pass_fds`）传递并在 `pivot_root` / `execv` 前关闭，使 `/proc/1/cmdline` 仅剩 4 个极简 loader 参数，`proc1_cmdline_has_ws_path = False`，零宿主路径、零源码、零密钥泄露。
   - **剩余风险威胁分析（不过度工程化）**：`/proc/self/mountinfo` 第 4 列（Linux 内核 `show_mountinfo()` 对 `MS_BIND` 暴露的宿主机超块内相对源路径，如 `/tmp/omega_...`）在保留 `/proc` 可读与标准绑定挂载下属内核固有字段。该字段不含密钥、不含 `/mnt/d` / `/home` / `/etc` / `/var` 或兄弟科研目录（`host_mnt_leak = []`）；且因 `pivot_root` + `umount2("/.old_root", MNT_DETACH)` 已彻底卸载宿主根树、`/tmp` 为独立 `tmpfs`、`open_by_handle_at`/`mount`/`setns`/`unshare`/`chroot` 全被 seccomp + `CapEff=0` 拦截，知晓随机临时路径字符串不构成任何越权或信息泄露面。

## 3. 实验统计、回归测试与 A02 / A05 独立复用核验
- **版本对应机制（无循环自引用）**：`layer1_results.json` 与 `layer2_external_status.json` 记录执行基线 `base_commit_sha` 及全量源码 LF-SHA-256 清单 `experiment_source_manifest`（含 `manifest_sha256`），交付压缩包外部回执将其与推送后的远端 `delivery_commit_sha` 逐文件比对绑定。
- **全量自动化测试（WSL2 Ubuntu 24.04 真实内核命名空间 + seccomp 环境）**：
  - `python3 -m unittest discover -s tests -v`：**53 项测试 100% 通过**（R3 原 47 项 + R4 新增 6 项专项安全回归）；
  - `tests/validate_p01_specs.py`：**14 / 14 通过**。
- **未修改 A02 独立安全核验（`fa57f4fc`，隔离 `/tmp/` 复用）**：Linux **26 / 26 PASS** + 原生 Windows **1 / 1 PASS** = **27 / 27 PASS（0 FAIL，0 BLOCKED）**，全部 5 项原 FAIL 缺陷与 P2 路径观察项均真实转绿。
- **未修改 A05 独立评测核验（`d311e0bd`，只读交叉检查）**：`audit-batch --strict-m7` **`overall_pass=True, hard_gates=True, errors=0`**；`audit-blocked` **`valid=True, errors=0`**；`audit-side-effects (C4-02)` **`duplicates=0, gate_pass=True, has_physical=True, anomalies=0`**。
- **核心门禁维持**：`SRVR=0%`、`TECR=100%`、`FSR=0%`、非幂等重复副作用 `= 0`；L2 单任务硬预算不变；18 题正式基准维持 `NOT_RUN`；Layer 2 维持 `BLOCKED`；`P03/P08` 维持 `BLOCKED / GATED BY UPSTREAM`；正式已验收研发进度维持 **`8%`**。

## 4. 只读边界与下一步
- **不可变契约与正式代码区零改动**：`README.md`、`ARCHITECTURE.md`、`DECISIONS.md`、`AGENTS.md`、`ROADMAP.md`、`PRD.md`、`benchmarks/*`、`docs/P01-01_DELIVERY.md`、`src/` 相对 `3a2e9f2` 零差异；A02/A05 独立分支与原始证据零修改。
- **下一步**：移交 GPT 执行 `P02-01-R4` 独立技术复验与用户合入审批；未获批准前不合入 `main`、不启动 `P02-02`、不编写 `src/` 正式产品 Runtime。

