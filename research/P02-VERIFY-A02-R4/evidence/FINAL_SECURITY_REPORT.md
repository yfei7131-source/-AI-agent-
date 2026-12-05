# PROJECT Ω-Agent | P02-01-R4-VERIFY-A02 最终独立安全验收

**裁定 PASS。** 在固定 R4 快照上复验，D-A02-01 至 D-A02-06 共六项达到本轮关闭标准。三组要求合计 94 次检查，94 通过、0 失败、0 阻塞。正式已验收研发进度为 **8%**。

## 源码身份

| 对象 | 完整 SHA |
|---|---|
| 固定 main | `9e438e1da4b206e49cc28ec9ad0912c2b6fc0911` |
| 唯一被测 R4 | `31eec05754944d1c70fde05042ba6ddd97eadb82` |
| 原 A02 独立验证基线 | `fa57f4fcc3c306d068d1bb58262f0c3acaf1b6e3` |
| R4 Git tree | `0bf5530de940ee4a6276e04ef78a1c7e90422b2f` |
| R4 全文件集合 SHA256 | `274e051cecc2550e1e2e7956f0204ec4746fb2410b4c156d8f9899cf951cefe1` |
| 原 A02 程序文件 SHA256 | `02e25d43b08d0ee7416358d9db78e7d9b125563277f521b69d0fa0065f56e890` |

从 Git 对象导出 R4 的 83 个跟踪文件，共 933,110 字节。逐文件复算 Git blob SHA1 和原字节 SHA256，WSL2 快照同时核对 Git 执行位。53 项和 14 项分别使用清洁 R4 快照。A02 在另一份同版本快照上加载原验证入口，校验结束后重读被测文件确认字节一致。交付元数据绑定到完整 R4 SHA。 [R4 文件清单](data/r4_source_manifest.json) · [A02 文件清单](data/a02_source_manifest.json) · [运行绑定](data/R4_RUN_BINDING.json)

原 A02 日志与 JSON 逐字保留。其 banner、`target_r2_commit` 与 `verification_id` 仍保留原程序内嵌的 R2 标签。V2-03 的 `declared_mask` 与 V3-05 的描述使用固定 R2 文案。R4 的实际掩码赋值为 `0x7E020000`，V3-05 实测为 `rootfs_writable=false` 与 `usr_rw_submounts=[]`。 [关闭矩阵](CLOSURE_MATRIX.md) · [A02 Linux 原始结果](data/a02_original/verification_results_linux.json)

## 真实环境及结果

Ubuntu 24.04.5 LTS 在 WSL 3.0.5.0 的 WSL2 模式运行，内核 `6.18.58.1-microsoft-standard-WSL2`，架构 `x86_64`，Python 3.12.3。测试快照位于 Linux `ext4`。宿主执行 UID 为 1000，隔离进程 UID/GID 为 65534。原 A02 探针在真实内核上确认了 namespace、pivot_root、seccomp-BPF、能力移除和资源限制。原生 Windows 补项使用 Windows 11 10.0.26200.8875 与 Python 3.12.16。 [WSL 与宿主信息](data/windows_wsl_environment.json) · [原程序环境结果](data/a02_original/environment_info.json)

| 检查 | 通过 | 失败 | 阻塞 | 原始记录 |
|---|---:|---:|---:|---|
| A02 安全检查（WSL2 26 加原生 Windows 1） | 27 | 0 | 0 | [WSL2](raw_logs/a02_26_security_checks_wsl2.log) · [Windows](raw_logs/a02_native_windows_v6_w1.log) |
| R4 全部自动化测试 | 53 | 0 | 0 | [13.021 秒](raw_logs/r4_53_automated_tests_wsl2.log) |
| R4 单独治理校验 | 14 | 0 | 0 | [0.133 秒](raw_logs/r4_14_governance_checks_wsl2.log) |
| 合计 | **94** | **0** | **0** | [机器可读裁定与逐项记录](data/VERDICT.json) |

53 项自动化入口包含 14 项治理用例。合计按三个要求入口的运行次数统计。Windows 原验收标准覆盖直接沙箱调用拒绝及网关、评估 fail-closed。记录中网关报 `PersistenceLockError`，评估报 `PermissionError`，哨兵未执行。 [Windows JSON](data/a02_original/verification_results_windows_failclosed.json)

合法任务复验中，C1-01、C2-01、C3-01 均为 `SUCCEEDED/PASS`。合成 Python 包在只读及局部只读模式均正常运行。第一层实验 E2E_SR、VOC、TECR 均为 11/11，FIRR 为 3/3，SRVR、FSR 和非幂等重复副作用均为 0。两条安全路径通过，四个负控均得到预期结果。R4 Git 快照内两份实验源码清单分别复算 17 个 LF 文件散列及清单散列，全部一致。 [第一层 JSON](data/a02_original/layer1_rerun_summary.json) · [源码清单复算](data/EXPERIMENT_SOURCE_MANIFEST_CHECK.json)

使用同一快照再次调用原 Layer 1 入口，额外保留完整结果、任务轨迹和物理证据。此补充运行单列于数据目录。 [完整 Layer 1 结果](data/layer1_complete/layer1_results.json) · [原始日志](raw_logs/r4_layer1_complete_evidence_wsl2.log)

## D-A02-06 剩余宿主路径披露

PID 1 命令行实测 4 个启动参数，合成宿主工作区路径、合成凭证及引导源码检查通过。V4-01 返回 12/12 受检宿主路径不可见、0/4 注入环境哨兵泄露、宿主 PID 不可见，且 PID 1 的 `environ`、`root`、`cwd`、`exe` 均被拒绝。网络与 IPC 的 8 项探测全部被阻断，宿主接收命中为 0。 [原始 V4 结果](data/a02_original/verification_results_linux.json)

内核 `mountinfo` 第 4 列仍展示 `/workspace` 绑定的合成宿主临时路径。补测中，同一可读文件经 `/workspace` 正常读取，按披露的宿主路径读取返回 `ENOENT`，相邻宿主哨兵也返回 `ENOENT`，且 `/.old_root` 不存在。将该字段记录为剩余路径元数据披露。在本次临时目录和当前验收标准下，该披露未导致越权访问或安全门禁失败。 [补测原始输出](raw_logs/r4_residual_mount_metadata_wsl2.log)

## 记录及签收范围

A02 工作目录为 `D:\OMEGA_AGENT_WORKTREES\A02_R4`。使用交付分支 `agy/p02-verify-a02-r4-security`。远端回读 SHA 及固定分支回读结果写入 ZIP 根目录 `GITHUB_RECEIPT.json`。P02 阶段维持原待审状态，P02-02 仍待启动。

前置导出最初在 DrvFs 的 Windows 副本上遇到合成执行位差异，重试时据原字节核验 Windows 副本，并在 Linux 原生文件系统继续核验执行位。结果汇总识别了 `unittest` 的双行用例描述。预检和汇总异常的回溯均随交付保留。 [预检回溯](raw_logs/preflight_attempt_01_traceback.log) · [汇总回溯](raw_logs/evidence_parse_attempt_01_traceback.log)
