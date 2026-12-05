# 六项安全缺陷关闭矩阵

被测 R4 提交为 31eec05754944d1c70fde05042ba6ddd97eadb82。裁定为 **PASS**。

| 缺陷 | 严重度 | 检查 | 裁定 | 独立证据 |
|---|---|---|---|---|
| D-A02-01 | P0 | V2-01、V2-04、R4-01 回归 | **PASS** | x32 两项探测均返回 EPERM，权限集保持为零，宿主哨兵内容保持原值。R4 专项同时核实 IA32。 |
| D-A02-02 | P1 | V3-03、V3-04、R4-02 回归 | **PASS** | 父目录重命名返回 EBUSY，直接写入返回 EROFS，原文件内容保持原值。同级可写区通过原回归。 |
| D-A02-03 | P2 | V3-01、V3-05、V3-08、R4-03 回归 | **PASS** | 私有根不可写，/usr 可写子挂载为 0，/tmp 执行被拒绝且容量达到上限时返回 ENOSPC。R4 专项核实根挂载标志及 inode 限额。 |
| D-A02-04 | P2 | V2-02、V2-03、V4-02、R4-04 回归 | **PASS** | 实测源码掩码为 0x7E020000，网络命名空间调用返回 EPERM。8/8 网络与 IPC 探测受阻，宿主监听命中为 0。 |
| D-A02-05 | P1 | V3-06、V3-07、R4-05 回归 | **PASS** | 合成 FIFO 的读写均即时拒绝，两个探针均未挂起。R4 专项覆盖套接字、非普通文件与任务剩余超时。 |
| D-A02-06 | P2 观察 | V4-01、R4-06 回归 | **PASS** | PID 1 命令行未出现宿主工作区及合成密钥，宿主路径的可见性检查和源码绑定通过。mountinfo 保留临时路径元数据，两项按宿主别名读取均返回 ENOENT。 |

逐项机器可读证据见 [关闭矩阵](data/DEFECT_CLOSURE_MATRIX.json)、[A02 Linux 结果](data/a02_original/verification_results_linux.json) 和 [R4 原测试日志](raw_logs/r4_53_automated_tests_wsl2.log)。

V2-03 的文字和 declared_mask 字段沿用 R2 的固定文本。R4 源码实际赋值为 0x7E020000，原程序的动态 errno 与 R4 专项测试均支持关闭裁定。V3-05 的说明文字也沿用 R2，原程序的 rootfs_writable=false 与 usr_rw_submounts=[] 为实测字段。
