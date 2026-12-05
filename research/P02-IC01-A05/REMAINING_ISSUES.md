# 剩余缺陷与阻塞事项

| ID | 发现与影响 | 状态 | 解锁或复验条件 |
|---|---|---|---|
| R01 | A02 已对固定 R4 完成最终独立动态复验，6 项缺陷关闭 | PASS（A02 裁定） | 保留 A02 的临时路径元数据观察项。A02 判定对当前门禁无影响。 [只读回执](evidence/a02_readback.json) |
| R02 | A03-on-R4 的 C2 合约验证报告缺 public/hidden exit code。A、B、C 各影响 T02/T09/T11/T13 | FAIL，候选接入 | 适配 A03 的验证报告到 R4 M7 字段、退出码和原始输出契约，验证真实进程退出码与业务判定分别保留。对涉及的 C2 样本和回归复验 |
| R03 | A03-on-R4 的 C 方案有 9 个样本的 `verify_contract` audit 参数摘要不匹配。旧自校验入口绕开父网关的调用绑定路径。C 总体 TECR 4/13 | FAIL，候选接入 | 由同一入口生成 intent/audit/outcome，校验同一调用元组及参数摘要。保留授权预检、只读、预算和输出字段。阶段最低验收使用独立 R4 基线 |
| R04 | A03 混合选择器回退到 B，TECR 9/13 且 FSR 4/13 | FAIL，候选接入 | 按适用硬门禁先判方案是否有资格，再比较收益。无合格候选时返回明确结果，接入前重新运行固定 A/B/C 和 R4 回归 |
| R05 | A04 直接接入时需对齐 R4 的 observations、持久化和间接写入契约，缓存误用可能产生陈旧读 | CANDIDATE，接口待定 | P04 明确来源可追踪的上下文信封、只读校验、写纪元及恢复顺序。P05 按集成清单最小实现并验证 |
| R06 | A03 上一轮未完全通过的逐项日志在固定提交与随附历史 ZIP 缺席 | HISTORICAL_UNKNOWN | 本轮原版 WSL2 16/16 通过。中央复核若取得历史日志，可据实际失败测试条件归因；兼容实验既有 17 条失败保持记录 |
| R07 | R4 和 A03 的 Layer 2 真实模型实验，隔离配置和付费授权在本轮测试环境未提供 | BLOCKED，两个外部实测 | 按现有 L2 及批次门禁配置，经独立授权实施；P02 按最小可执行对照收口 |
| R08 | P03、P08 目标平台缺双上游真实版本和接口证据 | BLOCKED | 获得 PROJECT Ω、Ω-H 冻结基线与能力矩阵；P08 再做真硬件端到端实测 |
| R09 | P02 阶段正式签收及 P02-02/03/04 的管理映射 | REVIEW，管理确认 | 中央管理依据现有研究证据核对工作包范围、记录 GPT 独立验收并办理用户合入批准 |

## 复核中的异常记录

- 原 A05 对 C4-02 保留一条旧口径提示。WAL、物理落盘、检查点与轨迹确认 1 次中断意图已经计入分母，原回执与本轮均有这条提示。 [A05 原始结果](evidence/audits/r4_original/strict_m7.json)
- 补充脚本首轮重建 ledger payload 时排除了原意图里已包含的 `side_effect_id`，误报两个摘要不匹配。按 R4 落盘契约更正后两批均为 7/7，首轮机器结果与日志一并保留。同次修正采用 unittest 末行统计，避免输出跨行导致漏计通过。 [首轮数据](evidence/audits/supplemental_initial_attempt.json) · [更正结果](evidence/independent_review.json)
- Windows 的 `py -3.12` 启动选择器返回 1，随后用 `uv python find 3.12` 实际运行 3.12.16。Windows 原生无 Linux 命名空间的 fail-closed 探测符合预期。 [选择器原日志](evidence/raw_logs/setup_python_launcher.log) · [沙箱探测](evidence/raw_logs/r4_native_sandbox_probe.log)
