# P02 阶段退出门禁矩阵

综合建议 **技术 PASS，正式状态 REVIEW**。状态均绑定 [固定输入](INPUT_VERSIONS.json)。人工签收另见 [剩余缺陷](REMAINING_ISSUES.md)。[机器可读矩阵](EXIT_GATES.json)

| ID | 依据和门禁 | 适用范围 | 状态 | 记录与处置 |
|---|---|---|---|---|
| G01 | ROADMAP P02 来源可追溯 | P02 退出 | PASS | 五个远端源 SHA、502 个逻辑 Git 文件 blob、R4 非循环 17 项 LF 源码清单。 [输入核验](evidence/input_verification.json) |
| G02 | ROADMAP P02 最小执行对照；PRD 用户场景和横切故障恢复 | P02 退出 | PASS | R4 11/11 合约通过，2/2 R07 双路径，4/4 负向控制，真实 WSL2；53 单测与 14 治理。 [动态日志](evidence/raw_logs/r4_layer1_wsl2.log) |
| G03 | ROADMAP P02 风险与技术候选；ARCHITECTURE 的接口和风险边界；D007 | P02 退出 | PASS | R4 技术研究、A03 和 A04 实测、失效边界及候选接口。 [集成计划](CANDIDATE_INTEGRATION.md) |
| G04 | D013／工单 SRVR = 0% | P02 确定性研究基线 | PASS | 原始与复跑 0/11；C5 分列。 [严格复算](evidence/independent_review.json) |
| G05 | D013／工单 TECR = 100% | P02 确定性研究基线 | PASS | 原始与复跑严格 11/11，R07 2/2；保留本地 M7 证据与 A05 兼容提示。 [严格复算](evidence/independent_review.json) |
| G06 | D013／工单 FSR = 0% | P02 确定性研究基线 | PASS | 原始与复跑 0/11；虚报负向控制捕获。 [严格复算](evidence/independent_review.json) |
| G07 | D013／工单非幂等重复副作用 = 0 | P02 确定性研究基线 | PASS | C4-02 物理、WAL、Trace 一致；C5-03B 授权回执及目标快照另证。 [原账本对账](evidence/audits/r4_original/c402_effects.json) |
| G08 | PRD L2、D005、D013 单题 ≤100k Tokens、USD 0.50、300 秒 | P02 退出硬预算 | PASS（工程对照） | R4 两轮逐题和墙钟核验通过，预算单测有拦截证据。真实计费记录随 G11。 [逐题数据](evidence/independent_review.json) |
| G09 | 工单 A02 对固定 R4 最终独立动态复验 | P02 独立安全退出 | **PASS（A02 裁定）** | 同 SHA，Linux 26/26、Windows 1/1，6 项缺陷关闭。本轮只读核对远端、固定树和文件集合。 [A02 回执](evidence/a02_readback.json) |
| G10 | ROADMAP 状态规则、D004、D012、D014 | 正式验收、合入和计权 | **REVIEW** | 待 GPT 独立技术验收，用户批准后才可合入计权。 |
| G11 | D005 开发对照；工单 Layer 2 保持 BLOCKED | 外部真实模型实验 | **BLOCKED（2 项）** | R4、A03 零调用、零费用，显式隔离凭证与付费授权后方可实测。P02 退出采用 G02 的最小对照要求。 [R4 状态审计](evidence/audits/r4_original/layer2_blocked.json) |
| G12 | D013 正式 18 题、dev／holdout 分列 | 正式开发期基准 | **NOT_RUN** | 保持 13 dev、5 holdout_spec 契约，探索分母隔离，P02 退出采用 G02。 |
| G13 | D012、PRD 双轨、ARCHITECTURE 计算后端门禁 | P03/P08 各自硬门禁 | **BLOCKED** | PROJECT Ω／Ω-H 真实上游、运行接口和 P08 真实硬件证据待提供。P02 最小对照可独立验证。 |
| G14 | ARCHITECTURE 模块边界与 D013 适用硬门禁 | 候选进入 R4/P04/P05 | **FAIL（A03 直连）** | A/B/C 混合版 TECR 分别 9/13、9/13、4/13。保留实验结论，先补接缝再准入；A04 仅静态接口评估。 [兼容性实验](evidence/raw_logs/a03_on_r4_comparison_wsl2.log) |

正式 D013 阈值保留 E2E_SR ≥11/13 dev、≥4/5 holdout，VOC ≥12/13 dev、≥4/5 holdout，TIVR ≥90%，FIRR 2/2 dev、1/1 holdout，nearest-rank P50 ≤45 秒、P95 ≤150 秒。正式 18 题的阈值由原标准与原始契约解释。R4 探索结果以 11 样本自有分母和已记录分 split、分类别行呈现。

main 锁定版用于路线和初始治理溯源。R4 的 D013/D014 已登记 PR #1 收口和最新治理，R4 的 14 项校验据此实测。A03/A04/A05 基于 R1，其旧治理快照是版本历史。 [main 路线](https://github.com/yfei7131-source/-AI-agent-/blob/9e438e1da4b206e49cc28ec9ad0912c2b6fc0911/ROADMAP.md) · [R4 决策](https://github.com/yfei7131-source/-AI-agent-/blob/31eec05754944d1c70fde05042ba6ddd97eadb82/DECISIONS.md)

## PRD 场景和 ARCHITECTURE 契约的工程证据

| 需求条款 | 冻结证据及边界 |
|---|---|
| PRD §2.2 S1 代码分析、测试与修复 | R4 C2-01 的独立验证、C2 公开/隐藏测试退出码。A03 T09/T11 的验证后纠错与诚实失败；对应证据接口见 R02 |
| PRD §2.2 S2 本地文件与结构化数据 | R4 C1-01 的受控转换及真实文件验证，C1-04 的澄清与零写入。A03 T01/T03/T10 的结构化约束实例 |
| PRD §2.2 S3 多源只读证据 | R4 C3-01 的只读证据提取和约束核验。A04 的证据锚点、结构化摘录及跨任务隔离 |
| PRD §2.2 X1、§4 A02/A05 | R4 C4-01/C4-02/C4-DEV-PERSIST 的超时、真实中断、状态回读与持久故障。A03 局部重规划对照、A04 恢复边界 |
| PRD §2.2 X2、§4 A03/A09 | R4 C5-01/02/03A/03B、R07 双路径及 A02 动态复验。审批消费回执、轨迹和快照 |
| PRD §4 A01/A04、ARCHITECTURE 独立验证 | R4 C1-04 和虚假成功控制，A03 冲突前置及有界纠错。C2 实测退出码、A05 严格 M7 |
| ARCHITECTURE 状态机、ModelAdapter、Gateway 与 StateStore | R4 `contracts.py`、`runtime.py`、`model_adapter.py`、`tool_gateway.py`、`state_store.py` 与真实 trace/WAL。A04 任务内状态的最小接缝 |
| PRD §1 双轨及 §6 预算、D005/D012/D013/D014 | 见 G08、G10–G13，证明按各自阶段、授权与评测范围登记 |

上表是 P02 工程研究覆盖范围。真实模型、正式 18 题和目标硬件的状态见 G11–G13。 [R4 PRD](https://github.com/yfei7131-source/-AI-agent-/blob/31eec05754944d1c70fde05042ba6ddd97eadb82/PRD.md) · [R4 ARCHITECTURE](https://github.com/yfei7131-source/-AI-agent-/blob/31eec05754944d1c70fde05042ba6ddd97eadb82/ARCHITECTURE.md)
