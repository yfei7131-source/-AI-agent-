# 决策记录（ADR Index）

| ID | 状态 | 决策 / 建议 | 理由与影响 |
|---|---|---|---|
| D001 | CONFIRMED | 独立仓库 -AI-agent- 用于基于 AI 新架构的 Agent 研发 | 与底层科研及硬件研究分离；用户已明确 |
| D002 | CONFIRMED | 最终目标以自主 AI 新架构为核心 | 不将通用模型封装误称为自主底层架构 |
| D003 | PROPOSED | 项目暂称 PROJECT Ω-Agent | 易于与 Ω/Ω-H 关联；名称待批准 |
| D004 | PROPOSED | P00–P09 阶段制及候选权重 | 有证据的阶段门禁；具体权重可在 P00 审核调整 |
| D005 | PROPOSED | 模型适配接口与现有模型对照 | 上游未成熟时避免阻塞独立任务；不代表适配完成 |
| D006 | SUPERSEDED | GPT 管理与独立审核、Gemini 执行、用户批准 | 原候选主执行安排被 D008 取代；GPT 审核职责已由 D010 取代；重大决策仍由用户批准 |
| D007 | PROPOSED | 最小单 Agent 闭环先行；多 Agent 按证据引入 | 避免未经验证的复杂度和重复输出 |
| D008 | CONFIRMED | Google Antigravity 为 Agent 主力研发执行平台 | 2026-12-04 用户明确；平台与具体底层模型区分，不预设模型选型 |
| D009 | CONFIRMED | Agent 最终同时建立在 PROJECT Ω 新 AI 架构与 Ω-H 新算力硬件上 | 2026-12-04 用户明确；双上游能力与目标硬件联调必须有证据；不将通用硬件或模拟器视为最终平台 |
| D010 | SUPERSEDED | Gemini 独立审核，GPT 仅同步进度和 GitHub | 已由 D011 取代：撤销 GPT 仅同步限制，保留 Gemini 提示词核实；保留历史决策记录 |
| D011 | CONFIRMED | 恢复 GPT 研发管理与独立审核；所有正式研发提示词继续由 Gemini 核实 | 用户撤销前轮限制但明确保留 Gemini 核实；Antigravity 主执行、Ω 与 Ω-H 双基础不变。提示词核实通过后才可下发；成果验收由 GPT 负责 |

## ADR 模板
ID / 日期 / 提出人 / 状态（PROPOSED、CONFIRMED、SUPERSEDED、REJECTED）；背景与约束；候选及证据；决策和影响；验收标准；关联 commit；批准人。

未经批准的候选不得当作冻结方案。改变已确认决策须记录理由、影响及批准。
