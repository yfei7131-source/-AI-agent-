# PROJECT Ω-Agent
# DEC-251 | WP-A-STAGE02
# P05核心工程准入集中收口

状态：USER_APPROVED / DESIGN_QUALIFIED / CONDITIONAL_T0 / NOT_CONFIRMED_SUBMITTED。
用户正式批准唯一合法本地Codex窗口执行A06—A10及archive/p05-ic03-env01-original限定原始候选归档；禁止修改生产源码及历史测试。继承DEC-01—250及全部历史技术门禁。正式进度18%，P05 STEP08。下一决策DEC-252。本文件冻结获批合同；不证明实际派发、T0通过或归档成功。

## 1. 唯一研发目标

集中解决WP-A-STAGE01遗留的工程准入问题，为后续CONSOL01阶段级核心运行时生产整改建立完整、真实、可复验的技术依据。

采用单个本地Codex窗口，在获批范围内自主开展专业研究、隔离实验开发、根因分析、实验整改、必要测试及集中交付。

禁止再次使用不具备必要工程条件的Gemini沙箱替代本地Codex。

禁止修改生产源码及历史测试。

## 2. 固定研发事实源

项目仓库：

https://github.com/yfei7131-source/-AI-agent-

最新中央验收及治理：

https://github.com/yfei7131-source/-AI-agent-/blob/98e5c8af1990d0bcb9fd16e9a0524d401c415166/governance/DEC-248-250_WP_A_STAGE01_ACCEPTANCE.md

阶段级研发规范：

https://github.com/yfei7131-source/-AI-agent-/blob/ec7825fc3981b615e99340b06dd0e793980c597e/governance/OMEGA_AGENT_STAGE_RD_V1.0.md

B1-R3技术合同：

https://github.com/yfei7131-source/-AI-agent-/blob/8392ecb2f784de198c9c6f382e0a645e3d4f5907/governance/DEC-239-244_FREEZE_B1_R3.md

最新治理Commit（本合同制定时固定输入）：

98e5c8af1990d0bcb9fd16e9a0524d401c415166

治理Tree：

d1bb083ffe81f1b5392f0ef48ed5d60ef1eba10e

原始工程候选Commit：

055cff85f4f1ac7c65642920faa607aa9a56459a

原始候选Tree：

329c43496e816c5c4fe0091c82dd9b8b078935cb

原始候选文件数量：889。

固定父版本：

fa8c83bf9480de5defd90c146a4c2246f2a1207d

父版本Tree：

4da8c461ae730f03984083749b18fe861891c4c9

STAGE01内层ZIP SHA256：

d16f731c5f1b03747ee1cbfb1563fcd55de7aa02a69d1c9c6cd7be333dfab347

STAGE01外层ZIP SHA256：

520dc8f9d58f51ff8d08406beac7b58f9d79d982a43cd8cca683c058630da4ad

继承DEC-01—250、阶段级研发规范、AK-01—06、PROMPT-QA V2.0及全部历史技术门禁。

## 3. T0实际准入

首先核查实际Codex执行环境、Python、Git、测试框架、合法权限、工程目录、可用资源及已有固定源码。

确认当前实际执行平台及模型信息，不得根据预期模型名称虚构实际模型。

优先利用本机已有工程候选、原始SOURCE01 Git Bundle及历史实验资产。

核查是否已有相同任务正在执行或已经完成。

若原始对象缺失、固定源码不一致或必要工具不可用，停止受影响任务，交付真实阻塞证据。

禁止提权、增加费用、扩大工具权限或自动切换执行平台。

无需重复完整SOURCE01恢复及此前有效基础科研。

## 4. 阶段级集中研发任务

### A06｜原始候选工程归档

目标：解决原始889文件候选的BLOCKED_REMOTE状态。

在已有合法Git环境及明确归档授权范围内，归档原始候选对象至：

archive/p05-ic03-env01-original

核查原始Commit、Tree、父版本、完整文件清单及Git对象一致性。

完成远端实际回读。

禁止重新生成Commit冒充原件、修改提交元数据、覆盖冲突分支、强推、合并main及无凭证反复尝试。

若原始候选对象无法获得或合法权限不足，登记明确阻塞。其他满足准入条件的独立隔离任务可继续。

### A07｜Schema剩余缺陷集中收口

复用STAGE01原始实验及有效测试。

集中解决STAGE01-GPT-01及关联历史FINAL01审查事项。

覆盖中央实际新增五类反例：

1. 终态与发布状态不一致。
2. 非法FSM状态。
3. 异常枚举数据类型导致未受控异常。
4. 资源计量数据矛盾。
5. 重试计量字段异常。

以真实B1-R3合同及固定源码确定字段约束，不得编造计量关系或默认值。

同时保留必要合法结构对照，确认不会错误拒绝有效记录。

实际验证持久化写入、回读及恢复。

可自主整改隔离实验校验器，但不得修改生产源码。

仅运行新增反例、受影响回归及强制验收测试。

### A08｜真实Runtime重复执行验证

集中解决STAGE01-GPT-02。

在隔离本地合成任务中，使用固定候选真实Runtime及适用的真实A05生产观察器开展实验。

通过实际调用观测证明终态及不确定终态重复恢复时的模型调用次数、工具调用次数及执行状态。

禁止直接返回固定零值冒充实际调用计数。

不得使用测试替身冒充正式生产观察器。

不得调用真实付费模型、真实外部业务工具或产生真实外部副作用。

若现有生产源码存在已知失败，保留原始失败及复现证据，不得为了实验通过而提前修改生产源码。

### A09｜完整审计及异常中断验证

集中解决STAGE01-GPT-03及04。

核查真实Runtime、Budget、StateStoreWAL、Trace、真实A05观察器及现行官方审计合同之间的依赖。

区分内部终态、资源结算、观察器证据、审计验证及正式发布。

覆盖B1-R3合同规定的异常中断位置，包括：

- 待核验标记及检查点持久化。
- final_summary写入。
- 观察器完成或中断。
- 官方审计及会话消费。
- 已验证终态发布。
- 最终结果返回。

按真实可执行边界建立覆盖矩阵，不将多个边界人为合并为已经完成的单次实验。

必须区分：

实际异常注入验证；
仅有源码分析；
实验原型支持；
无法执行的验证；
实际失败结果。

保留全部适用的Budget独立观察及正式认证条件。

不得通过关闭独立认证要求获取形式通过。

如合同需要尚未实现的生产能力，登记为后续CONSOL01必要实现及验收条件，不要求现有缺陷源码提前通过未来验收。

### A10｜恢复幂等性及最终准入

集中解决STAGE01-GPT-05及06。

依据实际固定源码验证恢复事件身份、所有权、持久化状态及重复恢复行为。

区分同一次恢复尝试的重复执行与独立合法恢复尝试。

不能将顺序原型实验冒充真实持久化幂等性证明。

汇总STAGE01-GPT-01—06及FINAL01-GPT-01—06，建立统一证据矩阵，关联现有五组核心根因：

RC-01；
RC-02；
RC-03A；
RC-03B；
RC-08。

不得重新定义根因编号或重复登记生产缺陷。

形成唯一CONSOL01候选生产整改合同。

必须明确：

实际已证明的技术可行性；
仍然存在的生产缺陷；
后续必须实现的工程能力；
候选修改白名单；
真实验收判据；
不可绕过的技术门禁；
剩余未解决问题。

## 5. 生产工程边界

以下仍属于后续候选修改白名单：

src/omega_agent/runtime/engine.py

src/omega_agent/runtime/protocols.py

src/omega_agent/security/budget.py

以及后续获批新增专项验收测试。

本轮全部生产源码保持只读。

src/omega_agent/storage/state_store.py保持READ_ONLY。

禁止修改公共类型、历史测试、正式认证标准、预算限制及Agent工具权限。

如发现必须扩大生产修改范围，提交真实源码依据、最小必要修改说明及兼容性风险，等待单独批准。

必须通过实际固定版本比较、文件清单和Git差异证明零生产源码修改及零历史测试修改。

## 6. 自主研发及退出原则

优先执行T0，再按照A06—A10实际依赖关系集中开展工作。

同一根因允许基于新增有效证据自主开展必要隔离实验和整改，不逐个请求审批。

没有实质进展、出现权限冲突或关键资源不足时停止受影响范围。

记录阶段检查点及断点续作位置。

已经完成的有效成果直接复用，不重复执行全部历史测试。

本轮工程准入不要求尚未整改的生产缺陷全部通过，但必须证明后续整改合同真实、明确、可执行，并如实区分现存失败与待实现目标。

不得用降低验收标准的方法消除阻塞。

## 7. 历史技术门禁

正式研发进度18%。

P05 STEP08。

CONSOL01 NOT_AUTHORIZED。

B2 HOLD。

正式Runtime联合验收WAIT。

真实LLM BLOCKED。

官方18项任务NOT_RUN。

PERF-R1 WAIT。

保留全部历史CF、MR、NC、安全及预算门禁。

保留64项收集测试、62项拟定适用测试、2项边界测试、75项历史回归及10组生命周期专项的独立统计口径。

FINAL01历史外层SHA256已补交并匹配，不重复查找；其原始生成时间及来源认证边界继续保留。

## 8. 自动阶段级工程交付

保留真实实验源码、实际测试日志、退出码、原始观测数据、失败证据、机器断言及复现说明。

集中交付：

- STAGE_REPORT.md
- SUBTASK_MATRIX.json
- ORIGINAL_ARCHIVE_PROOF.json
- T0_ENVIRONMENT.json
- SCHEMA_COUNTEREXAMPLES.json
- RUNTIME_CALL_OBSERVATIONS.json
- AUDIT_COMPATIBILITY.json
- FAULT_INJECTION_MATRIX.json
- RECOVERY_IDEMPOTENCE.json
- REVIEW_ISSUE_MATRIX.json
- CONSOL01_CONTRACT_CANDIDATE.md
- SCOPE_PROOF.json
- REMAINING_ISSUES.json
- ORIGINAL_EVIDENCE/
- EXPERIMENTS/
- REPRODUCE.md
- FILE_INDEX.json
- SHA256SUMS

自动生成内层工程ZIP：

OMEGA_AGENT_WP_A_STAGE02.zip

将内层ZIP、对应独立SHA256及真实交付回执封装为：

OMEGA_AGENT_WP_A_STAGE02_DELIVERY.zip

另外生成：

OMEGA_AGENT_WP_A_STAGE02_DELIVERY.zip.sha256

实际核查CRC、安全路径、文件清单及哈希一致性。

除明确授权的原始候选归档外，本轮新增实验保持LOCAL_ONLY。

禁止将实验候选直接晋升正式研发基线。

## 9. 最终裁定

按实际工程成果输出：

READY_FOR_CENTRAL_REVIEW；
CONDITIONAL；
REWORK；
BLOCKED。

完整列明未完成任务及原因。

原始候选归档、关键合同及实际准入条件未满足时，不得宣布正式准入通过。

完成自动工程交付后，由GPT进行中央独立验收。

禁止自行启动CONSOL01生产整改。

在用户正式授权及实际T0通过后直接执行，不再重复输出研发规划。

## 10. PROMPT-QA V2.0及冻结回执边界（中央治理附录）

继承上一轮文本级设计自评：初稿23/25、13/15、17/20、17/20、15/20 = 85/100；优化25/25、14/15、20/20、20/20、16/20 = 95/100。评分不是独立工程验收；扣分依据原始工程候选远端缺失及模型、工具、资源、权限实际条件未核实。
30项设计复核记录：Q01–24及Q28–30为设计范围PASS；Q25实际模型、Q26实际工具、Q27宿主资源为UNVERIFIED。Q08固定版本定义通过不等于原始对象取得；Q29权限边界设计通过、实际Git权限仍须T0。继承V1.0一票否决与全部适用检查。无新执行测量；未知关键工程输入及权限必须阻断相关工作。设计裁定DESIGN_QUALIFIED / CONDITIONAL_T0。
本次批准不证明已人工提交，实际执行者未启动或确认；不重复派发。如已有相同任务，先核对实际状态并保护既有成果。原始候选归档继续BLOCKED_REMOTE直至实际精确对象远端回读。CONSOL01未授权；B2 HOLD；历史缺陷不关闭；零正式进度增量。治理分支只写本文件，不合并main。
