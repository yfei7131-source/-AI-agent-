# PROJECT Ω-Agent | DEC-264 | 2026-12-16
USER_APPROVED · P05 STEP08 / IC03 / WP-A · 18% · 3/10 · 下一 DEC-265

## 批准及限定验收
- 01 限定接收首次 R1 的原始对照、两份诊断源码、清单和受阻归档。实际已执行，BLOCKED，生产修改 0，无 R1 Commit/Tree。原始侧定位 16/16，三版差分 0/16，候选异常边界 0/7。中央核归档及执行方日志，未独立运行完整 Runtime。R1 外层 811271cb20b9d49d9d941253153de6762bbb03678d6f2160302d514bbfc538f5，内层 385d6ee0525ba05c45b220946a8e96a0efdb0ef9bd733d04815d1a2fa0cd799e，CRC、独立摘要、59/59 清单及 58/58 索引通过。
- 02 中央找回原 CONSOL01 交付，双层 CRC、冻结摘要及 22/22 清单通过。仅作受控恢复输入。旧工作区推算 Tree 4b432d7651aeaf456c0dcdcaa158dc06b399c676 错误，保护原状。原独立外层凭证仍未收到。
- 03 原唯一 Codex 窗口续研剩余 R01–R06，条件 T0。04 批准受控治理同步、QA 和唯一续研指令。续研提交未确认。继承 DEC-01—263 和所有门禁，五根因及六 P1 OPEN，工程 LOCAL_ONLY。仅公开治理，不授予工程上传权。

## 唯一续研指令（与下方固定合同合读）
在原窗口续接已受阻的 WP-A-CONSOL01-R1。先排除重复运行。执行 [DEC-263 §§1–5、7](https://github.com/yfei7131-source/-AI-agent-/blob/9a28640b587e88cecb4305e4423c6f9d40bce30b/governance/DEC-263_CONSOL01_R1_AUTHORIZATION_PROMPT_QA.md) Blob 263b7ba8f73f3b933d0b3279cdf754192d83fe48 和其固定引用的 DEC-261、262、258、259、CORE、QA V3、SYNC 及历史门禁。沿用已核验且未变的输入和诊断，只重验变化项及关键准入。此前未取得原包的状态由本次中央找回更新，本地可用性须实核。

优先核验本地原 Commit。确实不可取得时，直接使用本次提供的 OMEGA_AGENT_WP_A_CONSOL01_DELIVERY.zip，按 DEC-263 §2 核双层摘要、路径、CRC、索引、旧新 Blob。与首次 R1 受阻包分开。仅从原始 889 文件固定树在隔离工作区按原字节加入包内四份源码及三份测试，保护文件模式，防止换行转换。不得使用旧工作区或其 protocols.py。逐路径核差异并以 Git Tree cdff7caec7918d778c8cdf199aa3dc14d3e28a80 和 892 文件为硬门禁。重建另记独立本地 Commit，不冒充历史对象。若不符，输出差异路径、模式、预期和实际 Blob，停止依赖项。禁止盲重试。

通过准入后连续完成原合同矩阵。复用可比的原始侧日志，补齐候选及整改侧 12 失败与 4 跳过差分。先用原始审计未通过仍返回成功的反例验证候选，再按实际差距最小修复。核实正向完整 TECR、A05、终态、预算守恒、持久化回读；禁止路径实测零调度零新认证，同时证明合法恢复可执行。验证双审计、七项真实边界、原始异常保护及全部适用强制回归。按 §3 白名单及两项审计限制自主修复复测，不拆窗，不重做无关工作。强制失败不得豁免，硬阻塞保留证据，独立工作继续。按 §5 在独立交付目录冻结双层 ZIP 与独立内外摘要，保护首次受阻包，交付可复验原件。仅本地，不改 main，不接真实 LLM，不晋升。

## PROMPT-QA V3.0 复审
历史设计 25/14/20/19/17=95。续研 25/14/20/19/17=95。B 扣1 本地目标树未证，D 扣1 私有归档未获准，E 扣3 续研执行能力及资源待核。P1 输入错配来自旧工作区，影响生产准入，已明确原包、隔离重建及逐路径拒绝条件。无新增文本否决，保留所有实际否决。设计达标，实际准入仍待验证。以下按固定合同及本次变更复核，P 仅指设计，U/UNKNOWN 不豁免。
V3 Q01–40 (P = PASS on design only, U = UNVERIFIED actual):
Q01 P focused path; Q02 P no repeated research; Q03 P mandatory/affected only; Q04 P fixed references; Q05 P one entry; Q06 P frozen contract consistency, actual behavior unproven; Q07 P checked fixed links; Q08 U original remote pinned, central ZIP verified, local candidate tree pending; Q09 P explicit inputs/outputs; Q10 P assumptions gated; Q11 P separated roles; Q12 P single writer whitelist; Q13 P independent admitted work; Q14 P hard T0 and dependencies; Q15 P single window; Q16 P evidence tiers; Q17 P gates preserved; Q18 P explicit authority and no remote; Q19 P preserve/stop; Q20 P reproducible delivery; Q21 P minimal references; Q22 P engineering invariants; Q23 P six related groups; Q24 P dependency path; Q25 U actual model; Q26 U actual tools; Q27 U actual local resources/mandatory assets; Q28 P double ZIP and both digests; Q29 U private destination absent (authorized local-only, no remote engineering write); Q30 P actual feedback; Q31 P priorities; Q32 P eight requirements via fixed matrix; Q33 P concrete root targets; Q34 P engineering principles; Q35 P bounded route comparison/verified sources where needed; Q36 P editable candidate and tier; Q37 P bounded autonomous work; Q38 P actual requirement-level acceptance matrix; Q39 P no repetition, guidance only; Q40 P actual metrics and UNKNOWN. 35 P/5 U, no claim 40/40 PASS.
V1 Q01 P unique goal; Q02 P design technical consistency; Q03 P valid engineering objective; Q04 P focused scope; Q05 P no redundant work; Q06 P minimal text; Q07 P direct path; Q08 P actual links; Q09 UNKNOWN actual local candidate identity; Q10 P current context; Q11 UNKNOWN critical actual T0; Q12 P isolated window; Q13 P single writer; Q14 P explicit user scope; Q15 P evidence requirements; Q16 P gates; Q17 P exception stop; Q18 P actual delivery; Q19 P authorized local-only/no remote; Q20 P both hashes/ZIP. 18 P/2 UNKNOWN.
