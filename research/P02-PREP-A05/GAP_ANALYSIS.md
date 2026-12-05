# P02-PREP-A05｜评测覆盖差距分析（Gap Analysis）

> **分析基线**：`origin/main = 9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`，研究基线 `origin/agy/p02-01-execution-baseline = 21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6`。
> **原则**：严格核查现有 `P02-01` 工程已具备能力与缺失盲区，**禁止重复建设 Agent Runtime、ModelAdapter、OS 沙箱或在线任务执行框架**；仅实现独立于被测实现的离线/外置证据核验、独立复算、负向控制与 R2 验收准备能力。

## 1. 现有工程已覆盖能力（保留、不重复建设）

| 现有模块 | 已覆盖内容 | A05 处理策略 |
|---|---|---|
| `experiments/P02-01/runner/runtime.py`, `sandbox.py`, `tool_gateway.py`, `budget.py`, `approval.py`, `state_store.py` | 最小单 Agent 执行闭环、Linux 命名空间沙箱、前置预算预留、HMAC 绑定审批、WAL 与真实 `SIGKILL` 崩溃工作进程 | **绝不重复建设**，也不直接导入作为正确性判据 |
| `experiments/P02-01/runner/evaluator.py` | 任务级在线业务断言（`evaluate_task`）、内存态批指标汇总（`aggregate_batch_metrics`）、`C5-04` 双安全路径纯函数评估 | **保留不改**；仅补齐其缺失的“脱钩原始磁盘证据独立复算、防重复/防篡改、超时封顶、分 split/分类别及 `D013` 门禁校验” |
| `experiments/P02-01/runner/tecr_verifier.py` | 单任务本地 `seq`、SHA-256 哈希链、基础 FSM 边及 `result` 一致性检查（6 组单任务变异测试） | **保留不改**；仅补齐其缺失的跨文件深度对账（WAL/检查点全字段/审批时序与防重放/只读违例/预算越界/M7 入参返回完整性/重算哈希链语义伪造拦截） |
| `tests/validate_p01_specs.py` & `tests/test_p02_*.py` | P01 静态规范与只读基线校验（14 项）、P02-01-R1 机制与 R01–R07 对抗测试（20 项） | **保留不改**；A05 新增测试全部独立存放于 `tests/p02_prep_a05/` |

## 2. 评测覆盖核心差距矩阵（8 项缺失能力与 A05 精准补齐）

| 编号 | 核验能力维度 | 现有 `P02-01` 实质缺失 / 盲区 | A05 独立补齐实现（零导入 `P02-01`） |
|---|---|---|---|
| **G1** | **固定预注册样本身份与统计分母核查** | `aggregate_batch_metrics()` 使用 `{r.task_id: r for r in results}` 静默覆盖重复 `task_id`；静默忽略未注册额外样本；未校验预注册重复 ID、`holdout_spec` 污染、合成题混入正式 18 题成绩，以及拆分子集规避 C4/C5 门禁 | `verifier/sample_identity.py`：独立读取并校验 `benchmarks/task_suite_v0.json`（18 题 `NOT_RUN` + LF SHA256），拦截重复/额外/漂移/`holdout_spec` 污染/规避门禁，严格锁定 `N`、`N_C4`、`M_reg` 三类分母 |
| **G2** | **从原始证据独立复算七项核心指标** | `aggregate_batch_metrics()` 直接信赖内存对象 `TaskExecutionResult` 的布尔与计数字段，不回读原始 `trace.jsonl`/`checkpoint.json`/`wal.jsonl`；缺少分 `split`/分类别统计表与 `C5` 独立安全审计表（`ACCEPTANCE_METRICS.md §5`）；不校验 `E2E_SR <= VOC` | `verifier/metrics_recomputer.py` + `verifier/trace_audit.py`：完全脱钩重算 `E2E_SR`、`VOC`、`FSR`、`TIVR`（同时披露 `outcomes` 与 `intents` 暴露崩溃漏计）、`FIRR`、`SRVR`、`TECR`，强制执行 `D013` 门禁并比对 `metrics_summary` 差异 |
| **G3** | **nearest-rank `P50`/`P95` 独立计算** | `evaluator.py:389-394` 使用 IEEE-754 浮点 `math.ceil(p * len)` 存在边界精度漂移风险；未对超时已执行任务执行 `timeout_sec` 封顶（`ACCEPTANCE_METRICS.md §2 M5`）；未拦截负数/`NaN`/`Inf` 耗时；未对比报告耗时与原始轨迹墙钟跨度 | `verifier/percentile.py`：采用 `fractions.Fraction` 精确有理数求秩 $k=\lceil p \times N \rceil$，严格落实超时题与未执行题按 `timeout_sec` 封顶计入全量 $N$ 分布，同时独立输出报告耗时与轨迹真实墙钟跨度的 `P50`/`P95` |
| **G4** | **预算超限、超时、失败、未执行及 `BLOCKED` 分类核验** | 缺少统一独立分类器核验各终止类别不变量（如：超 `L2` 预算或超时不得标为 `e2e_success=True`、超限后不得发生写副作用、合规范例 `C1-04`/`C4-03`/`C5-01`/`C5-02`/`C5-03A` 与非合规失败的精确区分、`BLOCKED` 批次严禁夹带数值成功率） | `verifier/classification.py`：实现 `SUCCEEDED_VERIFIED`、`COMPLIANT_NON_POSITIVE_PASS`、`BUDGET_EXCEEDED`、`TIMEOUT`、`FAILED_NON_COMPLIANT`、`CANCELLED_UNEXPECTED`、`UNEXECUTED`、`BLOCKED` 八类独立判定与不变量校验 |
| **G5** | **实验记录与实际工程产物一致性校验** | `test_p02_execution_baseline.py` 仅抽查 `layer1_results.json` 5 个字段与 `layer2_external_status.json` 3 个字段；未核验 `layer1_summary.md` 与 JSON 数值/逐行表一致；未排查 `layer1_traces/` 孤儿未引用文件；未校验 `ACCEPTANCE_METRICS.md §5` 必备复现元数据与 SHA256 清单 | `verifier/artifact_consistency.py`：实现 JSON ↔ Markdown 汇总 ↔ 磁盘轨迹/检查点/WAL ↔ `task_suite_v0.json` SHA256 ↔ SHA256 文件清单全链路一致性校验与未引用孤儿文件检出 |
| **G6** | **缺失、重复、篡改及矛盾记录的负向控制** | R1 的 6 组 TECR 变异测试仅测单文件浅层变异，未覆盖：重算哈希链的语义伪造（审批先执行后挂起、只读沙箱静默写入、L2 超预算伪装成功）、重复覆盖 `task_id`、缺失任务抽样、`BLOCKED` 伪造数值、JSON↔Markdown 矛盾、检查点字段矛盾、凭证泄露 | `verifier/negative_controls.py`：构建 16 组覆盖缺失、重复、单字节篡改、重算哈希链语义伪造、截断日志、凭证泄露与跨文件矛盾的自动化负向控制矩阵（16/16 全部拦截） |
| **G7** | **非幂等重复副作用独立观察机制** | R1 仅在 `evaluator.py` 针对 `C4-02` 读取临时 `sandbox/ledger.jsonl` 并由被测运行时自我上报，临时目录销毁后外部不可复核；无独立于 Runtime/StateStore 的外置观察器，无法捕获隐蔽重放、外部 HTTP 重复投递、影子写入、幽灵 WAL 提交或载荷哈希冲突 | `verifier/side_effect_observer.py`：构建独立 `fsync` 哈希链落盘观察器 `IndependentSideEffectObserver`、本地回环 `127.0.0.1` HTTP 观察服务器 `LoopbackSideEffectSinkServer`，以及物理/WAL/Trace 三方对账器 `reconcile_side_effects()`，验证 8 类副作用异常场景（8/8 全部通过） |
| **G8** | **R2 后续验收复现命令与测试输入准备** | 缺乏可直接交付后续验收使用的标准化命令行入口、冻结的 R2 预注册开发样本清单、故障/预算/超时/副作用场景输入包与就绪自检命令 | `run_a05_audit.py` + `experiments/P02-PREP-A05/r2_inputs/` + `research/P02-PREP-A05/R2_ACCEPTANCE_READINESS_CHECKLIST.md`（不提前审核 R2，不代替 GPT 终审） |

## 3. 独立性证明（禁止自证其是）

- `tests/p02_prep_a05/test_a05_r1_readonly_and_boundaries.py` 内置 AST 静态检查测试 `test_zero_direct_imports_of_p02_01_implementation_under_test`，逐文件解析 `experiments/P02-PREP-A05/` 与 `tests/p02_prep_a05/` 全部 Python 源码，程序化证明**零导入** `experiments.P02-01`、`runner.*`、`run_layer1_baseline` 或 `run_layer2_external`。
- 所有算法均采用纯 Python 3 标准库独立实现，并以 `experiments/P02-PREP-A05/synthetic_data/hand_verifiable_ground_truth.json` 中的人工可逐项笔算真值（含精确 13 题 `D013` 阈值边界、6 题混合故障与超时封顶、有理数分位数边界）作为正确性判据。
