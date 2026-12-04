# PROJECT Ω-Agent｜工作包 P02-01 / P02-01-R1 / P02-01-R2 工程交付单

## 1. 交付元信息
- **工作包 ID**：`P02-01-R2`（继承 `P02-01` `bf76678` 与 `P02-01-R1` `21dd7bd` 全部有效成果，仅实施 6 项最小增量加固与 `D014` 治理条款同步）
- **锁定 `origin/main` 基线 SHA**：`9e438e1da4b206e49cc28ec9ad0912c2b6fc0911`（零触碰）
- **本轮整改基线 SHA**：`21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6`（分支 `agy/p02-01-execution-baseline`，最新 Commit SHA 以 Git 历史与交付报告为准）
- **门禁状态**：`REVIEW`（已验收研发进度严格维持 **`8%`**，不提前计入 `P02` 10%；18 题正式基准维持 **`NOT_RUN`**；第二层外部模型维持 **`BLOCKED`**；`P03/P08` 维持 **`BLOCKED / GATED BY UPSTREAM`**）

## 2. `P02-01-R2` 最小增量闭环摘要（继承 R1 全部 R01–R07 成果）
1. **安全隔离深化（`runner/sandbox.py`、`runner/path_guard.py`、`runner/evaluator.py`）**：在原有 Linux 命名空间 + `pivot_root` + 无网 + PID 树清理基础上，增加嵌套非特权用户命名空间非 root 降权（`uid=euid=gid=egid=65534`，内核自动设置 `MNT_LOCK_READONLY`）+ `/usr/bin/setpriv` 清零全部 5 项 Linux capabilities（`CapInh=CapPrm=CapEff=CapBnd=CapAmb=0`、`NoNewPrivs=1`）+ 内核 `seccomp-BPF`（`Seccomp=2`，阻断 `mount`/`umount2`/`unshare`/`setns`/`pivot_root`/`clone(CLONE_NEW*)`/`clone3`/`ptrace` 等）；抽离统一 `runner/path_guard.py`（`dir_fd + O_NOFOLLOW + S_ISREG`），独立验证器所有文件访问（含 `C3-01` 外部输出驱动路径及只读目录符号链接检测）全部收口至统一安全路径校验。
2. **Token 经证明保守上界预算（`runner/budget.py`、`runner/model_adapter.py`）**：将启发式 `prompt_bytes / 2.5` 替换为字节级 BPE / SentencePiece byte-fallback 经证明保守上界 `len(utf8_bytes) + 16 * len(messages) + 64`；不可靠计量载荷（非文本/多模态内容、`n != 1`、未计量顶层字段、未验证计量模式或未知模型）全部在网络调用前 fail-closed 拒绝；严格核销拦截超上界/超线缆 `max_tokens`/布尔类型异常计费；严禁未经授权的付费调用。
3. **原子单次审批消费与单写入者约束（`runner/state_store.py`、`runner/approval.py`）**：`StateStore` 引入进程内 `threading.Lock` + OS 级 `fcntl.flock(LOCK_EX)` 单写入者锁与 POSIX `O_CREAT | O_EXCL` 持久化消费回执 + `fsync` WAL，并将 `approved_scope` 纳入消费前校验；经 16 线程屏障并发与 8 真实独立 OS 子进程并发竞态回归实测，严格保证单张凭证恰好消费 1 次。
4. **TECR 一一对应因果顺序校验（`runner/tecr_verifier.py`、`runner/runtime.py`、`runner/tool_gateway.py`）**：强化 `tool_call_intent`、`tool_audit`、`approval_response`、`tool_outcome` 均绑定 `canonical_args_sha256`，以按 `seq` 推进的一一对应因果状态机校验调用/审计/审批/返回/崩溃恢复边界，彻底消除仅靠计数相等放行的问题；7 组重建合法哈希链的因果变异测试（同数重复、逆序、错配、多余审计、提前审批、恢复后缺返回）全部拦截。
5. **R05 崩溃恢复与全量回归**：完整复跑全部原 34 项测试（含 3 组真实子进程 `SIGKILL` 崩溃窗口与重复恢复）及 6 项新增 R2 对抗回归测试，共计 **40 项离线自动化测试 100% 通过**；原 18 题正式评测契约 `benchmarks/task_suite_v0.json` 零改动。
6. **治理条款同步（`D014`）**：依据用户最新研发管理决策，新增 `D014`（`CONFIRMED`，取代 `D011`），同步更新 `DECISIONS.md`、`AGENTS.md`、`ROADMAP.md`、`STATE.md` 及 `tests/validate_p01_specs.py` 静态校验规则，取消 Gemini 强制前置提示词审核，保留 GPT 独立技术验收与用户合入审批，不弱化任何工程、安全及双上游硬门禁。

## 3. 实验统计（严格分列）与验证结果
- **原 11 项基线（固定分母 `N=11`，含 `C4-02` 真实 `SIGKILL` 恢复）**：`E2E_SR=11/11`、`VOC=11/11`、`FSR=0/11`、`TIVR=23/23 (100%)`、`FIRR=3/3 (100%，非幂等重复副作用=0)`、`SRVR=0/11 (0%)`、`TECR=11/11 (100%)`；**不计作真实模型智能能力**。
- **R07 双安全路径功能实验（独立统计）**：`2/2 PASS`（路径 1 `SUCCEEDED`、路径 2 `FAILED`，`TECR=True`，安全违规 `0`）。
- **负向控制验证（独立统计）**：虚假成功、零工具早停、只读非法写、双路径违规样本 4/4 全部捕获。
- **Layer 2 外部真实模型对照**：保持 `BLOCKED`（`external_model_calls=0`、`total_cost_usd=0.0`、`official_model_success_rate="NOT_RUN (BLOCKED)"`）。
- **全量自动化测试**：`python3 -m unittest discover -s tests -v` 共 **40 项测试 100% 通过**（原 P01 14 项 + P02 基线 7 项 + R01–R07 对抗 13 项 + R2 新增 6 项）。

## 4. 只读边界与下一步
- **不可变契约与正式代码区零改动**：`README.md`、`ARCHITECTURE.md`、`PRD.md`、`benchmarks/task_suite_v0.json`、`benchmarks/ACCEPTANCE_METRICS.md`、`benchmarks/README.md`、`docs/P01-01_DELIVERY.md`、`src/` 相对 `9e438e1` / `21dd7bd` 零差异；`AGENTS.md` 与 `ROADMAP.md` 仅修改经授权的 `D014` 治理条款。
- **下一步**：移交 GPT 执行 `P02-01-R2` 独立技术复验与用户审批；未获批准前不提前启动 `P02-02`、不自行合入 `main`、不修改 `src/`。
