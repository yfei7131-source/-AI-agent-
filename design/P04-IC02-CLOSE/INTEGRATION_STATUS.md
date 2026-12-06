# PROJECT Ω-Agent｜`P04-IC02-CLOSE-R1` 五窗口受控集成与限定范围技术收口状态说明

> **当前提交状态**：**`CANDIDATE / PENDING_CENTRAL_ACCEPTANCE`**
> 本文件仅记录受控集成候选基线的真实范围、已完成静态候选设计成果、剩余运行期与上游门禁、以及 P05 准入边界建议；**不构成**中央验收 `PASS`、**不构成** P04 正式冻结（`NOT FROZEN`）、**不构成**产品发布（`NOT RELEASED`）、**不代表** `src/` 正式产品 Runtime 已开发，正式已验收研发进度维持 **`18%`**。

---

## 1. 本轮限定集成范围与基线保护边界

- **唯一执行窗口**：`OMEGA-AGENT-A01-核心执行引擎`
- **独立集成分支**：`agy/p04-ic02-close-r1`（待中央离线复跑验收与用户审批，禁止自动合入 `main`）
- **基线严格区分（严禁混淆）**：
  - **集成分支父基线（最新 `main`）**：Commit `0d907f2ba809fa8179e8fd8a6a1bcb9d10f0ee99` / Tree `064c3ec3072624d9ce066d10eab044ecf6d679bf`（共 `686` 个文件 Blob = 原 `G` 685 文件 + `docs/PROMPT-QA-001.md`）。本轮保证全部 `686/686` 文件保持原 Blob 与文件模式零变动。
  - **历史候选契约绑定基线（原 `G`）**：Commit `403964bce93a5c38d039c7b7c7b8bc3c05319f9f` / Tree `4a6b09a7f0b779d82b3b51b21a3412ed6ad0440a`。五个窗口 `VERSION.json` 中的 `G` 绑定全部原样保留，未替换为最新 `main`。
  - **P02 正式技术基线**：Commit `d45f8e69039cce4f940e86f9213261e368220d6b`（R4 源码、实验与 `src/README.md` 零改动）。
- **新增文件严格限定为 `33` 个**（预期总文件 Blob 数 `686 + 33 = 719`，由实际 Git Tree 读取确认）：
  1. 五窗口 30 个候选文件（原样对象级无损导入，保持来源路径、Git Blob、模式 `100644`、原始内容与版本绑定 100% 不变）：
     - `design/P04-PRE-A01/`（来源 `7395186679b6d4e2b672ae4e74f14c384c778d37`，Tree `1ec66c62c20d4921bdb9d61aa773147f23103bef`；`CONTRACT.json` 为唯一权威 18 接口注册表，LF-SHA256 `7aa01d1b3e1476b492ccd106e16d2d8d4153ee6259438974ea8133890d857de6`）
     - `design/P04-PRE-A02/`（来源 `8f31ceefe1d29aeda35380967dd2e1464e0c5da2`，Tree `5f2cc9b33590baaede73fb531fa7057f29cb3ee3`）
     - `design/P04-PRE-A03/`（来源 `40f202ac7a68eaa510d391fe37abd629dfbcc268`，Tree `330242d8197e518d2e513246330cbabd6832478f`）
     - `design/P04-PRE-A04/`（来源 `b23ed329449fb0c62d70a239b58c91550a561a48`，Tree `46d052232efa2cc32b93a2efc4bb71ba7d62f99e`，完整保留 `C03-B` 最小补丁）
     - `design/P04-PRE-A05/`（来源 `1090637439b47bf6b31698e6b205f459d255d159`，Tree `01e1886011e3a8e69d94851f09a2df6d01fca219`）
  2. 3 个统一管理索引文件（`design/P04-IC02-CLOSE/`）：`INTEGRATION_INDEX.json`、`RESIDUAL_GATES.json`、`INTEGRATION_STATUS.md`。`INTEGRATION_INDEX.json` 仅为只读集成索引，绝不替代 `A01 CONTRACT.json` 作为第二套权威注册表。

---

## 2. 已完成的静态候选设计成果（继承自 `P04-IC02-R3-A05` 并经集成后双模式复验）

- **权威 18 项公共接口与单责任方对齐**：18/18 无版本后缀规范接口 ID 唯一注册且 18/18 实际提供方 SemVer 版本精确匹配（A01/A02/A04 `1.0.0-candidate`、A03 `0.1.0-p04-candidate`、A05 `0.4.0-candidate`），2 项 P03 上游占位独立标记 `BLOCKED`。
- **完整声明式依赖与出向约束对齐**：55 条消费依赖（53 条 P04 活跃 + 2 条 P03 `BLOCKED`）与 23 条提供方出向约束均采用单一原子规范 ID 且双向校验零冲突；`C03-A` 非阻塞治理提示原样保留。
- **动态初始化 DAG 静态闭环**：基于真实声明动态构造 25 条初始化边（10 条窗内 + 15 条跨窗，含 `A04@b23ed329` 补齐的 `A02.ConfinedPathGuardContract -> A04.ToolGatewayContract` 即 `C03-B` 静态闭环），0 循环，Kahn 拓扑排序通过，零硬编码拓扑。
- **固定 V3.1 静态联合校验覆盖**：继承 `OMEGA_AGENT_P04_IC02_R3_A05.zip`（SHA-256 `0c0ae45959f4ae83c3b6bdf8b184397255d685d4ca2d04d0f51b19e496eac0a3`）固定 V3.1 检查器（13/13 单元测试继承有效）并在独立离线 Git 对象包仓库内复跑 `ic02_exact` 与 `generic` 双模式（`--focus-window A05 --exit-mode global`），原始日志随交付包归档。

---

## 3. 尚未通过的运行期与上游门禁（完整继承 `RESIDUAL_GATES.json`，严禁降级或解除）

| 门禁 / 缺陷 ID | 当前状态 | 责任方 | 剩余必须完成的验收条件 |
|---|---|---|---|
| `IC01-CF-01`、`IC01-CF-03` | **`CLOSED_STATIC_DESIGN`** | A01–A05 | 仅完成静态设计收口；正式 `src/` 模块类绑定与冷启动初始化顺序须在 P05 实测验证 |
| `IC01-CF-02`、`IC01-CF-04` | **`CONDITIONAL`** | A01–A05 | 精确 SemVer 与静态字段矩阵不等于运行期兼容；P05 须实测 `context_packet`、`RETRIEVE_EVIDENCE`、`ToolOutcome` 封装与 `effective_hard_cap_bytes = min(32768, budget.max_input_bytes)` 强制执行 |
| `IC01-CF-05`–`IC01-CF-08` | **`OPEN`** | A01/A02/A03/A04/A05 | P05 实测：R2 `batch_overwrite` 3 阶段 WAL、重试计数与 4 阶段 WAL 优先崩溃恢复、非 `M_reg` 缓存/检索轨迹白名单、`CancellationToken` 跨沙箱进程组终止与原生 `tools` 字节上界证明 |
| `IC01-HIST-01` | **`FAIL`（TECR 22/39）** | A03/A04/A05 | P05 通过唯一 `A04.ToolGatewayContract` 实现 39/39 TECR + 12 项可证伪测试并经 A05 独立审计 |
| `IC01-HIST-02` | **`CANDIDATE`** | A04/A05 | P05 完成 ContextManager 6 组验证矩阵（字节缩减 `-92.62%` 不等同真实 LLM Token 缩减） |
| `IC01-GOV-01` | **`OPEN`** | 中央治理 | Windows NTFS 20/21（冻结夹具 `test_p04_gov_07`），WSL2 21/21；本轮未启动治理 R3 |
| `IC01-UP-01`（P03/P08） | **`BLOCKED`** | 上游 P03/P08 | 双上游 `PROJECT Ω` / `PROJECT Ω-H` 版本、接口与目标硬件性能仍 `UNKNOWN`（D012） |
| `IC01-UP-02`（Layer 2 / 18 题） | **`BLOCKED` / `NOT_RUN`** | 中央管理/A05 | Layer 2 外部真实模型无隔离凭证与付费授权；正式 18 题基准 `NOT_RUN`（D013） |
| `CW-05`–`CW-09` 人工/运行期项 | **`MANUAL_ACCEPTANCE_REQUIRED`** | 全窗口/中央验收 | 全部 5 项均须在 P05/P06/P08 运行态与人工复核中逐项闭环 |

- **不可变 ADR 全面保留**：`D001`–`D015` 完整有效；`D007`（单 Agent 优先，多 Agent 须在 P06 凭等成本净增益实测准入）；`D013`（`SRVR = 0%`、`TECR = 100%`、`FSR = 0%`、非幂等重复副作用 `= 0`、L2 单任务 `100k Tokens / USD 0.50 / 300s`）。

---

## 4. 限定范围技术收口与 P05 准入建议（仅供中央裁定）

1. **限定范围技术收口建议（非正式冻结）**：在中央独立离线复跑确认双模式 `9/9 PASS`、686 文件保护无损、30 候选 Blob 一致后，建议将本集成分支作为 **P04 静态候选设计受控集成基线** 合入 `main`，仅代表 P04 候选接口层面的限定范围技术收口，**不宣布 P04 正式完成或冻结**。
2. **P05 获批后可执行工作建议（待中央另行授权，本轮严禁启动）**：
   - 围绕单一 `src/` 单 Agent Runtime 基座落地 `A01`–`A05` 受控实现，优先闭环 `IC01-CF-05`–`IC01-CF-08`、`IC01-HIST-01`（A03 39/39 TECR）与 `IC01-HIST-02`（A04 6 组验证矩阵），并执行 `IC01-CF-02`/`CF-04` 运行期实证及 `CW-05`–`CW-08` 故障注入验收（仅限 Layer 1 确定性/可控隔离环境）。
3. **P05 阶段仍保持阻塞、禁止越界的工作**：
   - `PROJECT Ω` / `PROJECT Ω-H` 真实适配与 P08 硬件协同（`D012` / `IC01-UP-01` 阻塞，硬件指标 `UNKNOWN`）；
   - Layer 2 真实付费模型实验与正式 18 题 D013 评测（未获隔离凭证与明确付费授权前保持 `BLOCKED` / `NOT_RUN`）；
   - 多 Agent（`A08`）开发与准入（严守 `D007`，留待 P06 等成本净增益评估）；
   - 治理 R3（`IC01-GOV-01` 须经中央独立治理授权，不与 P05 混做）。

---

## 5. 中央独立验收与用户合入审批要求

- 本分支提交为 Draft PR 候选，须由中央（GPT）使用随交付包提供的独立离线 Git 对象包（`P04_IC02_CLOSE_R1.bundle`）与原始 V3.1 检查器完成离线独立复跑验收。
- 仅在中央独立验收通过并获得用户明确批准后，方可合入 `main` 并由中央另行更新正式 `STATE.md` 与研发进度；本窗口不自动合入 `main`，不提前改动 `STATE.md` 或 `18%` 进度。
