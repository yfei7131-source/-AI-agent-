# 系统架构 V0.1（候选设计）

## 原则
产品运行时与底层智能机制解耦；Ω 适配器仅在确认上游能力后定义真实接口。使用成熟模型进行对照与临时开发，不以提示词套壳替代自主智能架构研究。

## 模块边界
```mermaid
flowchart TD
 U[用户/API] --> I[交互与任务入口]
 I --> R[Agent Runtime / 状态机]
 R --> P[规划与决策]
 P --> M[Model Adapter]
 M --> O[PROJECT Ω 适配候选]
 M --> B[现有模型对照适配器]
 R --> T[工具网关与权限]
 T --> E[隔离执行环境]
 E --> V[结果验证器]
 V --> R
 R <--> S[任务状态与记忆]
 R --> L[审计与可观测性]
```

## 核心契约（概念，非已实现 API）
- Task：task_id、goal、constraints、allowed_tools、budget、acceptance_criteria、status。
- ModelAdapter：输入任务上下文与可用工具描述；输出结构化决策或明确的不支持/失败。Ω 真实契约须由 P03 基于上游证据细化。
- ToolGateway：校验工具输入、权限、风险和授权；返回真实结果、错误、side_effect_id。
- StateStore：持久化任务、步骤、版本及检查点，敏感信息最小化保存。
- Evaluator：基于可观察证据返回 PASS / FAIL / UNKNOWN，不能仅依赖执行模型自述。

## 运行时状态机
RECEIVED → PLANNING → EXECUTING → VERIFYING → SUCCEEDED。
失败时根据条件转 RECOVERING（有界重试）、WAITING_APPROVAL、FAILED 或 CANCELLED。预算、超时、最大步数和用户取消均须可终止任务。恢复前检查已产生的副作用；不可盲目重试非幂等操作。

## 上游适配门禁
记录 PROJECT Ω 仓库 commit、实验配置、可运行接口、真实能力矩阵、限制及许可证。只有可复现测量支持的能力才进入产品；暂不可用的能力标为 BLOCKED。对照适配器和 Ω 适配器须使用同等任务与指标，差异及限制如实记录。不得预设 Ω 性能优势。

## 安全与实现边界
工具访问最小权限；沙箱隔离文件、网络与执行权限；高风险操作需用户授权；外部工具结果按不可信数据处理；密钥不得入库。研发语言、框架、数据库、部署方案和具体接口未选定，P02–P04 评估后记录 ADR。
