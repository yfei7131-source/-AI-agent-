# PROJECT Ω-Agent（暂定名）

基于 PROJECT Ω 自主 AI 新架构与 PROJECT Ω-H 新型算力硬件的智能体产品研发仓库（-AI-agent-）。

## 项目目标
构建可感知任务环境、自主规划、受控调用工具、持续执行、验证结果和管理记忆的通用智能体。最终核心智能引擎以 PROJECT Ω 经验证的架构能力为基础，目标计算平台为 PROJECT Ω-H 新型算力硬件；不得将尚未验证的科研能力宣称为已实现功能。

## 项目边界
- [PROJECT Ω / Ω-H](https://github.com/yfei7131-source/-)：底层 AI 架构与计算硬件研究；本仓库负责 Agent 应用与运行时。
- 优先采用可替换的模型接口。现有模型仅作为开发和对照基线，不是最终自主核心架构的替代结论。
- 当前为项目初始化，产品范围、技术栈、模型适配接口及预算未冻结。不得擅自更改上游仓库。

## 研发分工（2026-12-04 用户确认）
- Google Antigravity：主力研发执行平台，负责研究、工程设计、编码、实验及修复；具体底层模型按实际能力选择。
- Gemini（独立审核窗口）：所有拟下发的研发提示词必须先交 Gemini 审核，再由 Antigravity 执行；研发成果技术审核及验收由 Gemini 负责，重大决策由用户批准。
- GPT：仅负责研发进度汇总、状态与 GitHub 同步、远程提交核查；不承担技术审核、任务设计或提示词优化，不代替 Gemini 判定 PASS。
- 上游 Ω 与 Ω-H 均须基于真实版本与能力证据进行联合适配。现有模型、CPU/GPU 或模拟器只作为开发与对照环境，不替代最终目标硬件的实测验收。

## 研发入口
- [ROADMAP.md](ROADMAP.md)：阶段、交付物、准入与退出标准
- [STATE.md](STATE.md)：当前工程状态与下一步
- [PRD.md](PRD.md)：产品需求草案
- [ARCHITECTURE.md](ARCHITECTURE.md)：候选架构及接口边界
- [DECISIONS.md](DECISIONS.md)：决策记录
- [AGENTS.md](AGENTS.md)：执行、审核及证据规则

目录：docs/（工程文档）、research/（研究）、src/（代码）、experiments/（可复现实验）、benchmarks/（独立评测）、tests/（工程测试）。

状态：P00-01 初始化；NOT FROZEN / NOT RELEASED。当前无可运行 Agent，不承诺功能或性能。
