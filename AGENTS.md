# 项目级说明（AI 助手必读）

## Dify 已彻底移除（2026-10 起为既成事实，勿再引用）

本项目（安全综合管理平台 / AICodeaudit）**已完全下线 Dify**。设计新功能或讨论架构时，不要查找、配置或建议任何 Dify 方案：

- **运行时**：批量审计、聊天、报告全部走自建 Agent 体系——`NativeAgentRuntime`（深内循环图）+ `HitDefectAuditOrchestrator`（外循环：候选筛选、并发、上下文策略、落库守门）。LLM 调用走 `AuditLlmClient`（OpenAI 兼容 / DashScope / Anthropic），补码只走进程内 `supplement_methods`（`SupplementMethodService`），HTTP 补码口已删除。
- **安装/Compose**：已物理去除 Dify 栈，`needs_dify()` 恒为假；禁止再 include 官方 dify compose。
- **RAG**：Dify Dataset 已下线，RAG 已改为本地索引实现（`/api/ai-audit/rag/local/*`，项目配置页构建）。
- **命名残留已清理**：`difyCalls`→`llmCalls`、`/test-dify`→`/test-agent`、`supplementInDify`→`supplementInProcess`；`config/dify-dsl/` 目录与 Dify compose 文件均已删除。
- **历史归档仅作参考**：`docs/dify整改/`（含《Dify工作流架构图.md》《Dify审计流程问题分析与整改方案.md》）描述的是**拆除前**的旧架构，不代表现状；仅在需要了解"原 Dify 图等价能力对齐"时查阅。

拆除与自建方案的权威文档：`docs/自建Agent体系设计开发方案.md`（已落地）。

## 当前方向

新的 Agent 化演进（如多 Agent 体系：调度智能体 + 领域智能体）基于自建 Native Agent 运行时继续构建，与 Dify 无关。

## Agent 提示词开发约束

在优化 Agent（提示词）开发过程中，**不得将漏洞提示性用语写入提示词**：

- 禁止在提示词中出现暗示、引导模型得出"存在某漏洞/缺陷"结论的表述（如"此处疑似存在 SQL 注入""请重点确认该注入点""预期会发现 XX 漏洞"等）。
- 提示词只描述审计任务、方法与输出格式，漏洞判断必须由模型基于代码证据独立得出；任何预置结论性/倾向性用语都会诱导迎合性输出和误报。
- 该约束适用于自建 Agent 体系的全部提示词（NativeAgentRuntime、HitDefectAuditOrchestrator、各领域智能体及后续新增 Agent）。
