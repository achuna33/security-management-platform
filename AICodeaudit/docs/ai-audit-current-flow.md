# AI 审计现有流程总览

本文档总结当前 `AIAudit` 页面与后端 `ai-audit` 模块的实际运行流程，覆盖主聊天、RAG 本地索引、模型调用、状态流转与数据落库。

## 1. 页面入口与上下文

- 前端页面：`frontend/src/pages/AIAudit.tsx`（AI 审计 / 对话）；RAG 知识库管理在 `frontend/src/pages/ProjectConfig.tsx`「系统知识库」区块
- 后端主控制器：`backend/src/main/java/com/codeaudit/code_audit_backend/controller/AIAuditController.java`
- AI 运行时：`NativeAgentRuntime` + `SkillEngineInvoker`（直连模型供应商 HTTP）
- 会话服务：`AiChatSessionService`（`backend-scan-orch/.../audit/ai/AiChatSessionService.java`）
- RAG：`LocalRagIndexService`（构建）、`LocalKeywordRagRetriever`（检索）、`LocalRagIndexStore`（落盘）

页面支持两种上下文进入方式：

1. 从外部携带 `systemInfo`（systemId/projectId/userId 等）进入；
2. 页面内手动选择系统与项目。

会话 `user_id` 统一为 `project-{projectId}`（无项目时为 `user-{id}` / 登录名 / `anonymous`）；**scene / session** 按能力隔离：

| 能力 | DB scene | 会话粒度 |
|------|----------|----------|
| 主聊天 | `audit_chat` | 一项目多会话，`sessionId` 精确路由 |
| 批量漏洞 AI 审计 | `defect_audit:{漏洞ID}` | 每漏洞一条（同漏洞补码迭代共用） |
| 单漏洞调用链路径审计 | `defect_audit:{漏洞ID}:p:{路径哈希}` | 每路径一条 |

新建会话统一写 `ai_chat_sessions.provider = 'native'`；历史行（`provider` 为旧值）随迁移保留，仅作数据追溯。

## 2. 主聊天流程（项目级隔离 + 多会话持久化）

### 2.1 前端发送

用户在聊天框发送消息后，前端通过 SSE 调用：

- `GET /api/ai-audit/chat`

携带参数：

- `message`
- `userId`、`systemId`、`projectId`
- `sessionId`（当前会话，精确路由；缺省回退项目下最近 active 会话）
- `newSession=true`（「新建会话」首条消息强制新建）
- `conversationId`（可选，仅当 DB 会话尚无 conversation_id 时作首次兜底）

### 2.2 后端会话解析

`AiChatSessionService.resolveChatSession(sessionId, newSession, ...)` 的优先级：

1. `newSession=true` 或 `sessionId` 无命中时新建 `ai_chat_sessions` 行（`scene=audit_chat`）；
2. 命中 `sessionId` 时直接复用该行；缺省时按项目 + scene 取最近活跃会话；
3. `conversation_id` 以 DB 会话字段为权威，为空时才采纳前端首次透传值；
4. 同一作用域出现多条 active 会话时仅保留一条，其余置 `archived`。

同一 `requestId` 的重复提交会被幂等拦截。

### 2.3 模型调用（自建 NativeAgent）

后端把本轮交给 `NativeAgentRuntime`（scene=`CHAT`）：

- **chat Agent 工具循环**（`ai.audit.chat-agent-loop`，默认开）：经 `AgentGraphRunner` 多轮 function calling，模型可调用 `rag_search`、`get_project_context`、`list_findings`、`get_current_model`；`projectId` 由服务端权威注入，模型参数不可伪造跨项目检索；
- **开关关闭时**走单发路径：`enrichWithRag` 预取知识库片段拼入 prompt，再由 `SkillEngineInvoker` 调模型；
- `thinking / answer / conversation_id / session_id` 持续通过 SSE 回传，工具起止与轮次事件以 `tool` 事件外抛；
- 模型失败经 `LlmErrorClassifier.humanize` 归一为可读错误；CHAT 场景有会话级 token 预算，超限提示新建会话；
- 客户端断连时按 `requestId` 取消本轮 Agent 循环，已流出内容照常落库。

### 2.4 落库策略

- 会话表：`ai_chat_sessions`；消息表：`ai_chat_messages`
- 用户消息在发起 Agent 请求前即入库（防断连丢失）
- 流结束时保存助手消息（含 thinking、模型快照、上下文元数据）；模型/网络错误也以 assistant/error 形式落库
- `conversation_id`、`last_message_at` 同步更新

### 2.5 前端历史恢复与切换

- `GET /api/ai-audit/chat/history?scene=audit_chat&sessionId=...` 按会话加载历史消息
- 会话列表：`GET /api/ai-audit/projects/{projectId}/chat-sessions`
- 重命名 / 删除单个会话：`PATCH` / `DELETE /api/ai-audit/chat-sessions/{sessionId}`
- 清空当前作用域：`DELETE /api/ai-audit/chat/history`

### 2.6 批量漏洞 AI 审计（hit-defects）

- SSE：`GET /api/ai-audit/hit-defects`
- 后台任务：`POST /api/ai-audit/hit-defects/jobs`、`GET /api/ai-audit/hit-defects/jobs/{jobId}`、`POST /api/ai-audit/hit-defects/jobs/{jobId}/cancel`
- 编排：`HitDefectAuditOrchestrator`（有界并发，`ai.audit.llm-concurrency` 默认 4；单次模型超时 `ai.audit.llm-timeout-seconds`，配置缺省时代码兜底 180s、随包配置默认 600s；旧 `dify-*` 键仍兼容读取）

常用参数：

- `projectId`（必填）
- `systemId`、`userId`（可选；会话 `user_id` 仍以 `project-{projectId}` 为准）
- `skipAudited`、`force`、`concurrency`、`defectIds`

**已废弃参数 `conversationId`**

- 批量审计不再使用项目级单一 conversation；每条漏洞在 `ai_chat_sessions.scene = defect_audit:{id}` 下自动创建/复用会话。
- 请求若仍传 `conversationId`，后端记录 WARN 并**忽略**（兼容旧客户端，无效果）。
- 主聊天 `GET /api/ai-audit/chat` 的 `conversationId` 仅作首次兜底（见 2.2），勿与 hit-defects 混用。
- `GET /api/ai-audit/chat/history?scene=defect_audit` 会合并所有 `defect_audit:*` 消息；返回的 `conversationId` 仅表示最近活跃的一条 session。

## 3. RAG 知识库流程（本地索引）

### 3.1 前端入口

RAG 管理已收敛到**项目配置页「系统知识库」**区块（`RagKnowledgeBaseSection.tsx`）：

- 状态：`GET /api/ai-audit/rag/local/status?projectId=`
- 构建 / 重建：`POST /api/ai-audit/rag/local/build?projectId=`
- 删除：`DELETE /api/ai-audit/rag/local?projectId=`

构建为异步任务，前端轮询 status 展示 `buildStage` / `buildPercentage`。旧 AI 审计侧栏入口与 `rag/create|rebuild|upload|resume-stream` 等流式端点已随旧架构下线。

### 3.2 核心执行链路（`LocalRagIndexService.build`）

1. 扫描项目源码包（`project_configs.file_uuid` 指向的 ZIP/目录）与已生成的 `kb/kb-{projectId}.md`，按路径黑名单过滤、单文件 ≤200KB；
2. 本地分块：800 字符 / 80 重叠，单项目上限 5000 块；
3. embedding：按项目级覆盖 →「RAG 嵌入模型」绑定解析 OpenAI 兼容 `/embeddings`，不可用或不支持的协议回退哈希向量；结果记录 `embeddingSource` / `embeddingModel`（查询侧沿用索引记录的模型，保证同空间）；
4. 写入 `{uploadPath}/rag/{projectId}/index.json`，记录 `fileCount` / `chunkCount` / `updatedAt`。

全程纯本地，无 LLM 轮次、无外部向量库、无工作流 / DSL 同步。

### 3.3 检索消费

`LocalKeywordRagRetriever` 读取本地索引，按分词重叠 + 向量相似度排序返回 `RagHit`：

- **AI 对话**：作为 `rag_search` 工具由模型自主调用；
- **调用链审计**：审计前预取少量片段拼入 prompt 作为背景，并明确「知识库仅作背景、结论必须以调用链为准」。

## 4. 模型与错误处理要点

- 模型配置统一在后台 **设置 → 模型与密钥**（AI 审计分组，`settings?tab=ai-providers`）：录入 Provider / Endpoint / API Key，再按用途（代码审计 / 交互对话 / RAG 生成 / RAG 嵌入）绑定条目；旧「AI 模型配置」页已收敛为迁移说明。
- 审计与对话均由自建 Agent 直连模型供应商 HTTP，无独立模型中间层；旧应用 / API Key 配置已随拆除退役。
- 模型调用错误由 `LlmErrorClassifier` 归类为可读消息，写入后端日志并以 assistant 消息返回前端，同时落库。
- 并发与超时：`ai.audit.llm-concurrency`、`ai.audit.llm-timeout-seconds`（旧 `dify-*` 键兼容读取）。
- 按需补码只走**进程内** `supplement_methods` 工具（NativeAgent 工具调用），不经过 HTTP 回调；历史 HTTP 补码口 `POST /api/ai-audit/supplement-methods` **已下线（端点已删除）**。

## 5. 数据持久化现状

当前 AI 审计相关持久化主要包括：

1. 聊天会话与消息
   - `ai_chat_sessions`（scene / provider / conversation_id / title）
   - `ai_chat_messages`（role / content / thinking / 模型快照 / 上下文元数据）

2. RAG 本地索引
   - 索引文件：`{uploadPath}/rag/{projectId}/index.json`（chunk + 向量 + 元数据）
   - `rag_kb_create_config`：检索参数（`process_rule_json`）

3. 历史遗留（只读，新流程不再写入）
   - `rag_build_history` / `rag_build_checkpoints`（旧构建过程记录，供追溯）
   - `env_variables` 中的旧数据集 / 文档 / 工作流字段

## 6. 当前端到端时序（简版）

1. 用户选择系统 / 项目；
2. 前端加载该作用域的会话列表与当前会话历史；
3. 用户发消息，后端解析 / 创建会话后交 `NativeAgentRuntime`（chat 工具循环或单发）直连模型；
4. 前端实时展示 thinking / answer 与工具事件；
5. 流结束后会话与消息入库；
6. 用户可在项目配置页构建 / 重建本地 RAG 索引，前端轮询进度，索引落盘；
7. 批量 AI 审计时预取知识库背景 + 调用链上下文，逐漏洞写入审计结论与会话消息。

## 7. 现状结论

当前 AI 审计流程已具备：

- 系统 / 项目级会话隔离与多会话管理；
- 聊天与审计过程持久化、断连取消与部分内容落库；
- 自建 Agent 直连模型供应商，错误可读化与并发 / 超时可控；
- RAG 本地索引：手动构建、纯本地方块与同源 embedding、无外部依赖；
- 不再依赖外部工作流编排 / DSL / Dataset 中间层。
