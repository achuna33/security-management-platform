# AI 审计现有流程总览

本文档总结当前 `AIAudit` 页面与后端 `ai-audit` 模块的实际运行流程，覆盖主聊天、RAG 知识库、Dify 同步、状态流转与数据落库。

## 1. 页面入口与上下文

- 前端页面：`frontend/src/pages/AIAudit.tsx`
- 后端主控制器：`backend/src/main/java/com/codeaudit/code_audit_backend/controller/AIAuditController.java`
- RAG 控制器：`backend/src/main/java/com/codeaudit/code_audit_backend/controller/RagKnowledgeBaseController.java`
- RAG 服务：`backend/src/main/java/com/codeaudit/code_audit_backend/audit/report/RagKnowledgeBaseService.java`

页面支持两种上下文进入方式：

1. 从外部携带 `systemInfo`（systemId/projectId/userId 等）进入；
2. 页面内手动选择系统与项目。

Dify **user** 统一为 `project-{projectId}`；**scene / conversation** 按能力隔离：

| 能力 | DB scene | conversation 粒度 |
|------|----------|-------------------|
| 主聊天 | `audit_chat` | 每项目一条 |
| 批量漏洞 AI 审计 | `defect_audit:{漏洞ID}` | 每漏洞一条（同漏洞补码迭代共用） |
| RAG 知识库构建 LLM | `rag_build` | 每项目一条（构建任务内多轮共用） |

## 2. 主聊天流程（系统级隔离 + 持久化）

## 2.1 前端发送

用户在聊天框发送消息后，前端通过 SSE 调用：

- `GET /api/ai-audit/chat`

携带参数：

- `message`
- `userId`
- `systemId`
- `projectId`
- `conversationId`（可选，前端已保存时透传）

## 2.2 后端会话解析

后端优先级（`AiChatSessionService`）：

1. 读取当前项目 + scene 的 DB 会话 `conversation_id`（主键：`projectId + scene`，`userId = project-{projectId}`）；
2. 仅当 DB 为空时接受前端首次透传的 `conversationId`；
3. 再兼容内存预热映射（重启后由 DB 回填）。

之后调用 `DifyStreamClient.sendStreamingMessage(...)` 发起流式请求，并把 `thinking/answer/fullAnswer/conversation_id` 持续通过 SSE 回传前端。

## 2.3 落库策略

当前已将主聊天做成作用域持久化：

- 会话表：`ai_chat_sessions`
- 消息表：`ai_chat_messages`

关键点：

- 同一作用域唯一键：`(user_id, system_id, project_id, scene)`
- 流完成时保存用户消息与助手消息；
- 若 Dify 报错，错误消息也按 assistant/error 形式落库；
- `conversation_id` 与 `last_message_at` 同步更新。

## 2.4 前端历史恢复与切换

切换系统/项目时，前端会调用：

- `GET /api/ai-audit/chat/history`

按作用域加载历史消息并恢复 `conversationId`。  
点击清空会调用：

- `DELETE /api/ai-audit/chat/history`

只清理当前作用域的会话与消息，不影响其他系统/项目。

## 2.5 批量漏洞 AI 审计（hit-defects）

- SSE：`GET /api/ai-audit/hit-defects`
- 后台任务：`POST /api/ai-audit/hit-defects/jobs` + 同上接口带 `jobId` 订阅进度
- 编排：`HitDefectAuditOrchestrator`（有界并发，默认 `ai.audit.dify-concurrency=4`）

常用参数：

- `projectId`（必填）
- `systemId`、`userId`（可选；Dify user 仍以 `project-{projectId}` 为准）
- `skipAudited`、`force`、`concurrency`

**已废弃参数 `conversationId`**

- 批量审计不再使用项目级单一 Dify 会话；每条漏洞在 `ai_chat_sessions.scene = defect_audit:{id}` 下自动创建/复用 conversation。
- 请求若仍传 `conversationId`，后端记录 WARN 并**忽略**（兼容旧客户端，无效果）。
- 主聊天 `GET /api/ai-audit/chat` 的 `conversationId` **仍然有效**，勿与 hit-defects 混用。
- `GET /api/ai-audit/chat/history?scene=defect_audit` 会合并所有 `defect_audit:*` 消息；返回的 `conversationId` 仅表示最近活跃的一条 session，不能用于续跑整批审计。

## 3. RAG 知识库流程（创建/重建/上传/续建）

## 3.1 前端入口

RAG 相关动作位于 `AIAudit` 左侧知识库模块：

- 创建：`/api/ai-audit/rag/create-stream`
- 重建：`/api/ai-audit/rag/rebuild-stream`
- 仅上传：`/api/ai-audit/rag/upload-stream`
- 断点续建：`/api/ai-audit/rag/resume-stream`

同时支持：

- 状态查询：`/api/ai-audit/rag/status`
- 历史查询：`/api/ai-audit/rag/history`
- 检查点查询/清理：`/api/ai-audit/rag/checkpoint`

## 3.2 创建前配置

点击“创建知识库”会先走两步：

1. `GET /api/ai-audit/rag/create-preview` 读取默认配置；
2. `POST /api/ai-audit/rag/create-config` 提交用户确认后的配置（索引模式、process_rule 等）。

后端将配置暂存为 `pendingCreateOverrides`，在真正 `create-stream` 时消费并生效。

## 3.3 核心执行链路

`RagKnowledgeBaseService.createKnowledgeBaseInternal(...)` 和 `rebuildKnowledgeBaseInternal(...)` 的主过程：

1. 构建/重建系统知识库 MD（支持多轮增强：语义轮次 / 读写态 / 传统迭代）；LLM 使用 `scene=rag_build` 会话（与漏洞审计隔离），轮次 prompt/摘要写入 `ai_chat_messages`；
2. 创建或复用 Dify Dataset；
3. 上传 MD 文档到 Dataset；
4. 保存 `DIFY_DATASET_ID_<projectId>` 和 `DIFY_DOC_ID_<projectId>`；
5. 回填章节状态元数据；
6. 触发 Dify 工作流同步（系统级隔离 app）；
7. 将同步结果通过 SSE 回传前端，并写入构建历史。

## 3.4 MD Ready 两阶段机制

为避免重复跑大模型，流程支持“先写盘后上传”分离：

- MD 写盘成功后设置 `mdReady`；
- 若后续上传失败，可跳过 LLM 轮次直接上传本地 MD；
- 上传成功后清除 `mdReady` 标记。

## 3.5 构建过程事件流

RAG SSE 过程会发出状态/进度类事件（如 `status/progress/section_prompt/section_token/section_done/file_manifest/file_request/file_supplied/done/error`），前端会：

- 在右侧主聊天流中展示关键阶段日志；
- 将 RAG 提示/响应按分类追加到对话区域；
- 对 workflow 同步成功/失败消息做实时显示。

## 4. Dify 交互要点

当前已实现的关键策略：

- 模型可配置（审计模型与RAG模型分离）；
- Dify 调用错误会记录后端日志，并以 assistant 消息返回前端；
- workflow 层面的失败事件会被解析并透传；
- 知识库上传成功后触发 DSL 同步与发布；
- 系统级隔离：一套系统对应独立 Dify app 与 API Key（避免并发串扰）。

## 5. 数据持久化现状

当前 AI 审计相关持久化主要包括：

1. 聊天会话与消息  
   - `ai_chat_sessions`
   - `ai_chat_messages`

2. RAG 构建全流程  
   - `rag_build_history`（running/success/failed/partial 全生命周期）
   - 包含过程日志、错误信息、workflow 同步结果、最终快照

3. 运行配置与关联ID  
   - `env_variables`（数据集 ID、文档 ID、模型配置、流程标记等）

## 6. 当前端到端时序（简版）

1. 用户选择系统/项目；
2. 前端加载该作用域聊天历史并恢复 conversationId；
3. 用户发消息，后端按作用域复用/创建会话后调用 Dify 流式对话；
4. 前端实时展示 thinking/answer；
5. 流结束后会话与消息入库；
6. 用户可发起 RAG 创建（先确认配置）；
7. 后端生成 MD -> 上传 Dify -> 同步 workflow -> SSE 回传状态；
8. RAG 结果与过程全量入库，前端可查询状态与历史。

## 7. 现状结论

当前 AI 审计流程已具备：

- 系统/项目级会话隔离；
- 聊天与构建过程持久化；
- Dify 流式交互与错误透传；
- RAG 两阶段构建上传与可恢复重试；
- workflow 同步状态可视化与历史追踪。
