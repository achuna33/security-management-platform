# AI 审计当前代码 Bug 检查（2026-04-22）

本次检查聚焦主聊天隔离与会话持久化链路：

- `backend/src/main/java/com/codeaudit/code_audit_backend/controller/AIAuditController.java`
- `backend/src/main/java/com/codeaudit/code_audit_backend/repository/AiChatSessionRepository.java`
- `backend/src/main/resources/schema.sql`
- `frontend/src/pages/AIAudit.tsx`

---

## 1) [高] 客户端 `conversationId` 优先级过高，可能破坏系统隔离

## 现象

在 `/api/ai-audit/chat` 中，会话解析顺序为：

1. 请求参数 `conversationId`
2. DB 作用域会话 `conversation_id`
3. 内存会话

这意味着：只要前端带了一个旧的 `conversationId`（例如来自另一个系统/项目），后端会优先使用它，绕过当前作用域会话，导致跨系统串话风险。

## 位置

- `AIAuditController.chat(...)` 中 `resolvedConversationId` 赋值逻辑。

## 建议修复

- 在有 `systemId/projectId` 时，优先使用当前作用域 DB 会话；
- 对请求传入的 `conversationId` 做“同作用域一致性校验”，不一致则忽略；
- 仅在“首次会话且 DB 无 conversation_id”时考虑前端透传。

---

## 2) [高] 会话唯一键包含可空列，`NULL` 场景可能产生重复会话

## 现象

`ai_chat_sessions` 使用唯一键：

- `(user_id, system_id, project_id, scene)`

但 `system_id/project_id` 允许 `NULL`。在 MySQL 中，唯一索引对 `NULL` 不视为相等，可插入多条 `(user_id, NULL, NULL, scene)`，导致同一用户同场景出现多条“活跃会话”。

随后 `findActiveByScope(...)` 返回 `Optional`，若匹配出多条，运行期可能抛 `IncorrectResultSizeDataAccessException`。

## 位置

- `schema.sql`：`ai_chat_sessions` 表定义（`system_id/project_id` 可空 + 唯一键）
- `AiChatSessionRepository.findActiveByScope(...)`：假设唯一结果

## 建议修复

- 方案 A（推荐）：将 `system_id/project_id` 设为非空并在前端保证发送；
- 方案 B：新增 `scope_key`（如 `userId:systemId:projectId:scene`，空值标准化为固定占位）并对其做唯一索引；
- 同时给 `findActiveByScope` 增加排序 + `LIMIT 1` 兜底，避免异常中断请求。

---

## 3) [中] 前端历史加载存在竞态，可能覆盖用户刚发送的新消息

## 现象

`AIAudit.tsx` 在 `useEffect` 中异步调用 `loadChatHistory()`，请求返回后无“请求版本号/取消标记”判断，直接 `setMessages(...)`。

当用户切换系统后很快发送消息，若历史请求晚到，会把刚追加的本地消息覆盖为旧历史，表现为“消息闪回/丢失”。

## 位置

- `AIAudit.tsx`：`useEffect(() => loadChatHistory(), [userId, resolvedSystemId, resolvedProjectId])`

## 建议修复

- 给历史加载增加 `requestId` 或 `AbortController`；
- 仅当响应属于最新请求时再写入状态；
- 或在 `isSending=true` 时避免覆盖 `messages`，改为只更新 `conversationId`。

---

## 结论

当前主链路可运行，但存在 2 个高优先级风险（会话隔离与会话唯一性），建议优先修复后再继续扩展“系统级会话”能力；否则在多系统切换、并发或异常重试场景下会出现串话与历史异常。
