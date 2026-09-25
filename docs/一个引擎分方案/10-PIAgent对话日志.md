# 10 - PI Agent 对话日志记录与显示

> 状态：设计完成，实施中
> 前置：S9（TODO-077 Agent 运行时统一）、执行黑板对接（7d45d9d）
> 版本：v2 设计（v1 已上线：64a6617 基础时间线，本文档为其增强设计）

## 1. 背景与现状

### 1.1 v1 已有能力（64a6617）

| 层 | 现状 |
|---|---|
| 记录 | `AgentConversationLogService.logMessage`——AgentGraphRunner 逐轮逐消息写 `agent_conversation_log` 表（role/content/toolCallId/toolName/promptTokens/completionTokens/model） |
| 读取 | `GET /api/ai-audit/defects/{id}/conversation`（全量+summary）、`GET /projects/{id}/conversation/recent`（200 字预览） |
| 显示 | `ConversationLog.tsx`——审计抽屉内四角色分色时间线，默认折叠，token/模型标注 |

### 1.2 实测发现的缺口（2026-09-25 PI 真实审计验证）

| # | 缺口 | 影响 |
|---|---|---|
| G1 | **无审计运行分组**：重审后新旧对话按 turn 交错混排（turn 从 1 重新计数） | 时间线失真，无法区分"这次审"与"上次审" |
| G2 | durationMs 恒 null（记录侧从未赋值） | summary 耗时恒 0，逐消息无耗时 |
| G3 | thinking（推理链）未记录 | 看不到模型怎么想的，只有结论 |
| G4 | 工具调用参数（arguments）未记录 | 只见工具返回，不知模型要了什么 |
| G5 | 审计进行中不刷新（one-shot fetch） | 对话只能事后看，不能实时观察 Agent 逐轮决策 |
| G6 | 截断无标记：content 超 60k 截断但不落 truncated 字段 | 用户不知道看到的是残文 |
| G7 | NATIVE 路径零记录 | 默认 runtime=NATIVE 时整表为空（已知约束，需文档化） |
| G8 | 无分页/增量：全量拉取 | 长对话（多轮×大 prompt）响应大 |

## 2. 目标

1. **一次审计一次完整回放**：每次审计形成一个"对话运行"（run），可独立查看、可对比历史
2. **内容完整**：轮次、角色、思考链、工具调用参数与返回、逐消息 token/耗时、截断标记
3. **实时**：审计进行中对话逐条可见（与执行黑板同一实时通道），审计后可回放
4. **不侵入**：记录失败不阻塞审计；NATIVE 路径行为不变（零记录，文档明示）

## 3. 数据模型（agent_conversation_log 增列）

```sql
-- ddl-auto=update 自动加列，无需迁移脚本
ALTER TABLE agent_conversation_log
  ADD COLUMN run_id   VARCHAR(128) NULL,   -- G1：审计运行 id，与 agent_execution_events.run_id 同源
  ADD COLUMN thinking MEDIUMTEXT   NULL,   -- G3：assistant 推理链
  ADD COLUMN tool_args TEXT        NULL,   -- G4：assistant 工具调用参数（JSON）
  ADD COLUMN truncated BOOLEAN NOT NULL DEFAULT FALSE,  -- G6
  ADD INDEX idx_conv_run (run_id, id);
```

- **run_id 生成**：由 `AuditExecutionEventRecorder.start()` 统一生成（`defect-audit-{defectId}-{ts}`），
  同一 run 的执行事件与对话消息共用 run_id（黑板↔对话联动定位键：runId + turn）。
- **duration_ms 赋值**（G2）：AgentGraphRunner 逐 assistant 消息耗时（引擎返回则记，缺省 null 不猜）。
- **tool_args**（G4）：assistant 发起 function call 时存 `toolCalls[].arguments` 原文 JSON；
  与 tool 角色消息经 `tool_call_id` 配对。

## 4. 记录侧设计

```java
// AgentGraphRunner：MessageListener v2 签名（向后兼容——默认实现委托旧签名，存量实现零改动）
public interface MessageListener {
    void onMessage(int turn, AuditLlmMessage message, AuditLlmResult result);   // v1 保留
    default void onMessage(String runId, int turn, AuditLlmMessage message,
                           AuditLlmResult result, Long durationMs) {           // v2
        onMessage(turn, message, result);
    }
}
```

- `NativeAgentRuntime.runViaAgentGraph`：AuditExecutionEventRecorder 的 runId 与 MessageListener
  装配为同一运行（事件/对话两路共用）
- `AgentConversationLogService.logMessage` 增参：runId、durationMs；写入 thinking/toolArgs/truncated
- **开关**：`ai.audit.conversation-log-enabled`（默认 true）——关闭后零写入（极端容量场景）
- **截断策略**：content/thinking 各 60k（MEDIUMTEXT 安全线），超限截断 + truncated=true

## 5. 读取与实时通道

### 5.1 REST（快照 + 增量）

```
GET /api/ai-audit/defects/{defectId}/conversation
    ?runId={指定|缺省最新}   -- G1：按运行过滤；缺省返回最新 run
    &afterId={id}            -- G8：增量游标（返回 id > afterId 的消息）
响应：{ runId, runs:[{runId, turns, tokensIn, tokensOut, messages}], messages:[...], summary:{...} }
```

- `runs[]`：该缺陷历史全部对话运行元数据（UI 切换/对比），按时间倒序
- run 内 turn 单调递增——增量按 id 游标天然有序

### 5.2 SSE 实时（复用执行事件通道，G5）

`GET /api/ai-audit/defects/{defectId}/execution/stream` 新增事件：

```
event: conversation
data: {"runId":"...","id":123,"turn":2,"role":"assistant","preview":"前 2,000 字…",
       "thinking":true,"tokensIn":13212,"tokensOut":5045}
```

- 只推**元数据 + 2k 预览**（全文可能 60k 不入帧）；前端收到后调增量 REST 拉正文——**通知拉取**模式
- 广播点：`logMessage` 落库成功后经 `ExecutionEventBroadcaster.broadcast(defectId, "conversation", 轻量载荷)`

## 6. 前端显示设计（ConversationLog v2）

### 6.1 信息架构

```
审计抽屉
 ├─ 📋 执行过程黑板（已有）
 └─ 💬 Agent 对话日志
     ├─ 运行切换条：[本次审计 ▾]（下拉列历史运行）              ← G1
     ├─ 汇总条：N 轮 · M 条 · 🔧K 次 · 📊tok · ⏱耗时            ← G2
     └─ 消息流（轮次分组卡片）
         └─ 轮 N ┐
             ├─ 🧠 thinking（灰色斜体，默认折叠）                ← G3
             ├─ 🤖 assistant / 工具调用
             │    ├─ 调用参数（tool_args 等宽折叠块）            ← G4
             │    └─ ↳ 返回（tool 角色，tool_call_id 配对缩进）   ← 配对
             ├─ 👤 user（prompt，折叠）
             └─ 逐条：tok · 耗时 · 模型 · 截断标记 ⚠              ← G2/G6
```

### 6.2 交互

- **实时**：auditState=auditing 时自动展开 + SSE conversation 通知触发 afterId 增量拉取追加 + 淡入；结束停拉
- **回放**：审计后折叠；展开拉最新 run；历史运行从切换条加载
- **截断标记**：truncated=true 尾部"⚠ 内容超限已截断（60k）"
- **黑白联动（预留）**：点击黑板某轮 → 滚动定位对话对应轮次（runId + turn 定位键）

### 6.3 组件改动清单

| 文件 | 改动 |
|---|---|
| `ConversationLog.tsx` | 重构：运行切换、轮次分组卡片、thinking/tool_args 折叠、配对缩进、实时追加 |
| `useExecutionStream.ts` | 监听名单加 `conversation`，回调透传 |
| `VulnerabilityAiAuditDrawer.tsx` | auditing 时传 live 模式 |
| `utils/api.ts` | conversation 端点 runId/afterId 封装 |

## 7. 约束与容量

- **NATIVE 不记录**（G7）：默认 runtime=NATIVE 时表空属预期；空态文案明示"需启用 PI 运行时"
- **容量**：单缺陷多 run 全保留；表膨胀（>50 万行）后续按"保留最近 N run/缺陷"清理（本期不做，挂 TODO）
- **性能**：增量游标走 (defect_id, id) 索引；SSE 单帧 <3k
- **安全**：content 含源码片段，接口鉴权跟随现有 /conversation 端点

## 8. 验收标准

1. 重审同一缺陷两次 → 时间线按 run 分组不混排，切换条可切换
2. PI 审计进行中 → 对话区实时逐条追加（≤2s 延迟）
3. 含工具调用的审计 → thinking/调用参数/返回三段齐全且配对；逐 assistant 消息有 token 与耗时
4. content 超 60k → 截断且 UI 显示标记
5. `ai.audit.conversation-log-enabled=false` → 零写入，审计正常
6. 记录异常 → 审计不受影响（既有容错不变）
7. v1 兼容：不带参数查询返回最新 run（旧消费方行为不变）

## 9. 实施拆分（PR）

| PR | 内容 | 规模 |
|---|---|---|
| A | 数据模型增列 + MessageListener v2 + 记录侧（runId/thinking/toolArgs/durationMs/truncated）+ 单测 | 后端小 |
| B | 读取面 runId/afterId/runs[] + SSE conversation 通知 + 单测 | 后端小 |
| C | 前端 ConversationLog v2 + 抽屉接线 + 浏览器验证 | 前端中 |

依赖：A → B → C；与执行黑板（7d45d9d）共用 Broadcaster 与 runId 体系，无新表。
