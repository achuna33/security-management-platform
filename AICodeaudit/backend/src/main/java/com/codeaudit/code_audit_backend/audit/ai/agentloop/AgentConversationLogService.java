package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.List;

/**
 * PI Agent 对话日志服务——AgentGraphRunner 逐轮逐消息写入对话全文。
 * 数据面：role/content/toolCallId/toolName/promptTokens/completionTokens/model/durationMs。
 * 读取面：按缺陷/会话/项目查询完整对话时间线。
 */
@Slf4j
@Service
public class AgentConversationLogService {

    private final com.codeaudit.code_audit_backend.repository.AgentConversationLogRepository repository;

    /** v2：对话日志总开关（容量紧张时可关闭——零写入不阻塞审计）。 */
    @org.springframework.beans.factory.annotation.Value("${ai.audit.conversation-log-enabled:true}")
    private boolean enabled;

    /** v2：落库成功后的 SSE 通知（执行事件通道复用；可选注入）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private ExecutionEventBroadcaster broadcaster;

    public AgentConversationLogService(
            @Autowired(required = false)
            com.codeaudit.code_audit_backend.repository.AgentConversationLogRepository repository) {
        this.repository = repository;
    }

    /**
     * 记录一条消息（AgentGraphRunner 每轮调用）。
     * 逐条容错——日志失败不阻塞审计。
     */
    public void logMessage(Long projectId, Long defectId, String sessionId,
                           int turnNumber, AuditLlmMessage message, AuditLlmResult result) {
        logMessage(null, projectId, defectId, sessionId, turnNumber, message, result, null);
    }

    /**
     * v2：带审计运行 id 与逐消息耗时的记录。
     * 增量内容：thinking（result.fullThinking）、toolArgs（message.toolCalls 原文 JSON）、
     * 截断标记、落库成功后 SSE conversation 通知（轻量元数据，正文由前端增量拉取）。
     */
    public void logMessage(String runId, Long projectId, Long defectId, String sessionId,
                           int turnNumber, AuditLlmMessage message, AuditLlmResult result,
                           Long durationMs) {
        if (repository == null || message == null || !enabled) {
            return;
        }
        try {
            com.codeaudit.code_audit_backend.model.AgentConversationLogEntity entity =
                    new com.codeaudit.code_audit_backend.model.AgentConversationLogEntity();
            entity.setRunId(runId);
            entity.setProjectId(projectId);
            entity.setDefectId(defectId);
            entity.setSessionId(sessionId);
            entity.setTurnNumber(Integer.valueOf(turnNumber));
            entity.setRole(message.getRole());
            boolean contentTruncated = false;
            String content = truncate(message.getContent(), 60_000); // MEDIUMTEXT 上限
            if (content != null && message.getContent() != null && content.length() < message.getContent().length()) {
                contentTruncated = true;
            }
            entity.setContent(content);
            // tool 消息的元数据
            if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                entity.setToolCallId(message.getToolCallId());
                entity.setToolName(message.getName());
            }
            // assistant 消息：模型用量 + thinking + 工具调用参数 + 耗时
            if (AuditLlmMessage.ROLE_ASSISTANT.equals(message.getRole())) {
                if (result != null) {
                    entity.setPromptTokens(result.getPromptTokens());
                    entity.setCompletionTokens(result.getCompletionTokens());
                    entity.setModel(result.getModel());
                    String thinking = truncate(result.getFullThinking(), 60_000);
                    if (thinking != null && result.getFullThinking() != null
                            && thinking.length() < result.getFullThinking().length()) {
                        contentTruncated = true;
                    }
                    entity.setThinking(StringUtils.hasText(thinking) ? thinking : null);
                }
                if (message.hasToolCalls()) {
                    entity.setToolArgs(truncate(toolCallsJson(message), 16_000));
                }
                entity.setDurationMs(durationMs);
            }
            entity.setTruncated(contentTruncated);
            com.codeaudit.code_audit_backend.model.AgentConversationLogEntity saved =
                    repository.save(entity);
            notifyConversation(defectId, saved);
        } catch (Exception e) {
            log.warn("对话日志写入失败（不阻塞）turn={} role={}: {}",
                    turnNumber, message.getRole(), e.getMessage());
        }
    }

    /** SSE conversation 通知：只推元数据 + 2k 预览（正文由前端 afterId 增量拉取）。 */
    private void notifyConversation(Long defectId,
                                    com.codeaudit.code_audit_backend.model.AgentConversationLogEntity saved) {
        if (broadcaster == null || defectId == null) {
            return;
        }
        try {
            java.util.Map<String, Object> payload = new java.util.LinkedHashMap<String, Object>();
            payload.put("id", saved.getId());
            payload.put("runId", saved.getRunId());
            payload.put("turn", saved.getTurnNumber());
            payload.put("role", saved.getRole());
            payload.put("toolName", saved.getToolName());
            payload.put("thinking", StringUtils.hasText(saved.getThinking()));
            payload.put("tokensIn", saved.getPromptTokens());
            payload.put("tokensOut", saved.getCompletionTokens());
            String content = saved.getContent();
            payload.put("preview", content != null && content.length() > 2_000
                    ? content.substring(0, 2_000) : content);
            broadcaster.broadcast(defectId, "conversation", payload);
        } catch (Exception e) {
            // 通知失败不影响记录
        }
    }

    private static String toolCallsJson(AuditLlmMessage message) {
        com.alibaba.fastjson2.JSONArray array = new com.alibaba.fastjson2.JSONArray();
        if (message.getToolCalls() != null) {
            for (com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall call : message.getToolCalls()) {
                if (call == null) {
                    continue;
                }
                com.alibaba.fastjson2.JSONObject obj = new com.alibaba.fastjson2.JSONObject();
                obj.put("id", call.getId());
                obj.put("name", call.getName());
                obj.put("arguments", call.getArguments());
                array.add(obj);
            }
        }
        return array.toJSONString();
    }

    /** 按缺陷查完整对话。 */
    public List<com.codeaudit.code_audit_backend.model.AgentConversationLogEntity> findByDefect(Long defectId) {
        if (repository == null || defectId == null) {
            return java.util.Collections.emptyList();
        }
        return repository.findByDefectIdOrderByTurnNumberAscIdAsc(defectId);
    }

    /** 按会话查。 */
    public List<com.codeaudit.code_audit_backend.model.AgentConversationLogEntity> findBySession(String sessionId) {
        if (repository == null || !StringUtils.hasText(sessionId)) {
            return java.util.Collections.emptyList();
        }
        return repository.findBySessionIdOrderByTurnNumberAscIdAsc(sessionId);
    }

    /** v2：最新一条消息所在运行（无记录返回 null；run_id 为 null 表示 v1 存量）。 */
    public com.codeaudit.code_audit_backend.model.AgentConversationLogEntity findLatest(Long defectId) {
        if (repository == null || defectId == null) {
            return null;
        }
        return repository.findTopByDefectIdOrderByIdDesc(defectId);
    }

    /** v2：按运行查完整对话。 */
    public List<com.codeaudit.code_audit_backend.model.AgentConversationLogEntity> findByRun(Long defectId, String runId) {
        if (repository == null || defectId == null || !StringUtils.hasText(runId)) {
            return java.util.Collections.emptyList();
        }
        return repository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(defectId, runId);
    }

    /**
     * W3/TODO-168：断点续跑种子重建——取该缺陷最近一次运行（runId 非空）的完整对话，
     * 按 turn/id 顺序重建为 AuditLlmMessage 列表（assistant 的 toolArgs 反序列化回
     * toolCalls，保证 tool 消息不悬空）。无可用留痕返回空列表（调用方按无种子处理）。
     *
     * @param maxMessages 种子上限（防超长留痕把续跑首请求直接撑爆；尾部截断保留最近消息）
     */
    public List<AuditLlmMessage> rebuildSeedMessages(Long defectId, int maxMessages) {
        if (repository == null || defectId == null) {
            return java.util.Collections.emptyList();
        }
        com.codeaudit.code_audit_backend.model.AgentConversationLogEntity latest =
                repository.findTopByDefectIdOrderByIdDesc(defectId);
        if (latest == null || !StringUtils.hasText(latest.getRunId())) {
            return java.util.Collections.emptyList();
        }
        return rebuildSeedMessages(defectId, latest.getRunId(), maxMessages);
    }

    /**
     * 指定运行版：调用方已知 runId（如刚失败的 run）时直接按 runId 取——「最新一条消息所在 run」
     * 会与同缺陷的并发写入竞态，续跑必须以自己那次 run 的留痕为准。
     */
    public List<AuditLlmMessage> rebuildSeedMessages(Long defectId, String runId, int maxMessages) {
        if (repository == null || defectId == null || !StringUtils.hasText(runId)) {
            return java.util.Collections.emptyList();
        }
        List<com.codeaudit.code_audit_backend.model.AgentConversationLogEntity> run =
                findByRun(defectId, runId);
        if (run.isEmpty()) {
            return java.util.Collections.emptyList();
        }
        int limit = Math.max(1, maxMessages);
        int from = run.size() > limit ? run.size() - limit : 0;
        // 尾部截断不得从 tool 消息开头起（悬空）：前移到 user/system 边界
        while (from > 0 && !isUserOrSystem(run.get(from))) {
            from--;
        }
        List<AuditLlmMessage> seeds = new java.util.ArrayList<AuditLlmMessage>(run.size() - from);
        for (int i = from; i < run.size(); i++) {
            AuditLlmMessage rebuilt = toMessage(run.get(i));
            if (rebuilt != null) {
                seeds.add(rebuilt);
            }
        }
        return seeds;
    }

    private static boolean isUserOrSystem(com.codeaudit.code_audit_backend.model.AgentConversationLogEntity entity) {
        return AuditLlmMessage.ROLE_USER.equals(entity.getRole())
                || AuditLlmMessage.ROLE_SYSTEM.equals(entity.getRole());
    }

    /** 实体 → 消息重建（assistant 带 toolArgs 时反序列化 toolCalls）。 */
    static AuditLlmMessage toMessage(com.codeaudit.code_audit_backend.model.AgentConversationLogEntity entity) {
        if (entity == null || !StringUtils.hasText(entity.getRole())) {
            return null;
        }
        AuditLlmMessage message = new AuditLlmMessage();
        message.setRole(entity.getRole());
        message.setContent(entity.getContent());
        if (AuditLlmMessage.ROLE_TOOL.equals(entity.getRole())) {
            message.setToolCallId(entity.getToolCallId());
            message.setName(entity.getToolName());
            return message;
        }
        if (AuditLlmMessage.ROLE_ASSISTANT.equals(entity.getRole())
                && StringUtils.hasText(entity.getToolArgs())) {
            java.util.List<com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall> calls =
                    new java.util.ArrayList<com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall>();
            try {
                com.alibaba.fastjson2.JSONArray array =
                        com.alibaba.fastjson2.JSONArray.parseArray(entity.getToolArgs());
                if (array != null) {
                    for (int i = 0; i < array.size(); i++) {
                        com.alibaba.fastjson2.JSONObject obj = array.getJSONObject(i);
                        if (obj == null) {
                            continue;
                        }
                        com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall call =
                                new com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall();
                        call.setId(obj.getString("id"));
                        call.setName(obj.getString("name"));
                        call.setArguments(obj.getString("arguments"));
                        calls.add(call);
                    }
                }
            } catch (Exception ignored) {
                // 坏 toolArgs：按无工具调用的 assistant 消息降级
            }
            if (!calls.isEmpty()) {
                message.setToolCalls(calls);
            }
        }
        return message;
    }

    /** v2：运行内增量（id > afterId）。 */
    public List<com.codeaudit.code_audit_backend.model.AgentConversationLogEntity> findByRunAfterId(
            Long defectId, String runId, Long afterId) {
        if (repository == null || defectId == null || !StringUtils.hasText(runId) || afterId == null) {
            return java.util.Collections.emptyList();
        }
        return repository.findByDefectIdAndRunIdAndIdGreaterThanOrderByTurnNumberAscIdAsc(defectId, runId, afterId);
    }

    /** v2：该缺陷全部对话运行元数据聚合（时间倒序）。 */
    public java.util.List<Object[]> aggregateRuns(Long defectId) {
        if (repository == null || defectId == null) {
            return java.util.Collections.emptyList();
        }
        return repository.aggregateRunsByDefect(defectId);
    }

    /** 项目级最近对话。 */
    public List<com.codeaudit.code_audit_backend.model.AgentConversationLogEntity> findRecentByProject(Long projectId) {
        if (repository == null || projectId == null) {
            return java.util.Collections.emptyList();
        }
        return repository.findTop50ByProjectIdOrderByCreatedAtDesc(projectId);
    }

    /** 会话统计：总轮次/总消息/总token。 */
    public java.util.Map<String, Object> summarize(Long defectId) {
        java.util.Map<String, Object> summary = new java.util.LinkedHashMap<String, Object>();
        List<com.codeaudit.code_audit_backend.model.AgentConversationLogEntity> logs = findByDefect(defectId);
        int turns = 0;
        int messages = 0;
        long tokensIn = 0;
        long tokensOut = 0;
        long durationMs = 0;
        int lastTurn = 0;
        int toolCalls = 0;
        for (com.codeaudit.code_audit_backend.model.AgentConversationLogEntity log : logs) {
            messages++;
            if (log.getTurnNumber() != null && log.getTurnNumber() > lastTurn) {
                lastTurn = log.getTurnNumber();
                turns++;
            }
            if (log.getPromptTokens() != null) {
                tokensIn += log.getPromptTokens();
            }
            if (log.getCompletionTokens() != null) {
                tokensOut += log.getCompletionTokens();
            }
            if (log.getDurationMs() != null) {
                durationMs += log.getDurationMs();
            }
            if (AuditLlmMessage.ROLE_TOOL.equals(log.getRole())) {
                toolCalls++;
            }
        }
        summary.put("totalTurns", Integer.valueOf(turns));
        summary.put("totalMessages", Integer.valueOf(messages));
        summary.put("toolCalls", Integer.valueOf(toolCalls));
        summary.put("tokensIn", Long.valueOf(tokensIn));
        summary.put("tokensOut", Long.valueOf(tokensOut));
        summary.put("durationMs", Long.valueOf(durationMs));
        return summary;
    }

    private static String truncate(String text, int max) {
        if (text == null || text.length() <= max) {
            return text;
        }
        return text.substring(0, max) + "\n…(已截断)";
    }
}
