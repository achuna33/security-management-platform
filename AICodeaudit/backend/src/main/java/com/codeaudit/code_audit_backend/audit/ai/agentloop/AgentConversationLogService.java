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
        if (repository == null || message == null) {
            return;
        }
        try {
            com.codeaudit.code_audit_backend.model.AgentConversationLogEntity entity =
                    new com.codeaudit.code_audit_backend.model.AgentConversationLogEntity();
            entity.setProjectId(projectId);
            entity.setDefectId(defectId);
            entity.setSessionId(sessionId);
            entity.setTurnNumber(Integer.valueOf(turnNumber));
            entity.setRole(message.getRole());
            entity.setContent(truncate(message.getContent(), 60_000)); // MEDIUMTEXT 上限
            // tool 消息的元数据
            if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                entity.setToolCallId(message.getToolCallId());
                entity.setToolName(message.getName());
            }
            // assistant 消息的模型用量
            if (AuditLlmMessage.ROLE_ASSISTANT.equals(message.getRole()) && result != null) {
                entity.setPromptTokens(result.getPromptTokens());
                entity.setCompletionTokens(result.getCompletionTokens());
                entity.setModel(result.getModel());
            }
            repository.save(entity);
        } catch (Exception e) {
            log.warn("对话日志写入失败（不阻塞）turn={} role={}: {}",
                    turnNumber, message.getRole(), e.getMessage());
        }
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
