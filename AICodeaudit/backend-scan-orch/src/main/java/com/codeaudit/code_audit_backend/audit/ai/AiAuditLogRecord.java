package com.codeaudit.code_audit_backend.audit.ai;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * AI 审计日志写入请求（builder 风格，便于各入口组装）。
 */
public class AiAuditLogRecord {

    private String eventType;
    private String status;
    private String operatorUsername;
    private Long projectId;
    private Long systemId;
    private Long defectId;
    private Long jobId;
    private String sessionId;
    private String scene;
    private String conversationId;
    private Long durationMs;
    private Integer difyCalls;
    private String modelName;
    private String errorCode;
    private String errorMessage;
    private final Map<String, Object> details = new LinkedHashMap<String, Object>();

    public static AiAuditLogRecord of(String eventType, String status) {
        AiAuditLogRecord r = new AiAuditLogRecord();
        r.eventType = eventType;
        r.status = status;
        return r;
    }

    public AiAuditLogRecord operator(String username) {
        this.operatorUsername = username;
        return this;
    }

    public AiAuditLogRecord projectId(Long projectId) {
        this.projectId = projectId;
        return this;
    }

    public AiAuditLogRecord systemId(Long systemId) {
        this.systemId = systemId;
        return this;
    }

    public AiAuditLogRecord defectId(Long defectId) {
        this.defectId = defectId;
        return this;
    }

    public AiAuditLogRecord jobId(Long jobId) {
        this.jobId = jobId;
        return this;
    }

    public AiAuditLogRecord sessionId(String sessionId) {
        this.sessionId = sessionId;
        return this;
    }

    public AiAuditLogRecord scene(String scene) {
        this.scene = scene;
        return this;
    }

    public AiAuditLogRecord conversationId(String conversationId) {
        this.conversationId = conversationId;
        return this;
    }

    public AiAuditLogRecord durationMs(Long durationMs) {
        this.durationMs = durationMs;
        return this;
    }

    public AiAuditLogRecord difyCalls(Integer difyCalls) {
        this.difyCalls = difyCalls;
        return this;
    }

    public AiAuditLogRecord llmCalls(Integer llmCalls) {
        this.difyCalls = llmCalls;
        return this;
    }

    public AiAuditLogRecord modelName(String modelName) {
        this.modelName = modelName;
        return this;
    }

    public AiAuditLogRecord error(String code, String message) {
        this.errorCode = code;
        this.errorMessage = message;
        return this;
    }

    public AiAuditLogRecord detail(String key, Object value) {
        if (key != null && value != null) {
            this.details.put(key, value);
        }
        return this;
    }

    public String getEventType() { return eventType; }
    public String getStatus() { return status; }
    public String getOperatorUsername() { return operatorUsername; }
    public Long getProjectId() { return projectId; }
    public Long getSystemId() { return systemId; }
    public Long getDefectId() { return defectId; }
    public Long getJobId() { return jobId; }
    public String getSessionId() { return sessionId; }
    public String getScene() { return scene; }
    public String getConversationId() { return conversationId; }
    public Long getDurationMs() { return durationMs; }
    public Integer getDifyCalls() { return difyCalls; }
    public Integer getLlmCalls() { return difyCalls; }
    public String getModelName() { return modelName; }
    public String getErrorCode() { return errorCode; }
    public String getErrorMessage() { return errorMessage; }
    public Map<String, Object> getDetails() { return details; }
}
