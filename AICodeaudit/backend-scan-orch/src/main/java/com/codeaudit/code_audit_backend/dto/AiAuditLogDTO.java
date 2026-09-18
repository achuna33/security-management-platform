package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class AiAuditLogDTO {
    private Long id;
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
    /** 兼容旧前端；与 llmCalls 同值。 */
    private Integer difyCalls;
    private Integer llmCalls;
    private String modelName;
    private String errorCode;
    private String errorMessage;
    private String detailJson;
    private String requestId;
    private LocalDateTime createdAt;
}
