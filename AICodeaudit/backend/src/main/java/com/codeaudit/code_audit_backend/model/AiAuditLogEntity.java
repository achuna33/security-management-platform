package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.*;
import java.time.LocalDateTime;

/**
 * AI 审计操作日志（结构化落库，供系统设置「AI日志」检索）。
 */
@Data
@Entity
@Table(name = "ai_audit_logs", indexes = {
        @Index(name = "idx_aal_created_at", columnList = "created_at"),
        @Index(name = "idx_aal_event_time", columnList = "event_type,created_at"),
        @Index(name = "idx_aal_project_time", columnList = "project_id,created_at"),
        @Index(name = "idx_aal_defect", columnList = "defect_id")
})
public class AiAuditLogEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "event_type", nullable = false, length = 64)
    private String eventType;

    @Column(nullable = false, length = 20)
    private String status;

    @Column(name = "operator_username", length = 64)
    private String operatorUsername;

    @Column(name = "project_id")
    private Long projectId;

    @Column(name = "system_id")
    private Long systemId;

    @Column(name = "defect_id")
    private Long defectId;

    @Column(name = "job_id")
    private Long jobId;

    @Column(name = "session_id", length = 64)
    private String sessionId;

    @Column(length = 96)
    private String scene;

    @Column(name = "conversation_id", length = 255)
    private String conversationId;

    @Column(name = "duration_ms")
    private Long durationMs;

    @Column(name = "dify_calls")
    private Integer difyCalls;

    @Column(name = "model_name", length = 128)
    private String modelName;

    @Column(name = "error_code", length = 64)
    private String errorCode;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "detail_json", columnDefinition = "TEXT")
    private String detailJson;

    @Column(name = "request_id", length = 64)
    private String requestId;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt = LocalDateTime.now();
}
