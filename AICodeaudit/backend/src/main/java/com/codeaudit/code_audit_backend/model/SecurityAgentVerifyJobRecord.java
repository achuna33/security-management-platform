package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "security_agent_verify_jobs", indexes = {
        @Index(name = "idx_security_agent_verify_job_run", columnList = "run_id,id"),
        @Index(name = "idx_security_agent_verify_job_project", columnList = "project_id,created_at"),
        @Index(name = "idx_security_agent_verify_job_status", columnList = "status"),
        @Index(name = "idx_security_agent_verify_job_fingerprint", columnList = "fingerprint")
})
public class SecurityAgentVerifyJobRecord {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "run_id", nullable = false)
    private Long runId;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "audit_task_id", nullable = false)
    private Long auditTaskId;

    @Column(nullable = false, length = 512)
    private String fingerprint;

    @Column(nullable = false, length = 32)
    private String module;

    @Column(name = "rule_key", nullable = false, length = 128)
    private String ruleKey;

    @Column(name = "rule_version", length = 32)
    private String ruleVersion;

    @Column(name = "query_key", nullable = false, length = 128)
    private String queryKey;

    @Column(name = "query_version", nullable = false, length = 32)
    private String queryVersion;

    @Column(name = "artifact_sha256", length = 64)
    private String artifactSha256;

    @Column(name = "file_path", length = 1024)
    private String filePath;

    @Column(name = "line_number")
    private Integer lineNumber;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(name = "attempt_count", nullable = false)
    private Integer attemptCount = 0;

    @Column(name = "last_error", columnDefinition = "TEXT")
    private String lastError;

    @Column(name = "started_at")
    private LocalDateTime startedAt;

    @Column(name = "completed_at")
    private LocalDateTime completedAt;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    @PrePersist
    public void prePersist() {
        LocalDateTime now = LocalDateTime.now();
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
    }

    @PreUpdate
    public void preUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
