package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PrePersist;
import javax.persistence.Table;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "security_agent_verification_results", indexes = {
        @Index(name = "idx_security_agent_verify_result_job", columnList = "job_id"),
        @Index(name = "idx_security_agent_verify_result_run", columnList = "run_id,id"),
        @Index(name = "idx_security_agent_verify_result_status", columnList = "status")
})
public class SecurityAgentVerificationResultRecord {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "job_id", nullable = false)
    private Long jobId;

    @Column(name = "run_id", nullable = false)
    private Long runId;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "audit_task_id", nullable = false)
    private Long auditTaskId;

    @Column(nullable = false, length = 512)
    private String fingerprint;

    @Column(name = "query_key", nullable = false, length = 128)
    private String queryKey;

    @Column(name = "query_version", nullable = false, length = 32)
    private String queryVersion;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(name = "evidence_level", length = 8)
    private String evidenceLevel;

    @Column(name = "reason_code", length = 128)
    private String reasonCode;

    @Column(name = "reason", columnDefinition = "TEXT")
    private String reason;

    @Column(name = "facts_json", columnDefinition = "TEXT")
    private String factsJson;

    @Column(name = "path_json", columnDefinition = "TEXT")
    private String pathJson;

    @Column(name = "limitations_json", columnDefinition = "TEXT")
    private String limitationsJson;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }
}
