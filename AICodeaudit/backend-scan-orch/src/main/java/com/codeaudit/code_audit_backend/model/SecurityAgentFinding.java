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
import javax.persistence.UniqueConstraint;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "security_agent_findings",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_security_agent_run_fp", columnNames = {"run_id", "fingerprint"}),
        indexes = {
                @Index(name = "idx_security_agent_finding_project", columnList = "project_id"),
                @Index(name = "idx_security_agent_finding_task", columnList = "audit_task_id"),
                @Index(name = "idx_security_agent_finding_ledger", columnList = "finding_id")
        })
public class SecurityAgentFinding {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "run_id", nullable = false)
    private Long runId;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "audit_task_id", nullable = false)
    private Long auditTaskId;

    @Column(name = "finding_id")
    private Long findingId;

    @Column(nullable = false, length = 32)
    private String module;

    @Column(name = "rule_key", nullable = false, length = 128)
    private String ruleKey;

    @Column(name = "rule_version", length = 32)
    private String ruleVersion;

    @Column(nullable = false, length = 512)
    private String fingerprint;

    @Column(nullable = false, length = 512)
    private String title;

    @Column(nullable = false, length = 20)
    private String severity;

    @Column(name = "file_path", length = 1024)
    private String filePath;

    @Column(name = "line_number")
    private Integer lineNumber;

    @Column(nullable = false)
    private Double confidence;

    @Column(name = "verification_status", length = 32)
    private String verificationStatus;

    @Column(name = "evidence_level", length = 8)
    private String evidenceLevel;

    @Column(name = "review_status", length = 32)
    private String reviewStatus;

    @Column(name = "review_reason", columnDefinition = "TEXT")
    private String reviewReason;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column(columnDefinition = "TEXT")
    private String recommendation;

    @Column(name = "evidence_json", columnDefinition = "TEXT")
    private String evidenceJson;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }
}
