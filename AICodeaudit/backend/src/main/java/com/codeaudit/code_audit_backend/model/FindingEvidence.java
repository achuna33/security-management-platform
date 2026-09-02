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
@Table(name = "finding_evidence", indexes = {
        @Index(name = "idx_finding_evidence_run", columnList = "analysis_run_id"),
        @Index(name = "idx_finding_evidence_vulnerability", columnList = "vulnerability_id"),
        @Index(name = "idx_finding_evidence_fingerprint", columnList = "finding_fingerprint")
})
public class FindingEvidence {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "analysis_run_id", nullable = false, length = 128)
    private String analysisRunId;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "audit_task_id")
    private Long auditTaskId;

    @Column(name = "vulnerability_id")
    private Long vulnerabilityId;

    @Column(name = "finding_fingerprint", length = 512)
    private String findingFingerprint;

    @Column(name = "engine", nullable = false, length = 64)
    private String engine;

    @Column(name = "rule_code", length = 128)
    private String ruleCode;

    @Column(name = "rule_version", length = 128)
    private String ruleVersion;

    @Column(name = "engine_version", length = 128)
    private String engineVersion;

    @Column(name = "algorithm_version", length = 128)
    private String algorithmVersion;

    @Column(name = "proof_status", length = 32)
    private String proofStatus;

    @Column(name = "confidence_score")
    private Double confidenceScore;

    @Column(name = "degradation_reason", columnDefinition = "TEXT")
    private String degradationReason;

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
