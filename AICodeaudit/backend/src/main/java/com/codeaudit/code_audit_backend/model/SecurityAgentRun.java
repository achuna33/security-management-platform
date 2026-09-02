package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.EnumType;
import javax.persistence.Enumerated;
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
@Table(name = "security_agent_runs", indexes = {
        @Index(name = "idx_security_agent_project_created", columnList = "project_id,created_at"),
        @Index(name = "idx_security_agent_task", columnList = "audit_task_id")
})
public class SecurityAgentRun {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "audit_task_id", nullable = false)
    private Long auditTaskId;

    @Column(name = "artifact_sha256", length = 64)
    private String artifactSha256;

    @Column(name = "modules", length = 128, nullable = false)
    private String modules;

    @Column(name = "run_mode", length = 32, nullable = false)
    private String runMode;

    @Column(name = "trigger_source", length = 64)
    private String triggerSource;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private RunStatus status = RunStatus.pending;

    @Column(name = "progress_percent", nullable = false)
    private Integer progressPercent = 0;

    @Column(name = "finding_count", nullable = false)
    private Integer findingCount = 0;

    @Column(name = "static_candidate_count", nullable = false)
    private Integer staticCandidateCount = 0;

    @Column(name = "reviewed_candidate_count", nullable = false)
    private Integer reviewedCandidateCount = 0;

    @Column(name = "rejected_candidate_count", nullable = false)
    private Integer rejectedCandidateCount = 0;

    @Column(name = "failed_module_count", nullable = false)
    private Integer failedModuleCount = 0;

    @Column(name = "result_summary", columnDefinition = "TEXT")
    private String resultSummary;

    @Column(name = "analysis_snapshot_json", columnDefinition = "TEXT")
    private String analysisSnapshotJson;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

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

    public enum RunStatus {
        pending, running, success, partial_success, failed
    }
}
