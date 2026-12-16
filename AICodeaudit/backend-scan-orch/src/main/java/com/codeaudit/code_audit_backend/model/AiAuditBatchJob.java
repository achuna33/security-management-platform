package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "ai_audit_batch_jobs")
public class AiAuditBatchJob {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(nullable = false)
    @Enumerated(EnumType.STRING)
    private JobStatus status = JobStatus.pending;

    @Column(name = "progress_percent")
    private Integer progressPercent = 0;

    @Column(name = "total_count")
    private Integer totalCount = 0;

    @Column(name = "processed_count")
    private Integer processedCount = 0;

    @Column(name = "skipped_count")
    private Integer skippedCount = 0;

    @Column(name = "failed_count")
    private Integer failedCount = 0;

    @Column(name = "chain_nodes_processed")
    private Integer chainNodesProcessed = 0;

    @Column(name = "options_json", columnDefinition = "TEXT")
    private String optionsJson;

    @Column(name = "result_summary", columnDefinition = "MEDIUMTEXT")
    private String resultSummary;

    @Column(name = "cancel_requested", nullable = false)
    private Boolean cancelRequested = false;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "created_at")
    private LocalDateTime createdAt;

    @Column(name = "updated_at")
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

    public enum JobStatus {
        pending, running, success, failed, cancelled,
        /**
         * 2026-12 暂停续跑：批次 token 预算熔断挂起（可续跑：POST /hit-defects/jobs/{id}/resume，
         * 对齐巡检 EntryPatrolJob.paused 模型）。挂起行见 vulnerability_audit_paths.status=paused。
         */
        paused
    }
}
