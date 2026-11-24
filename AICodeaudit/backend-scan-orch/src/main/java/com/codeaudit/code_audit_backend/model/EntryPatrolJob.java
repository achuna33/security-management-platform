package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.EnumType;
import javax.persistence.Enumerated;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import java.time.LocalDateTime;

/**
 * 入口巡检批次（TODO-191 PR-B）——字段形态镜像 {@link AiAuditBatchJob}
 * （批量审计批表），状态机/进度/取消语义同款；审计单元为入口清单条目而非缺陷。
 */
@Data
@Entity
@Table(name = "entry_patrol_jobs")
public class EntryPatrolJob {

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

    @Column(name = "confirmed_count")
    private Integer confirmedCount = 0;

    @Column(name = "rejected_count")
    private Integer rejectedCount = 0;

    @Column(name = "review_count")
    private Integer reviewCount = 0;

    @Column(name = "skipped_count")
    private Integer skippedCount = 0;

    @Column(name = "failed_count")
    private Integer failedCount = 0;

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
        /** TODO-227 / W1：批次跑完但覆盖不完整（清单里有入口未纳入、有入口失败或缓审）。终态。 */
        partial,
        /** TODO-228 / W4-2：供应商配额耗尽，批次暂停（可续跑：POST /jobs/{id}/resume）。 */
        paused
    }
}
