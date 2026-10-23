package com.codeaudit.code_audit_backend.model;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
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
import javax.persistence.UniqueConstraint;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "analysis_runs",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_analysis_runs_run_id",
                columnNames = "analysis_run_id"),
        indexes = {
                @Index(name = "idx_analysis_runs_project_created", columnList = "project_id,created_at"),
                @Index(name = "idx_analysis_runs_task", columnList = "audit_task_id"),
                @Index(name = "idx_analysis_runs_engine_status", columnList = "engine,status"),
                // P2 告警接线：fallback 率按 created_at 时间窗聚合。ddl-auto=update 不会给存量表补索引，
                // 已部署库需手工执行：CREATE INDEX idx_analysis_runs_created ON analysis_runs (created_at);
                @Index(name = "idx_analysis_runs_created", columnList = "created_at")
        })
public class AnalysisRun {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "analysis_run_id", nullable = false, length = 128)
    private String analysisRunId;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "audit_task_id")
    private Long auditTaskId;

    @Column(name = "revision", length = 255)
    private String revision;

    @Column(name = "engine", nullable = false, length = 64)
    private String engine;

    @Column(name = "requested_engine", length = 64)
    private String requestedEngine;

    @Column(name = "effective_engine", length = 64)
    private String effectiveEngine;

    @Column(name = "degraded_reason", columnDefinition = "TEXT")
    private String degradedReason;

    @Column(name = "audit_summary_json", columnDefinition = "TEXT")
    private String auditSummaryJson;

    @Column(name = "profile", length = 32)
    private String profile;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private RunStatus status = RunStatus.QUEUED;

    @Enumerated(EnumType.STRING)
    @Column(name = "completeness_status", length = 32)
    private AnalysisCompleteness completenessStatus;

    @Column(name = "artifact_sha256", length = 64)
    private String artifactSha256;

    @Column(name = "analyzer_version", length = 64)
    private String analyzerVersion;

    @Column(name = "model_pack_version", length = 64)
    private String modelPackVersion;

    @Column(name = "baseline_run_id", length = 128)
    private String baselineRunId;

    @Column(name = "metrics_json", columnDefinition = "TEXT")
    private String metricsJson;

    @Column(name = "artifact_refs_json", columnDefinition = "TEXT")
    private String artifactRefsJson;

    // C# 深度分析的 BLIND_SPOT 告警明细（未解析调用边等）实测可超 TEXT 64KB，V3 起扩为 MEDIUMTEXT
    @Column(name = "warnings_json", columnDefinition = "MEDIUMTEXT")
    private String warningsJson;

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
        QUEUED,
        RUNNING,
        COMPLETED,
        FAILED,
        CANCELLED,
        TIMEOUT
    }
}
