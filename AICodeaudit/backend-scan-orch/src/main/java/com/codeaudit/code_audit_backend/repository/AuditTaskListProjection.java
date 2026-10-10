package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditTask;

import java.time.LocalDateTime;

/**
 * 任务列表投影：故意不包含 {@code resultSummary}/{@code scanOptionsJson}。
 * 全量 {@code result_summary} 可达十余 MB/行，列表 {@code findAll} 会把 JVM 打爆。
 */
public interface AuditTaskListProjection {
    Long getId();
    Long getProjectId();
    String getProjectName();
    String getName();
    LocalDateTime getStartTime();
    LocalDateTime getEndTime();
    AuditTask.TaskStatus getStatus();
    AuditTask.ScanType getScanType();
    String getFilePath();
    String getRevision();
    String getBranchName();
    String getParentRevision();
    Long getParentTaskId();
    String getEngine();
    String getIdempotencyKey();
    Integer getProgressPercent();
    String getProgressStage();
    String getProgressDetail();
    Integer getRetryCount();
    Integer getMaxRetries();
    Integer getTimeoutSeconds();
    Boolean getCancelRequested();
    String getErrorMessage();
    String getErrorCode();
    String getFileUuid();
    String getArtifactSha256();
    Long getArtifactSize();
    Boolean getOverwriteScan();
    Boolean getSkipCallGraph();
    String getTriggerSource();
    String getScopeFingerprint();
    String getResultSummaryCard();
    AuditTask.TaskKind getTaskKind();
}
