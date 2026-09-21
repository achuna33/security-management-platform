package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditTask;

import java.time.LocalDateTime;

/**
 * 批量任务元数据投影：不含 {@code resultSummary}/{@code scanOptionsJson}。
 */
public interface AuditTaskMetaProjection {
    Long getId();
    Long getProjectId();
    AuditTask.TaskStatus getStatus();
    LocalDateTime getStartTime();
    LocalDateTime getEndTime();
    String getErrorMessage();
    Integer getProgressPercent();
    String getName();
    AuditTask.ScanType getScanType();
    String getEngine();
    String getRevision();
}
