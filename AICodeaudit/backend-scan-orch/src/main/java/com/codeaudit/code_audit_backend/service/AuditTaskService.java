package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import java.util.List;
import java.util.Map;

public interface AuditTaskService {
    List<AuditTaskDTO> getAllAuditTasks();
    /**
     * 分页列表（监控页轮询专用，最新在前）：statusFilter 为 null/空/"all" 时不过滤；
     * "completed" 别名映射 success；不支持的值抛 IllegalArgumentException。
     */
    Map<String, Object> getAuditTasksPage(int page, int size, String statusFilter);
    List<AuditTaskDTO> getAuditTasksByProjectId(Long projectId);
    List<AuditTaskDTO> getAuditTasksByProjectIdAndRevision(Long projectId, String revision);
    AuditTaskDTO getAuditTaskById(Long id);
    AuditTaskDTO createAuditTask(AuditTaskDTO auditTaskDTO);
    void deleteAuditTask(Long id);
    void deleteAllAuditTasks();
    AuditTask getAuditTaskEntityById(Long id);
    AuditTaskDTO startAuditTask(Long id);
    AuditTaskDTO completeAuditTask(Long id, String resultSummary);
    AuditTaskDTO failAuditTask(Long id, String errorMessage);
    /** 带稳定错误码的失败终态（优先使用）。 */
    AuditTaskDTO failAuditTask(Long id, String errorCode, String errorMessage);
    AuditTaskDTO cancelAuditTask(Long id);
    AuditTaskDTO retryAuditTask(Long id);
    Map<String, Object> getTaskProgress(Long id);
    Map<String, Object> getTaskSystemMetrics();
}
