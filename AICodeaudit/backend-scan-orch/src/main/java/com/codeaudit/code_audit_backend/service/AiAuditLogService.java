package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.dto.AiAuditLogDTO;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.time.LocalDateTime;

public interface AiAuditLogService {

    /** 异步写入 AI 审计日志（文件 + 数据库），不阻塞主流程。 */
    void record(AiAuditLogRecord record);

    Page<AiAuditLogDTO> search(String eventType,
                               String status,
                               Long projectId,
                               Long defectId,
                               Long jobId,
                               String operatorUsername,
                               String scene,
                               LocalDateTime startTime,
                               LocalDateTime endTime,
                               Pageable pageable);

    /**
     * 带排除事件类型的检索（TODO-241 / OPS-26）：日志页默认隐藏「设置面板访问」这类高频埋点，
     * 否则真实模型调用会被淹没。默认实现忽略排除条件，保持既有实现与调用方兼容。
     */
    default Page<AiAuditLogDTO> search(String eventType,
                                       String status,
                                       Long projectId,
                                       Long defectId,
                                       Long jobId,
                                       String operatorUsername,
                                       String scene,
                                       LocalDateTime startTime,
                                       LocalDateTime endTime,
                                       String excludeEventType,
                                       Pageable pageable) {
        return search(eventType, status, projectId, defectId, jobId, operatorUsername, scene,
                startTime, endTime, pageable);
    }

    AiAuditLogDTO getById(Long id);
}
