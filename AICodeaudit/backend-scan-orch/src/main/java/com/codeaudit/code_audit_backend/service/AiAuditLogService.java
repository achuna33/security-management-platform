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

    AiAuditLogDTO getById(Long id);
}
