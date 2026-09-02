package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.DefectAuditResponse;

public interface DefectAuditService {
    DefectAuditResponse getDefectAuditData(Long projectId, Long taskId, String engine);
}
