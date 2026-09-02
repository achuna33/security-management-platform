package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.finding.OpsMetricsService;
import com.codeaudit.code_audit_backend.dto.DefectAuditResponse;
import com.codeaudit.code_audit_backend.service.DefectAuditService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class DefectAuditServiceImpl implements DefectAuditService {

    private final OpsMetricsService opsMetricsService;

    @Override
    public DefectAuditResponse getDefectAuditData(Long projectId, Long taskId, String engine) {
        return opsMetricsService.getDefectAuditData(projectId, taskId, engine);
    }
}
