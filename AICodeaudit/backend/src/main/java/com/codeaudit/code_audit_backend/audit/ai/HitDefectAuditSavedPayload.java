package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class HitDefectAuditSavedPayload {
    private Long defectId;
    private String status;
    private String aiAuditConclusion;
    private String aiAuditResult;
    private VulnerabilityDTO defect;
    private HitDefectAuditModelSnapshot modelSnapshot;
}
