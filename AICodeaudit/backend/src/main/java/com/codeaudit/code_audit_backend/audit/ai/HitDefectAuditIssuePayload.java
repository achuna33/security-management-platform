package com.codeaudit.code_audit_backend.audit.ai;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class HitDefectAuditIssuePayload {
    private Long defectId;
    private Long pathId;
    private Integer pathIndex;
    private Integer pathCount;
    private String pathKeyHash;
    private String status;
    private String code;
    private String message;
    private HitDefectAuditModelSnapshot modelSnapshot;
}
