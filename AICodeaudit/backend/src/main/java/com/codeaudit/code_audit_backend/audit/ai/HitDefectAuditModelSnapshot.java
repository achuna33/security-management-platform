package com.codeaudit.code_audit_backend.audit.ai;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class HitDefectAuditModelSnapshot {
    private String llmModelAudit;
    private String llmModelAuditProvider;
    private String llmModelRag;
    private String llmModelRagProvider;
}
