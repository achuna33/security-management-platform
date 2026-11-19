package com.codeaudit.code_audit_backend.audit.ai.supplement;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class SupplementMethodItem {
    private String requested;
    private String resolvedSignature;
    private SupplementMethodStatus status;
    private String message;
    /** 单方法补码文本片段（FOUND 时可能有值） */
    private String chunk;
    private com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle sourceEvidence;
}
