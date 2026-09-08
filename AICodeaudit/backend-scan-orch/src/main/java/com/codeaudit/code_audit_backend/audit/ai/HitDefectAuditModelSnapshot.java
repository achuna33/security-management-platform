package com.codeaudit.code_audit_backend.audit.ai;

import lombok.Builder;
import lombok.Data;

@Data
@Builder(toBuilder = true)
public class HitDefectAuditModelSnapshot {
    private String llmModelAudit;
    private String llmModelAuditProvider;
    /** providerId+endpoint 不可逆绑定指纹（SKILL SHARED 单凭据身份校验，§7.1） */
    private String llmModelAuditProviderBinding;
    private String llmModelRag;
    private String llmModelRagProvider;
}
