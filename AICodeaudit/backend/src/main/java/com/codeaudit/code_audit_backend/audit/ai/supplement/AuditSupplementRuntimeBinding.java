package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import lombok.Builder;
import lombok.Data;

/**
 * 旁路补码运行时绑定：token 会话 + 已打开的归档与审计上下文。
 */
@Data
@Builder
public class AuditSupplementRuntimeBinding {
    private AuditSupplementSession session;
    private CallChainAuditContext auditContext;
    private ProjectArchiveSession archiveSession;
}
