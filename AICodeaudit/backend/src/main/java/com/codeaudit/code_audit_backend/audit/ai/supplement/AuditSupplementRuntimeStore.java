package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 将 audit_token 映射到运行时上下文。建设期仅新路径注册；默认审计不写入。
 */
@Component
@RequiredArgsConstructor
public class AuditSupplementRuntimeStore {

    private final AuditSupplementTokenService tokenService;
    private final ConcurrentHashMap<String, AuditSupplementRuntimeBinding> bindings =
            new ConcurrentHashMap<>();

    public AuditSupplementSession register(Long projectId,
                                           Long defectId,
                                           Long systemId,
                                           CallChainAuditContext ctx,
                                           ProjectArchiveSession archiveSession) {
        return register(projectId, defectId, systemId, null, null, ctx, archiveSession);
    }

    public AuditSupplementSession register(Long projectId,
                                           Long defectId,
                                           Long systemId,
                                           Long pathId,
                                           String pathKeyHash,
                                           CallChainAuditContext ctx,
                                           ProjectArchiveSession archiveSession) {
        AuditSupplementSession session = tokenService.issue(projectId, defectId, systemId, pathId, pathKeyHash);
        bindings.put(session.getTokenId(), AuditSupplementRuntimeBinding.builder()
                .session(session)
                .auditContext(ctx)
                .archiveSession(archiveSession)
                .build());
        return session;
    }

    public Optional<AuditSupplementRuntimeBinding> resolve(String token) {
        Optional<AuditSupplementSession> session = tokenService.validate(token);
        if (!session.isPresent()) {
            if (token != null) {
                bindings.remove(token.trim());
            }
            return Optional.empty();
        }
        AuditSupplementRuntimeBinding binding = bindings.get(token.trim());
        if (binding == null) {
            return Optional.empty();
        }
        binding.setSession(session.get());
        return Optional.of(binding);
    }

    public void remove(String token) {
        if (token == null) {
            return;
        }
        String key = token.trim();
        bindings.remove(key);
        tokenService.revoke(key);
    }

    void clearForTests() {
        bindings.clear();
        tokenService.clearForTests();
    }
}
