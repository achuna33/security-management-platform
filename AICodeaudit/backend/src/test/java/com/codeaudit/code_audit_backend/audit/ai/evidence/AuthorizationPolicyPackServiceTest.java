package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.model.AuthorizationPolicyPackEntity;
import com.codeaudit.code_audit_backend.repository.AuthorizationPolicyPackRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.util.Optional;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AuthorizationPolicyPackServiceTest {
    private final AuthorizationPolicyPackRepository repository = mock(AuthorizationPolicyPackRepository.class);
    private final ObjectMapper mapper = new ObjectMapper();
    private final AuthorizationPolicyPackService service = new AuthorizationPolicyPackService(repository, mapper);

    @Test
    void runningPolicyMustMatchCurrentVerifiedPack() throws Exception {
        AuthorizationPolicyPack pack = AuthorizationPolicyPackTest.validPack();
        store(pack);
        AuditRunContext context = context(pack.digest());
        assertEquals(pack, service.requireCurrent(context));
        pack.setPolicyVersion("v2");
        store(pack);
        assertThrows(IllegalArgumentException.class, () -> service.requireCurrent(context));
    }

    @Test
    void deletingPolicyOrAddingPolicyToUnboundRunRequiresNewRun() throws Exception {
        AuthorizationPolicyPack pack = AuthorizationPolicyPackTest.validPack();
        when(repository.findFirstByProjectIdAndActiveTrueOrderByIdDesc(7L)).thenReturn(Optional.empty());
        assertThrows(IllegalArgumentException.class, () -> service.requireCurrent(context(pack.digest())));
        assertNull(service.requireCurrent(context(null)));
        store(pack);
        assertThrows(IllegalArgumentException.class, () -> service.requireCurrent(context(null)));
    }

    @Test
    void testPolicyCannotReplaceProductionPolicyForBoundRun() throws Exception {
        AuthorizationPolicyPack pack = AuthorizationPolicyPackTest.validPack();
        AuditRunContext context = context(pack.digest());
        pack.setEnvironment("TEST");
        store(pack);
        assertNull(service.activePack(7L, false));
        assertEquals(pack, service.activePack(7L, true));
        assertThrows(IllegalArgumentException.class, () -> service.requireCurrent(context));
    }

    @Test
    void invalidStoredDigestCannotAuthorizeExistingRun() throws Exception {
        AuthorizationPolicyPack pack = AuthorizationPolicyPackTest.validPack();
        AuthorizationPolicyPackEntity entity = store(pack);
        entity.setPackDigest("changed");
        assertThrows(IllegalArgumentException.class, () -> service.requireCurrent(context(pack.digest())));
    }

    private AuthorizationPolicyPackEntity store(AuthorizationPolicyPack pack) throws Exception {
        AuthorizationPolicyPackEntity entity = new AuthorizationPolicyPackEntity();
        entity.setProjectId(7L);
        entity.setPackJson(mapper.writeValueAsString(pack));
        entity.setPackDigest(pack.digest());
        when(repository.findFirstByProjectIdAndActiveTrueOrderByIdDesc(7L)).thenReturn(Optional.of(entity));
        return entity;
    }

    private AuditRunContext context(String digest) {
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(7L);
        context.setAuthorizationContextDigest(digest);
        return context;
    }
}
