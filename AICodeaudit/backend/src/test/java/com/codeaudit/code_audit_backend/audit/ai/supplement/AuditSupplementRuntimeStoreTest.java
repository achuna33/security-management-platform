package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditSupplementRuntimeStoreTest {

    private AuditSupplementTokenService tokenService;
    private AuditSupplementRuntimeStore store;

    @BeforeEach
    void setUp() {
        tokenService = new AuditSupplementTokenService();
        ReflectionTestUtils.setField(tokenService, "ttlSeconds", 1800L);
        ReflectionTestUtils.setField(tokenService, "secret", "runtime-store-secret");
        tokenService.clearForTests();
        store = new AuditSupplementRuntimeStore(tokenService);
        store.clearForTests();
    }

    @Test
    void registerAndResolve_returnsBinding() {
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .defectId(7L)
                .chainFrames(Collections.singletonList(CallChainFrame.builder()
                        .logicalSignature("a.A.m()V")
                        .className("a.A")
                        .methodName("m")
                        .build()))
                .build();
        AuditSupplementSession session = store.register(1L, 7L, 3L, ctx, null);
        Optional<AuditSupplementRuntimeBinding> binding = store.resolve(session.getTokenId());
        assertTrue(binding.isPresent());
        assertEquals(7L, binding.get().getSession().getDefectId());
        assertEquals(ctx, binding.get().getAuditContext());
    }

    @Test
    void resolve_rejectsUnknown() {
        assertFalse(store.resolve("nope").isPresent());
    }

    @Test
    void remove_clearsBinding() {
        CallChainAuditContext ctx = CallChainAuditContext.builder().defectId(1L).build();
        AuditSupplementSession session = store.register(1L, 1L, 1L, ctx, null);
        store.remove(session.getTokenId());
        assertFalse(store.resolve(session.getTokenId()).isPresent());
    }
}
