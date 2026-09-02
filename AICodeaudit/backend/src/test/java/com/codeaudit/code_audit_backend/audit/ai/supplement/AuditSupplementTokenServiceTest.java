package com.codeaudit.code_audit_backend.audit.ai.supplement;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditSupplementTokenServiceTest {

    private AuditSupplementTokenService tokenService;

    @BeforeEach
    void setUp() {
        tokenService = new AuditSupplementTokenService();
        ReflectionTestUtils.setField(tokenService, "ttlSeconds", 1800L);
        ReflectionTestUtils.setField(tokenService, "secret", "unit-test-secret");
        tokenService.clearForTests();
    }

    @Test
    void issueAndValidate_roundTrip() {
        AuditSupplementSession session = tokenService.issue(1L, 2L, 3L);
        assertEquals(1L, session.getProjectId());
        assertEquals(2L, session.getDefectId());
        assertEquals(3L, session.getSystemId());
        assertNotBlank(session.getTokenId());

        Optional<AuditSupplementSession> loaded = tokenService.validate(session.getTokenId());
        assertTrue(loaded.isPresent());
        assertEquals(2L, loaded.get().getDefectId());
    }

    @Test
    void validate_rejectsTamperedToken() {
        AuditSupplementSession session = tokenService.issue(1L, 2L, 3L);
        String bad = session.getTokenId() + "x";
        assertFalse(tokenService.validate(bad).isPresent());
    }

    @Test
    void validate_rejectsUnknownToken() {
        assertFalse(tokenService.validate("not-a-real-token").isPresent());
    }

    @Test
    void validate_rejectsExpired() {
        AuditSupplementSession session = tokenService.issue(1L, 2L, 3L);
        session.setExpiresAtEpochMs(System.currentTimeMillis() - 1000L);
        assertFalse(tokenService.validate(session.getTokenId()).isPresent());
    }

    @Test
    void revoke_removesSession() {
        AuditSupplementSession session = tokenService.issue(9L, 8L, 7L);
        tokenService.revoke(session.getTokenId());
        assertFalse(tokenService.validate(session.getTokenId()).isPresent());
    }

    @Test
    void validate_slidesExpiryOnActiveUse_withHardCap() {
        AuditSupplementSession session = tokenService.issue(1L, 2L, 3L);
        long issuedExp = session.getIssuedExpEpochMs();
        assertEquals(issuedExp, session.getExpiresAtEpochMs());

        // 模拟长分段审计：初始有效期即将耗尽但仍在窗口内命中 → 滑动续期
        session.setExpiresAtEpochMs(System.currentTimeMillis() + 1000L);
        Optional<AuditSupplementSession> refreshed = tokenService.validate(session.getTokenId());
        assertTrue(refreshed.isPresent());
        assertTrue(refreshed.get().getExpiresAtEpochMs() > System.currentTimeMillis() + 1000L);
        // 续期不超过签发时刻 + 24h 硬上限
        assertTrue(refreshed.get().getExpiresAtEpochMs() <= issuedExp + 24L * 3600 * 1000);
        // HMAC 签名校验仍锚定签发时刻，不受续期影响
        assertEquals(issuedExp, refreshed.get().getIssuedExpEpochMs());
        assertTrue(tokenService.validate(session.getTokenId()).isPresent());
    }

    private static void assertNotBlank(String s) {
        assertTrue(s != null && !s.trim().isEmpty());
    }
}
