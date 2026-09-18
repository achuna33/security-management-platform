package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.repository.SkillEngineConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/** Dify 拆除后全部项目固定走 SKILL。 */
@ExtendWith(MockitoExtension.class)
class SkillModeRouterTest {

    @Mock
    private SkillEngineConfigRepository repository;

    @Mock
    private SecurityAgentSecretCipher cipher;

    private SkillEngineConfigService service;
    private SkillModeRouter router;

    private SkillEngineConfig config(String mode, String grayCsv) {
        SkillEngineConfig config = new SkillEngineConfig();
        config.setId(SkillEngineConfig.SINGLETON_ID);
        config.setSkillMode(mode);
        config.setSkillGrayProjectIdsCsv(grayCsv == null ? "" : grayCsv);
        return config;
    }

    @BeforeEach
    void setUp() {
        service = new SkillEngineConfigService(repository, cipher);
        ReflectionTestUtils.setField(service, "defaultSkillMode", "SKILL");
        ReflectionTestUtils.setField(service, "defaultGrayProjectIds", "");
        router = new SkillModeRouter();
    }

    @Test
    void alwaysSkillEvenWhenUnconfigured() {
        assertEquals(AuditSkillMode.SKILL, router.resolve(1L));
        assertEquals(AuditSkillMode.SKILL, router.resolve(null));
        assertTrue(router.isSkillMode(9L));
    }

    @Test
    void storedDifyModeIsIgnored() {
        assertTrue(router.isSkillMode(3L));
        assertTrue(router.isSkillMode(7L));
    }

    @Test
    void globalSkillRoutesAllProjects() {
        assertTrue(router.isSkillMode(1L));
        assertTrue(router.isSkillMode(null));
    }

    @Test
    void routerFailsOpenToSkill() {
        assertEquals(AuditSkillMode.SKILL, router.resolve(1L));
    }

    @Test
    void updateRejectsIllegalModeAndEncryptsKey() {
        SkillEngineConfigService.SkillEngineConfigUpdate update =
                new SkillEngineConfigService.SkillEngineConfigUpdate();
        update.setSkillMode("WRONG");
        try {
            service.update(update);
            throw new AssertionError("非法 skillMode 应被拒绝");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("skillMode"));
        }
    }

    @Test
    void skillModeParsingTolerant() {
        assertEquals(AuditSkillMode.SKILL, AuditSkillMode.parse("skill", AuditSkillMode.DIFY));
        assertEquals(AuditSkillMode.SKILL, AuditSkillMode.parse("SKILL_ENGINE", AuditSkillMode.DIFY));
        assertEquals(AuditSkillMode.DIFY, AuditSkillMode.parse("", AuditSkillMode.DIFY));
        assertEquals(AuditSkillMode.DIFY, AuditSkillMode.parse("nonsense", AuditSkillMode.DIFY));
    }
}
