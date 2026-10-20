package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.repository.SkillEngineConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Dify 拆除后全部项目固定走 SKILL；历史 DIFY/SKILL_ENGINE 值宽容映射。 */
@ExtendWith(MockitoExtension.class)
class SkillModeRouterTest {

    @Mock
    private SkillEngineConfigRepository repository;

    @Mock
    private SecurityAgentSecretCipher cipher;

    private SkillEngineConfigService service;
    private SkillModeRouter router;

    @BeforeEach
    void setUp() {
        service = new SkillEngineConfigService(repository, cipher);
        ReflectionTestUtils.setField(service, "defaultSkillMode", "SKILL");
        router = new SkillModeRouter();
    }

    @Test
    void alwaysSkillEvenWhenUnconfigured() {
        assertEquals(AuditSkillMode.SKILL, router.resolve(1L));
        assertEquals(AuditSkillMode.SKILL, router.resolve(null));
        assertTrue(router.isSkillMode(9L));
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
    void resolveSkillModeAlwaysReturnsSkill() {
        assertEquals(AuditSkillMode.SKILL, service.resolveSkillMode(3L));
        assertEquals(AuditSkillMode.SKILL, service.resolveSkillMode(null));
    }

    @Test
    void updateRejectsIllegalMode() {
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
        assertEquals(AuditSkillMode.SKILL, AuditSkillMode.parse("skill", null));
        assertEquals(AuditSkillMode.SKILL, AuditSkillMode.parse("SKILL_ENGINE", null));
        // 存量库/旧客户端的 DIFY 值必须宽容映射为 SKILL，不能报错
        assertEquals(AuditSkillMode.SKILL, AuditSkillMode.parse("DIFY", null));
        assertEquals(AuditSkillMode.SKILL, AuditSkillMode.parse("dify", null));
        assertEquals(AuditSkillMode.SKILL, AuditSkillMode.parse("", AuditSkillMode.SKILL));
        assertNull(AuditSkillMode.parse("nonsense", null));
    }
}
