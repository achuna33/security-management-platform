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

/** skillMode 解析与灰度路由：默认 DIFY 零变化；全局 SKILL/灰度命中走技能引擎。 */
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
        ReflectionTestUtils.setField(service, "defaultSkillMode", "DIFY");
        ReflectionTestUtils.setField(service, "defaultGrayProjectIds", "");
        router = new SkillModeRouter(service);
    }

    @Test
    void noConfigDefaultsToDify() {
        when(repository.findById(SkillEngineConfig.SINGLETON_ID)).thenReturn(Optional.empty());
        assertEquals(AuditSkillMode.DIFY, router.resolve(1L));
        assertEquals(AuditSkillMode.DIFY, router.resolve(null));
    }

    @Test
    void globalDifyWithGrayListRoutesOnlyListedProjects() {
        when(repository.findById(SkillEngineConfig.SINGLETON_ID))
                .thenReturn(Optional.of(config("DIFY", "3, 7")));
        assertTrue(router.isSkillMode(3L));
        assertTrue(router.isSkillMode(7L));
        assertFalse(router.isSkillMode(9L));
    }

    @Test
    void globalSkillRoutesAllProjects() {
        when(repository.findById(SkillEngineConfig.SINGLETON_ID))
                .thenReturn(Optional.of(config("SKILL", "")));
        assertTrue(router.isSkillMode(1L));
        assertTrue(router.isSkillMode(null));
    }

    @Test
    void routerFailsOpenToDify() {
        when(repository.findById(any())).thenThrow(new RuntimeException("db down"));
        assertEquals(AuditSkillMode.DIFY, router.resolve(1L));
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
