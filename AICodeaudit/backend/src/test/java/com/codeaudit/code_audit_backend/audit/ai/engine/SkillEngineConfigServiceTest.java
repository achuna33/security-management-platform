package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.repository.SkillEngineConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** 配置服务：apiKey 加密落库/清除语义、就绪判定、灰度解析。 */
@ExtendWith(MockitoExtension.class)
class SkillEngineConfigServiceTest {

    @Mock
    private SkillEngineConfigRepository repository;

    private SecurityAgentSecretCipher cipher;
    private SkillEngineConfigService service;

    @BeforeEach
    void setUp() {
        cipher = mock(SecurityAgentSecretCipher.class);
        service = new SkillEngineConfigService(repository, cipher);
        // 存量配置可能仍是历史 "DIFY"：启动缺省按宽容映射处理
        ReflectionTestUtils.setField(service, "defaultSkillMode", "DIFY");
    }

    @Test
    void apiKeyEncryptedOnUpdateAndClearable() {
        // 模拟「保存后再读」的单例行存储
        java.util.concurrent.atomic.AtomicReference<SkillEngineConfig> stored =
                new java.util.concurrent.atomic.AtomicReference<>();
        when(repository.findById(SkillEngineConfig.SINGLETON_ID))
                .thenAnswer(inv -> Optional.ofNullable(stored.get()));
        when(repository.save(any())).thenAnswer(inv -> {
            stored.set(inv.getArgument(0));
            return inv.getArgument(0);
        });
        when(cipher.encrypt("sk-plain")).thenReturn("v1:enc");

        SkillEngineConfigService.SkillEngineConfigUpdate update =
                new SkillEngineConfigService.SkillEngineConfigUpdate();
        update.setSkillMode("SKILL");
        update.setApiKey("sk-plain");
        SkillEngineConfig saved = service.update(update);
        assertEquals("v1:enc", saved.getSkillApiKeyEncrypted());

        // 空串不覆盖；__CLEAR__ 清除
        SkillEngineConfigService.SkillEngineConfigUpdate keep =
                new SkillEngineConfigService.SkillEngineConfigUpdate();
        keep.setApiKey("");
        assertEquals("v1:enc", service.update(keep).getSkillApiKeyEncrypted());
        SkillEngineConfigService.SkillEngineConfigUpdate clear =
                new SkillEngineConfigService.SkillEngineConfigUpdate();
        clear.setApiKey("__CLEAR__");
        assertEquals("", service.update(clear).getSkillApiKeyEncrypted());
    }

    @Test
    void readyRequiresEndpointAndModel() {
        SkillEngineConfig config = new SkillEngineConfig();
        assertFalse(service.isSkillEngineReady(config));
        config.setSkillEndpoint("https://host/v1");
        assertFalse(service.isSkillEngineReady(config));
        config.setSkillModel("glm-4.7");
        assertTrue(service.isSkillEngineReady(config));
    }

    @Test
    void legacyDifyModeBootstrapsAsSkill() {
        when(repository.findById(SkillEngineConfig.SINGLETON_ID)).thenReturn(Optional.empty());

        assertEquals("SKILL", service.get().getSkillMode());
        assertEquals(AuditSkillMode.SKILL, service.resolveSkillMode(3L));
        assertEquals(AuditSkillMode.SKILL, service.resolveSkillMode(null));
    }

    @Test
    void legacyDifyModeInUpdateIsStoredAsSkill() {
        when(repository.findById(SkillEngineConfig.SINGLETON_ID)).thenReturn(Optional.empty());
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        SkillEngineConfigService.SkillEngineConfigUpdate update =
                new SkillEngineConfigService.SkillEngineConfigUpdate();
        update.setSkillMode("DIFY");

        assertEquals("SKILL", service.update(update).getSkillMode());
    }

    @Test
    void decryptFailureFailsOpenToEmpty() {
        SkillEngineConfig config = new SkillEngineConfig();
        config.setSkillApiKeyEncrypted("v1:bad");
        when(cipher.decrypt("v1:bad")).thenThrow(new IllegalStateException("bad"));
        assertEquals("", service.decryptApiKey(config));
    }

    @Test
    void dedicatedSwitchRejectedWhenIncomplete() {
        java.util.concurrent.atomic.AtomicReference<SkillEngineConfig> stored =
                new java.util.concurrent.atomic.AtomicReference<>();
        when(repository.findById(SkillEngineConfig.SINGLETON_ID))
                .thenAnswer(inv -> Optional.ofNullable(stored.get()));
        when(repository.save(any())).thenAnswer(inv -> {
            stored.set(inv.getArgument(0));
            return inv.getArgument(0);
        });
        SkillEngineConfigService.SkillEngineConfigUpdate update =
                new SkillEngineConfigService.SkillEngineConfigUpdate();
        update.setSkillMode("SKILL");
        update.setSkillModelSource("DEDICATED");
        try {
            service.update(update);
            throw new AssertionError("DEDICATED 不完整应拒绝保存");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("独立配置需填写端点与模型名"));
        }
        // 补齐 endpoint+model 后允许
        update.setSkillEndpoint("https://host/v1");
        update.setSkillModel("glm-4.7");
        assertEquals("DEDICATED", service.update(update).getSkillModelSource());
    }

    @Test
    void updatePersistsSingletonRow() {
        when(repository.findById(SkillEngineConfig.SINGLETON_ID)).thenReturn(Optional.empty());
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        SkillEngineConfigService.SkillEngineConfigUpdate update =
                new SkillEngineConfigService.SkillEngineConfigUpdate();
        update.setSkillMode("SKILL");
        update.setSkillProtocol("DASHSCOPE");
        service.update(update);
        ArgumentCaptor<SkillEngineConfig> captor = ArgumentCaptor.forClass(SkillEngineConfig.class);
        verify(repository).save(captor.capture());
        assertEquals(SkillEngineConfig.SINGLETON_ID, captor.getValue().getId());
        assertEquals("SKILL", captor.getValue().getSkillMode());
        assertEquals("DASHSCOPE", captor.getValue().getSkillProtocol());
    }
}
