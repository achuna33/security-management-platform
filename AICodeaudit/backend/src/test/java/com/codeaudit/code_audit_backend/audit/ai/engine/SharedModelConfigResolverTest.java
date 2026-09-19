package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.common.error.ErrorCode;

import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/** 模型解析器：SHARED 四级优先 / 快速失败指引；DEDICATED 独立档案。 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SharedModelConfigResolverTest {

    @Mock
    private SkillEngineConfigService configService;

    @Mock
    private SharedModelConfigStore store;

    private SharedModelConfigResolver resolver;

    @BeforeEach
    void setUp() {
        resolver = new SharedModelConfigResolver(configService, store);
    }

    private SkillEngineConfig config(String source) {
        SkillEngineConfig config = new SkillEngineConfig();
        config.setSkillMode("SKILL");
        config.setSkillModelSource(source);
        return config;
    }

    private SharedModelConfig shared(String endpoint, LlmProtocol protocol, String model) {
        SharedModelConfig view = new SharedModelConfig();
        view.setSource(SharedModelConfig.SOURCE_SHARED);
        view.setEndpoint(endpoint);
        view.setProtocol(protocol);
        view.setModel(model);
        view.setProviderId("tongyi");
        view.setProviderAlias("tongyi");
        return view;
    }

    @Test
    void sharedSnapshotModelOverridesSharedDefault() {
        when(configService.get()).thenReturn(config("SHARED"));
        when(store.readSharedForSkill()).thenReturn(shared("https://h/v1", LlmProtocol.DASHSCOPE, "qwen-plus"));
        SharedModelConfig resolved = resolver.resolve("glm-4.7");
        assertTrue(resolved.isOk());
        assertEquals("glm-4.7", resolved.getModel());
        assertEquals(LlmProtocol.DASHSCOPE, resolved.getProtocol());
    }

    @Test
    void sharedFallsBackToDefaultThenCustomModel() {
        when(configService.get()).thenReturn(config("SHARED"));
        when(store.readSharedForSkill()).thenReturn(shared("https://h/v1", LlmProtocol.OPENAI_COMPATIBLE, "glm-4.7"));
        when(store.readAuditModel()).thenReturn("glm-4.7");
        SharedModelConfig resolved = resolver.resolve(null);
        assertEquals("glm-4.7", resolved.getModel());
        assertEquals(SharedModelConfig.MODEL_SOURCE_LLM_AUDIT_MODEL, resolved.getModelNameSource());
        // 快照空串按无覆盖处理
        assertEquals("glm-4.7", resolver.resolve("  ").getModel());
        // 快照模型优先且 nameSource=SNAPSHOT
        SharedModelConfig snap = resolver.resolve("glm-4.9", null, null);
        assertEquals("glm-4.9", snap.getModel());
        assertEquals(SharedModelConfig.MODEL_SOURCE_SNAPSHOT, snap.getModelNameSource());
    }

    @Test
    void sharedMissingEndpointFailsFastWithStableErrorCode() {
        when(configService.get()).thenReturn(config("SHARED"));
        SharedModelConfig noEndpoint = shared("", LlmProtocol.OPENAI_COMPATIBLE, "m");
        when(store.readSharedForSkill()).thenReturn(noEndpoint);
        // readShared 层已做默认端点补齐：显式抹掉 endpoint 模拟 openai_api_compatible 无默认
        SharedModelConfig resolved = resolver.resolve(null);
        assertFalse(resolved.isOk());
        assertEquals(ErrorCode.SHARED_ENDPOINT_MISSING.getCode(), resolved.getErrorCode());
        assertTrue(resolved.getMessage().contains("模型与密钥"));
    }

    @Test
    void sharedUnmappedProtocolFailsFastWithAlias() {
        when(configService.get()).thenReturn(config("SHARED"));
        SharedModelConfig unmapped = shared("https://h/v1", null, "m");
        unmapped.setProviderId("");
        when(store.readSharedForSkill()).thenReturn(unmapped);
        SharedModelConfig resolved = resolver.resolve(null);
        assertFalse(resolved.isOk());
        assertEquals(ErrorCode.SHARED_PROVIDER_UNSUPPORTED.getCode(), resolved.getErrorCode());
        assertTrue(resolved.getMessage().contains("tongyi"));
        assertTrue(resolved.getMessage().contains("暂不支持"));
    }

    @Test
    void sharedMissingModelFailsFast() {
        when(configService.get()).thenReturn(config("SHARED"));
        when(store.readSharedForSkill()).thenReturn(shared("https://h/v1", LlmProtocol.OPENAI_COMPATIBLE, ""));
        when(store.readAuditModel()).thenReturn("");
        SharedModelConfig resolved = resolver.resolve(null);
        assertFalse(resolved.isOk());
        assertEquals(ErrorCode.ENGINE_MODEL_UNRESOLVED.getCode(), resolved.getErrorCode());
    }

    @Test
    void snapshotProviderMismatchRejected() {
        when(configService.get()).thenReturn(config("SHARED"));
        SharedModelConfig shared = shared("https://h/v1", LlmProtocol.OPENAI_COMPATIBLE, "glm-4.7");
        shared.setProviderId("zhipuai");
        shared.setProviderBinding(SharedModelConfigStore.providerBinding("zhipuai", "https://h/v1"));
        when(store.readSharedForSkill()).thenReturn(shared);
        // snapshot provider 归一化后 providerId 不同 → SNAPSHOT_PROVIDER_MISMATCH
        SharedModelConfig mismatch = resolver.resolve("glm-4.7", "tongyi", null);
        assertFalse(mismatch.isOk());
        assertEquals(ErrorCode.SNAPSHOT_PROVIDER_MISMATCH.getCode(), mismatch.getErrorCode());
        // 同 providerId + 绑定一致 → 通过且 providerCheck=OK
        SharedModelConfig ok = resolver.resolve("glm-4.7", "langgenius/zhipuai/zhipuai",
                SharedModelConfigStore.providerBinding("zhipuai", "https://h/v1"));
        assertTrue(ok.isOk());
        assertEquals("OK", ok.getProviderCheck());
        // 同 providerId 但绑定指纹不同（端点变更）→ 拒绝
        SharedModelConfig stale = resolver.resolve("glm-4.7", "zhipuai", "deadbeef");
        assertFalse(stale.isOk());
        assertEquals(ErrorCode.SNAPSHOT_PROVIDER_MISMATCH.getCode(), stale.getErrorCode());
    }

    @Test
    void sharedKeyDecryptFailureDetected() {
        when(configService.get()).thenReturn(config("SHARED"));
        SharedModelConfig shared = shared("https://h/v1", LlmProtocol.OPENAI_COMPATIBLE, "m");
        shared.setApiKeyConfigured(true);
        shared.setApiKey(""); // ENC 存在但解密为空（密钥轮换）
        when(store.readSharedForSkill()).thenReturn(shared);
        SharedModelConfig resolved = resolver.resolve(null);
        assertFalse(resolved.isOk());
        assertEquals(ErrorCode.SHARED_KEY_DECRYPT_FAILED.getCode(), resolved.getErrorCode());
    }

    @Test
    void dedicatedUsesIndependentProfileAndIgnoresSnapshot() {
        SkillEngineConfig dedicated = config("DEDICATED");
        dedicated.setSkillProtocol("ANTHROPIC");
        dedicated.setSkillEndpoint("https://api.anthropic.com");
        dedicated.setSkillModel("claude-sonnet-4");
        when(configService.get()).thenReturn(dedicated);
        when(configService.isSkillEngineReady(dedicated)).thenReturn(true);
        when(configService.decryptApiKey(dedicated)).thenReturn("sk-a");

        SharedModelConfig resolved = resolver.resolve("other-model");
        assertTrue(resolved.isOk());
        assertEquals("DEDICATED", resolved.getSource());
        assertEquals(LlmProtocol.ANTHROPIC, resolved.getProtocol());
        assertEquals("claude-sonnet-4", resolved.getModel());
        assertEquals("sk-a", resolved.getApiKey());
    }

    @Test
    void dedicatedIncompleteFailsFast() {
        SkillEngineConfig dedicated = config("DEDICATED");
        when(configService.get()).thenReturn(dedicated);
        when(configService.isSkillEngineReady(dedicated)).thenReturn(false);
        assertFalse(resolver.resolve(null).isOk());
    }

    @Test
    void blankSourceDefaultsToShared() {
        when(configService.get()).thenReturn(config(null));
        when(store.readSharedForSkill()).thenReturn(shared("https://h/v1", LlmProtocol.OPENAI_COMPATIBLE, "m1"));
        assertTrue(resolver.resolve(null).isOk());
    }
}
