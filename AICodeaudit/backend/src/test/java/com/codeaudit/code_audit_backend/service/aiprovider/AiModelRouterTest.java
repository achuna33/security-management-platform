package com.codeaudit.code_audit_backend.service.aiprovider;

import com.codeaudit.code_audit_backend.entity.AiProviderEntry;
import com.codeaudit.code_audit_backend.entity.AiPurposeBinding;
import com.codeaudit.code_audit_backend.repository.AiProviderEntryRepository;
import com.codeaudit.code_audit_backend.repository.AiPurposeBindingRepository;
import com.codeaudit.code_audit_backend.security.JwtProperties;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * AiModelRouter 解析矩阵（§3.4 快速失败 + 稳定错误码）：
 * 绑定缺失/禁用、条目缺失/停用、协议不符（ADR-4）、端点缺失、密钥解密失败、正常解析。
 */
class AiModelRouterTest {

    private AiPurposeBindingRepository bindingRepository;
    private AiProviderEntryRepository entryRepository;
    private SecurityAgentSecretCipher cipher;
    private AiModelRouter router;
    private final Map<String, AiPurposeBinding> bindings = new HashMap<>();
    private final Map<Long, AiProviderEntry> entries = new HashMap<>();

    @BeforeEach
    void setUp() {
        bindingRepository = mock(AiPurposeBindingRepository.class);
        entryRepository = mock(AiProviderEntryRepository.class);
        JwtProperties jwtProperties = new JwtProperties();
        jwtProperties.setSecret("unit-test-ai-model-router-secret-0123456789abcdef");
        cipher = new SecurityAgentSecretCipher(jwtProperties);
        cipher.initialize();
        router = new AiModelRouter(bindingRepository, entryRepository, cipher);

        when(bindingRepository.findById(anyString()))
                .thenAnswer(inv -> Optional.ofNullable(bindings.get(inv.getArgument(0))));
        when(entryRepository.findById(any()))
                .thenAnswer(inv -> Optional.ofNullable(entries.get(inv.getArgument(0))));
    }

    private AiProviderEntry entry(long id, String protocol, String endpoint, boolean enabled, String apiKeyEnc) {
        AiProviderEntry entry = new AiProviderEntry();
        entry.setId(id);
        entry.setEntryName("条目" + id);
        entry.setProtocol(protocol);
        entry.setEndpoint(endpoint);
        entry.setEnabled(enabled);
        entry.setApiKeyEncrypted(apiKeyEnc);
        entries.put(id, entry);
        return entry;
    }

    private void bind(AiPurpose purpose, Long entryId, String model, boolean enabled) {
        AiPurposeBinding binding = new AiPurposeBinding();
        binding.setPurpose(purpose.name());
        binding.setEntryId(entryId);
        binding.setModelName(model);
        binding.setEnabled(enabled);
        bindings.put(purpose.name(), binding);
    }

    @Test
    void missingBindingFailsWithStableCode() {
        AiModelRouter.Resolution resolution = router.resolve(AiPurpose.AUDIT_LLM);
        assertFalse(resolution.isOk());
        assertEquals(ErrorCode.AI_PURPOSE_BINDING_MISSING, resolution.getErrorCode());
        assertTrue(resolution.getMessage().contains("模型与密钥"));
    }

    @Test
    void disabledBindingFails() {
        bind(AiPurpose.AUDIT_LLM, 1L, "m", false);
        AiModelRouter.Resolution resolution = router.resolve(AiPurpose.AUDIT_LLM);
        assertFalse(resolution.isOk());
        assertEquals(ErrorCode.AI_PURPOSE_BINDING_MISSING, resolution.getErrorCode());
    }

    @Test
    void missingEntryFails() {
        bind(AiPurpose.AUDIT_LLM, 404L, "m", true);
        AiModelRouter.Resolution resolution = router.resolve(AiPurpose.AUDIT_LLM);
        assertFalse(resolution.isOk());
        assertEquals(ErrorCode.AI_PROVIDER_ENTRY_MISSING, resolution.getErrorCode());
    }

    @Test
    void disabledEntryFails() {
        entry(1L, "OPENAI_COMPATIBLE", "https://e/v1", false, cipher.encrypt("sk-test"));
        bind(AiPurpose.AUDIT_LLM, 1L, "m", true);
        AiModelRouter.Resolution resolution = router.resolve(AiPurpose.AUDIT_LLM);
        assertFalse(resolution.isOk());
        assertEquals(ErrorCode.AI_PROVIDER_ENTRY_DISABLED, resolution.getErrorCode());
    }

    @Test
    void securityAgentRejectsNonDashscopeProtocol() {
        entry(1L, "OPENAI_COMPATIBLE", "https://e/v1", true, null);
        bind(AiPurpose.SECURITY_AGENT, 1L, "qwen-plus", true);
        AiModelRouter.Resolution resolution = router.resolve(AiPurpose.SECURITY_AGENT);
        assertFalse(resolution.isOk());
        assertEquals(ErrorCode.AI_PROVIDER_PROTOCOL_UNSUPPORTED, resolution.getErrorCode());
    }

    @Test
    void securityAgentAcceptsDashscope() {
        entry(1L, "DASHSCOPE", "https://dashscope.aliyuncs.com", true, cipher.encrypt("sk-x"));
        bind(AiPurpose.SECURITY_AGENT, 1L, "qwen-plus", true);
        AiModelRouter.Resolution resolution = router.resolve(AiPurpose.SECURITY_AGENT);
        assertTrue(resolution.isOk());
        assertEquals("qwen-plus", resolution.getBinding().getModelName());
        assertEquals("sk-x", resolution.getApiKey());
    }

    @Test
    void missingEndpointFails() {
        entry(1L, "OPENAI_COMPATIBLE", "", true, null);
        bind(AiPurpose.AUDIT_LLM, 1L, "m", true);
        AiModelRouter.Resolution resolution = router.resolve(AiPurpose.AUDIT_LLM);
        assertFalse(resolution.isOk());
        assertEquals(ErrorCode.SHARED_ENDPOINT_MISSING, resolution.getErrorCode());
    }

    @Test
    void brokenCiphertextYieldsEmptyKeyButOkResolution() {
        entry(1L, "OPENAI_COMPATIBLE", "https://e/v1", true, "not-a-cipher-text");
        bind(AiPurpose.AUDIT_LLM, 1L, "m", true);
        AiModelRouter.Resolution resolution = router.resolve(AiPurpose.AUDIT_LLM);
        assertTrue(resolution.isOk());
        assertTrue(resolution.isApiKeyConfigured());
        assertEquals("", resolution.getApiKey());
    }

    @Test
    void resolveQuietlyReturnsNullOnMissingBinding() {
        assertNull(router.resolveQuietly(AiPurpose.RAG_LLM));
    }

    @Test
    void providerBindingFingerprintIsStable() {
        AiProviderEntry entry = entry(1L, "DASHSCOPE", "https://dashscope.aliyuncs.com", true, null);
        entry.setProviderAlias("dashscope");
        String first = AiModelRouter.providerBindingOf(entry);
        assertEquals(first, AiModelRouter.providerBindingOf(entry));
        assertEquals(32, first.length());
    }
}
