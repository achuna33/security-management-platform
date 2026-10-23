package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.entity.AiProviderEntry;
import com.codeaudit.code_audit_backend.entity.AiPurposeBinding;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.security.JwtProperties;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

/**
 * findBindingByModelName（快照跨供应商保护）：按模型名在用途绑定中反查归属条目，
 * 供解析器在快照模型不属于共享底座时整体切换端点/密钥（AVUL-SAST-00016737：
 * deepseek 模型名打到智谱端点 → 400 模型不存在）。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SharedModelConfigStoreBindingLookupTest {

    @Mock
    private EnvVariableRepository envRepo;

    @Mock
    private AiModelRouter router;

    private final Map<String, EnvVariable> store = new HashMap<>();
    private SharedModelConfigStore sharedStore;

    @BeforeEach
    void setUp() {
        store.clear();
        when(envRepo.findByVarName(anyString()))
                .thenAnswer(inv -> Optional.ofNullable(store.get(inv.getArgument(0))));
        when(envRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(router.resolveQuietly(any(AiPurpose.class))).thenReturn(null);
        JwtProperties jwtProperties = new JwtProperties();
        jwtProperties.setSecret("unit-test-binding-lookup-secret-0123456789ab");
        SecurityAgentSecretCipher cipher = new SecurityAgentSecretCipher(jwtProperties);
        cipher.initialize();
        sharedStore = new SharedModelConfigStore(envRepo, cipher, router);
    }

    private static AiModelRouter.Resolution resolution(AiPurpose purpose, String model,
                                                       String endpoint, String apiKey) {
        AiProviderEntry entry = new AiProviderEntry();
        entry.setEntryName(purpose.name() + "-entry");
        entry.setProtocol("openai_api_compatible");
        entry.setProviderAlias("deepseek");
        entry.setEndpoint(endpoint);
        entry.setEnabled(true);
        AiPurposeBinding binding = new AiPurposeBinding();
        binding.setModelName(model);
        binding.setEnabled(true);
        AiModelRouter.Resolution resolution = new AiModelRouter.Resolution();
        resolution.setOk(true);
        resolution.setPurpose(purpose);
        resolution.setBinding(binding);
        resolution.setEntry(entry);
        resolution.setProtocol(LlmProtocol.OPENAI_COMPATIBLE);
        resolution.setApiKeyConfigured(true);
        resolution.setApiKey(apiKey);
        return resolution;
    }

    @Test
    void findsEntryOwningModelAcrossPurposes() {
        when(router.resolveQuietly(AiPurpose.AUDIT_LLM))
                .thenReturn(resolution(AiPurpose.AUDIT_LLM, "glm-5.3",
                        "https://open.bigmodel.cn/api/paas/v4", "sk-glm"));
        when(router.resolveQuietly(AiPurpose.RAG_LLM))
                .thenReturn(resolution(AiPurpose.RAG_LLM, "deepseek-flash",
                        "https://api.deepseek.com/v1", "sk-ds"));

        SharedModelConfig owner = sharedStore.findBindingByModelName("deepseek-flash");
        assertEquals("https://api.deepseek.com/v1", owner.getEndpoint(), "应命中 RAG 绑定所属条目");
        assertEquals("sk-ds", owner.getApiKey());
        assertEquals("deepseek-flash", owner.getModel());

        SharedModelConfig audit = sharedStore.findBindingByModelName("glm-5.3");
        assertEquals("https://open.bigmodel.cn/api/paas/v4", audit.getEndpoint(), "审计模型命中 AUDIT 绑定");

        assertNull(sharedStore.findBindingByModelName("not-bound-anywhere"), "未绑定模型返回 null");
        assertNull(sharedStore.findBindingByModelName("  "), "空白模型名返回 null");
    }

    @Test
    void auditPurposeWinsOnDuplicateModelName() {
        // 同名模型同时出现在 AUDIT 与 RAG 绑定 → 按确定性顺序取 AUDIT_LLM
        when(router.resolveQuietly(AiPurpose.AUDIT_LLM))
                .thenReturn(resolution(AiPurpose.AUDIT_LLM, "same-model",
                        "https://audit-lane.example/v1", "sk-a"));
        when(router.resolveQuietly(AiPurpose.RAG_LLM))
                .thenReturn(resolution(AiPurpose.RAG_LLM, "same-model",
                        "https://rag-lane.example/v1", "sk-r"));

        SharedModelConfig owner = sharedStore.findBindingByModelName("same-model");
        assertEquals("https://audit-lane.example/v1", owner.getEndpoint());
        assertEquals("sk-a", owner.getApiKey());
    }
}
