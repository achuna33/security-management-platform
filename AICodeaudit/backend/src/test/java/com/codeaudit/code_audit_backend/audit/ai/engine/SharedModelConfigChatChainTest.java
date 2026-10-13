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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * chat 模型解析链（chat-batch-quota-priority §7 方案 C）：
 * CHAT_LLM 专用绑定优先；未绑定回落 RAG_LLM → AUDIT_LLM → 旧中性键（未配置零感知）。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SharedModelConfigChatChainTest {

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
        jwtProperties.setSecret("unit-test-chat-chain-secret-0123456789abcdef");
        SecurityAgentSecretCipher cipher = new SecurityAgentSecretCipher(jwtProperties);
        cipher.initialize();
        sharedStore = new SharedModelConfigStore(envRepo, cipher, router);
    }

    private static AiModelRouter.Resolution resolution(AiPurpose purpose, String model, String endpoint) {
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
        resolution.setApiKey("sk-test");
        return resolution;
    }

    @Test
    void chatBindingWinsWhenConfigured() {
        when(router.resolveQuietly(AiPurpose.CHAT_LLM))
                .thenReturn(resolution(AiPurpose.CHAT_LLM, "glm-4.7-chat", "https://chat-lane.example/v1"));
        when(router.resolveQuietly(AiPurpose.RAG_LLM))
                .thenReturn(resolution(AiPurpose.RAG_LLM, "rag-model", "https://rag.example/v1"));

        SharedModelConfig config = sharedStore.readSharedForChat();
        assertEquals("glm-4.7-chat", config.getModel(), "CHAT_LLM 绑定优先");
        assertEquals("https://chat-lane.example/v1", config.getEndpoint(), "端点应来自 CHAT_LLM 条目（独立通道）");
    }

    @Test
    void unboundChatFallsBackToRagUnchanged() {
        when(router.resolveQuietly(AiPurpose.RAG_LLM))
                .thenReturn(resolution(AiPurpose.RAG_LLM, "rag-model", "https://rag.example/v1"));

        SharedModelConfig config = sharedStore.readSharedForChat();
        assertEquals("rag-model", config.getModel(), "CHAT_LLM 未绑定应回落 RAG_LLM（历史行为）");
        assertEquals("https://rag.example/v1", config.getEndpoint());
    }

    @Test
    void unboundChatAndRagFallsBackToAudit() {
        when(router.resolveQuietly(AiPurpose.AUDIT_LLM))
                .thenReturn(resolution(AiPurpose.AUDIT_LLM, "audit-model", "https://audit.example/v1"));

        SharedModelConfig config = sharedStore.readSharedForChat();
        assertEquals("audit-model", config.getModel(), "CHAT/RAG 均未绑定应回落 AUDIT_LLM");
        assertEquals("https://audit.example/v1", config.getEndpoint());
    }

    @Test
    void nothingBoundFallsBackToLegacyKeys() {
        // 全未绑定 → 旧中性键（回滚通道）；不因新增枚举改变末梢行为
        EnvVariable ev = new EnvVariable();
        ev.setVarName("LLM_API_ENDPOINT");
        ev.setVarValue("https://legacy.example/v1");
        ev.setEnabled(true);
        store.put("LLM_API_ENDPOINT", ev);
        EnvVariable model = new EnvVariable();
        model.setVarName("LLM_AUDIT_MODEL");
        model.setVarValue("legacy-model");
        model.setEnabled(true);
        store.put("LLM_AUDIT_MODEL", model);

        SharedModelConfig config = sharedStore.readSharedForChat();
        assertEquals("legacy-model", config.getModel(), "全未绑定应回落旧中性键模型");
    }

    @Test
    void auditPathUnaffectedByChatPurpose() {
        // 审计读路径不经过 CHAT_LLM（批量行为零变化）
        when(router.resolveQuietly(AiPurpose.CHAT_LLM))
                .thenReturn(resolution(AiPurpose.CHAT_LLM, "glm-4.7-chat", "https://chat-lane.example/v1"));
        when(router.resolveQuietly(AiPurpose.AUDIT_LLM))
                .thenReturn(resolution(AiPurpose.AUDIT_LLM, "audit-model", "https://audit.example/v1"));

        SharedModelConfig audit = sharedStore.readSharedForSkill();
        assertEquals("audit-model", audit.getModel(), "审计路径不受 CHAT_LLM 绑定影响");
        SharedModelConfig chat = sharedStore.readSharedForChat();
        assertEquals("glm-4.7-chat", chat.getModel(), "chat 路径走独立通道");
    }
}
