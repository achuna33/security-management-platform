package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.agent.InProcessSecurityAgentReviewer;
import com.codeaudit.code_audit_backend.agent.SecurityAgentReviewerStatus;
import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.AiProviderEntry;
import com.codeaudit.code_audit_backend.entity.AiPurposeBinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentModelConfig;
import com.codeaudit.code_audit_backend.repository.SecurityAgentModelConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SecurityAgentModelSettingsServiceTest {

    @Mock
    private SecurityAgentModelConfigRepository repository;
    @Mock
    private SecurityAgentSecretCipher secretCipher;
    @Mock
    private AiModelRouter aiModelRouter;
    @Mock
    private InProcessSecurityAgentReviewer reviewer;

    private SecurityAgentModelSettingsService service;

    @BeforeEach
    void setUp() {
        service = new SecurityAgentModelSettingsService(repository, secretCipher,
                aiModelRouter, reviewer);
        when(reviewer.probe()).thenReturn(SecurityAgentReviewerStatus.builder()
                .state("UP")
                .summary("进程内复核就绪")
                .build());
    }

    @Test
    void savesOnlyEncryptedApiKeyWithoutPlaintextLeak() {
        when(repository.findTopByOrderByIdAsc()).thenReturn(Optional.empty());
        when(secretCipher.encrypt("dashscope-secret")).thenReturn("v1:encrypted-payload");
        when(secretCipher.decrypt("v1:encrypted-payload")).thenReturn("dashscope-secret");
        when(repository.save(any(SecurityAgentModelConfig.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        SecurityAgentModelSettingsUpdateDTO update = new SecurityAgentModelSettingsUpdateDTO();
        update.setProvider("DASHSCOPE");
        update.setEndpoint("https://dashscope.aliyuncs.com");
        update.setApiKey("dashscope-secret");
        update.setModelName("qwen-plus");
        SecurityAgentModelSettingsDTO result = service.updateSettings(update);

        ArgumentCaptor<SecurityAgentModelConfig> stored =
                ArgumentCaptor.forClass(SecurityAgentModelConfig.class);
        verify(repository).save(stored.capture());
        assertEquals("v1:encrypted-payload", stored.getValue().getApiKeyEncrypted());
        assertFalse(stored.getValue().getApiKeyEncrypted().contains("dashscope-secret"));
        assertTrue(result.isApiKeyConfigured());
        assertEquals("********", result.getApiKeyMasked());
        assertEquals("UP", result.getReviewerStatus().getState(), "保存后状态来自进程内探针");
    }

    @Test
    void blankApiKeyPreservesExistingEncryptedValue() {
        SecurityAgentModelConfig existing = new SecurityAgentModelConfig();
        existing.setEndpoint("https://dashscope.aliyuncs.com");
        existing.setModelName("qwen-plus");
        existing.setApiKeyEncrypted("v1:existing");
        when(repository.findTopByOrderByIdAsc()).thenReturn(Optional.of(existing));
        when(secretCipher.decrypt("v1:existing")).thenReturn("existing-secret");
        when(repository.save(existing)).thenReturn(existing);

        SecurityAgentModelSettingsUpdateDTO update = new SecurityAgentModelSettingsUpdateDTO();
        update.setApiKey("  ");
        service.updateSettings(update);

        assertEquals("v1:existing", existing.getApiKeyEncrypted());
    }

    @Test
    void auditBindingTakesPrecedenceOverLocalTableModel() {
        AiPurposeBinding binding = new AiPurposeBinding();
        binding.setEntryId(5L);
        binding.setModelName("qwen-plus");
        AiProviderEntry entry = new AiProviderEntry();
        entry.setEndpoint("https://dashscope.aliyuncs.com");
        entry.setEnabled(true);
        AiModelRouter.Resolution resolution = new AiModelRouter.Resolution();
        resolution.setOk(true);
        resolution.setBinding(binding);
        resolution.setEntry(entry);
        resolution.setApiKeyConfigured(true);
        resolution.setApiKey("plain-only-in-memory");

        SecurityAgentModelConfig local = new SecurityAgentModelConfig();
        local.setEndpoint("https://legacy-local.example.com");
        local.setModelName("legacy-model");
        when(repository.findTopByOrderByIdAsc()).thenReturn(Optional.of(local));
        when(aiModelRouter.resolveQuietly(AiPurpose.AUDIT_LLM)).thenReturn(resolution);
        when(repository.save(any(SecurityAgentModelConfig.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        SecurityAgentModelSettingsUpdateDTO update = new SecurityAgentModelSettingsUpdateDTO();
        update.setEndpoint("https://new-endpoint.example.com");
        update.setModelName("qwen-max");
        SecurityAgentModelSettingsDTO result = service.updateSettings(update);

        assertEquals("https://dashscope.aliyuncs.com", result.getEndpoint(),
                "生效端点来自代码审计绑定，本表不被写改");
        assertEquals("qwen-plus", result.getModelName(),
                "生效模型来自代码审计绑定，本表不被写改");
        assertEquals("https://legacy-local.example.com", local.getEndpoint(),
                "绑定可用时模型字段写入不落本表");
    }
}
