package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.agent.SecurityAgentReviewerConfigClient;
import com.codeaudit.code_audit_backend.agent.SecurityAgentReviewerRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentReviewerConfigStatusDTO;
import com.codeaudit.code_audit_backend.model.SecurityAgentModelConfig;
import com.codeaudit.code_audit_backend.repository.SecurityAgentModelConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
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
    private SecurityAgentReviewerConfigClient sidecarClient;
    @Mock
    private com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter aiModelRouter;
    @Mock
    private com.codeaudit.code_audit_backend.service.aiprovider.AiProviderRegistryService registryService;

    private SecurityAgentModelSettingsService service;

    @BeforeEach
    void setUp() {
        service = new SecurityAgentModelSettingsService(repository, secretCipher, sidecarClient,
                aiModelRouter, registryService);
    }

    @Test
    void savesOnlyEncryptedApiKeyAndSyncsPlaintextRuntimeValue() {
        when(repository.findTopByOrderByIdAsc()).thenReturn(Optional.empty());
        when(secretCipher.encrypt("dashscope-secret")).thenReturn("v1:encrypted-payload");
        when(secretCipher.decrypt("v1:encrypted-payload")).thenReturn("dashscope-secret");
        when(repository.save(any(SecurityAgentModelConfig.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        SecurityAgentReviewerConfigStatusDTO ready = new SecurityAgentReviewerConfigStatusDTO();
        ready.setState("READY");
        ready.setApiKeyConfigured(true);
        when(sidecarClient.update(any(SecurityAgentReviewerRuntimeConfig.class))).thenReturn(ready);

        SecurityAgentModelSettingsUpdateDTO update = new SecurityAgentModelSettingsUpdateDTO();
        update.setProvider("DASHSCOPE");
        update.setApiKey("dashscope-secret");
        update.setModelEnabled(true);
        update.setModelName("qwen-plus");
        SecurityAgentModelSettingsDTO result = service.updateSettings(update);

        ArgumentCaptor<SecurityAgentModelConfig> stored =
                ArgumentCaptor.forClass(SecurityAgentModelConfig.class);
        verify(repository).save(stored.capture());
        assertEquals("v1:encrypted-payload", stored.getValue().getApiKeyEncrypted());
        assertFalse(stored.getValue().getApiKeyEncrypted().contains("dashscope-secret"));

        ArgumentCaptor<SecurityAgentReviewerRuntimeConfig> runtime =
                ArgumentCaptor.forClass(SecurityAgentReviewerRuntimeConfig.class);
        verify(sidecarClient).update(runtime.capture());
        assertEquals("dashscope-secret", runtime.getValue().getApiKey());
        assertFalse(Boolean.TRUE.equals(runtime.getValue().getClearApiKey()));
        assertTrue(result.isApiKeyConfigured());
        assertEquals("********", result.getApiKeyMasked());
    }

    @Test
    void blankApiKeyPreservesExistingEncryptedValue() {
        SecurityAgentModelConfig existing = new SecurityAgentModelConfig();
        existing.setApiKeyEncrypted("v1:existing");
        when(repository.findTopByOrderByIdAsc()).thenReturn(Optional.of(existing));
        when(secretCipher.decrypt("v1:existing")).thenReturn("existing-secret");
        when(repository.save(existing)).thenReturn(existing);
        when(sidecarClient.update(any(SecurityAgentReviewerRuntimeConfig.class)))
                .thenReturn(new SecurityAgentReviewerConfigStatusDTO());

        SecurityAgentModelSettingsUpdateDTO update = new SecurityAgentModelSettingsUpdateDTO();
        update.setApiKey("  ");
        service.updateSettings(update);

        assertEquals("v1:existing", existing.getApiKeyEncrypted());
    }
}
