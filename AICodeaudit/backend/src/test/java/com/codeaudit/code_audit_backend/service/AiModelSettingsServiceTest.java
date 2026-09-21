package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.mock.env.MockEnvironment;

import java.util.Optional;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AiModelSettingsServiceTest {

    @Mock
    private EnvVariableRepository envVariableRepository;

    private MockEnvironment environment;
    private AiModelSettingsService service;

    @BeforeEach
    void setUp() {
        environment = new MockEnvironment();
        when(envVariableRepository.findByVarName(anyString()))
                .thenReturn(Optional.<EnvVariable>empty());
        service = new AiModelSettingsService(envVariableRepository, environment,
                org.mockito.Mockito.mock(
                        com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore.class),
                org.mockito.Mockito.mock(
                        com.codeaudit.code_audit_backend.audit.ai.engine.AiModelConfigSyncStateService.class),
                org.mockito.Mockito.mock(
                        com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver.class),
                org.mockito.Mockito.mock(
                        com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker.class),
                org.mockito.Mockito.mock(
                        com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService.class),
                org.mockito.Mockito.mock(
                        com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter.class));
    }

    @Test
    void getSettingsUsesInstallationDifyUrl() {
        environment.setProperty("DIFY_API_URL", "http://dify-nginx/v1/chat-messages");

        AiModelSettingsDTO settings = service.getSettings();

        assertEquals("http://dify-nginx/v1/chat-messages", settings.getDifyApiUrl());
        assertEquals("http://dify-nginx", settings.getDifyBaseUrl());
    }

    @Test
    void updateSettingsDoesNotPersistLegacyDifyAddress() {
        environment.setProperty("DIFY_API_URL", "http://dify-nginx/v1/chat-messages");
        AiModelSettingsUpdateDTO update = new AiModelSettingsUpdateDTO();
        update.setDifyBaseUrl("http://incorrect-host");
        update.setDifyApiUrl("http://incorrect-host/v1/chat-messages");
        update.setSyncToDify(false);

        service.updateSettings(update);

        verify(envVariableRepository, never()).save(org.mockito.ArgumentMatchers.any(EnvVariable.class));
    }

    @Test
    void getSettingsConfiguredWhenEndpointKeyAndAuditModelPresent() {
        EnvVariable endpoint = env("DIFY_MODEL_ENDPOINT", "https://api.example.com/v1");
        EnvVariable key = env("DIFY_MODEL_API_KEY", "sk-test");
        EnvVariable audit = env("DIFY_LLM_MODEL_AUDIT", "gpt-4o-mini");
        when(envVariableRepository.findByVarName("DIFY_MODEL_ENDPOINT")).thenReturn(Optional.of(endpoint));
        when(envVariableRepository.findByVarName("DIFY_MODEL_API_KEY")).thenReturn(Optional.of(key));
        when(envVariableRepository.findByVarName("DIFY_LLM_MODEL_AUDIT")).thenReturn(Optional.of(audit));

        AiModelSettingsDTO settings = service.getSettings();

        assertTrue(settings.isConfigured());
        assertTrue(settings.isModelApiKeyConfigured());
    }

    @Test
    @MockitoSettings(strictness = Strictness.LENIENT)
    void everyAdvertisedProviderHasASupportedRuntimeProtocol() {
        for (Map<String, Object> provider : service.listProviders()) {
            String providerId = String.valueOf(provider.get("provider"));
            SharedModelConfigStore.ProviderMatch match = SharedModelConfigStore.matchProvider(providerId);
            assertNotNull(match, "Advertised provider has no runtime mapping: " + providerId);
            assertNotNull(match.protocol, "Advertised provider has no runtime protocol: " + providerId);
        }
    }

    @Test
    void getConsolePasswordForDisplayReturnsStoredPassword() {
        EnvVariable password = new EnvVariable();
        password.setVarName("Dify_Password");
        password.setVarValue("console-secret");
        password.setEnabled(true);
        when(envVariableRepository.findByVarName("Dify_Password")).thenReturn(Optional.of(password));

        Map<String, Object> result = service.getConsolePasswordForDisplay();

        assertTrue((Boolean) result.get("configured"));
        assertEquals("console-secret", result.get("password"));
    }

    private static EnvVariable env(String name, String value) {
        EnvVariable variable = new EnvVariable();
        variable.setVarName(name);
        variable.setVarValue(value);
        variable.setEnabled(true);
        return variable;
    }
}
