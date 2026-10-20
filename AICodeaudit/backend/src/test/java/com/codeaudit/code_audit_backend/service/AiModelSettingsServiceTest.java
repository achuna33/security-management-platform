package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AiModelSettingsServiceTest {

    /** Dify Console 下线后允许写入的唯一键集合（历史模型键，供解析回退）。 */
    private static final Set<String> ALLOWED_WRITE_KEYS = new HashSet<String>(Arrays.asList(
            "DIFY_MODEL_API_KEY", "DIFY_MODEL_PROVIDER", "DIFY_MODEL_ENDPOINT", "DIFY_CUSTOM_MODEL_NAME",
            "DIFY_MODEL_TYPE", "DIFY_MODEL_MODE", "DIFY_LLM_MODEL_RAG", "DIFY_LLM_MODEL_AUDIT",
            "DIFY_EMBEDDING_MODEL", "DIFY_EMBEDDING_PROVIDER"));

    @Mock
    private EnvVariableRepository envVariableRepository;

    @Mock
    private SharedModelConfigStore sharedModelConfigStore;

    private AiModelSettingsService service;

    @BeforeEach
    void setUp() {
        when(envVariableRepository.findByVarName(anyString()))
                .thenReturn(Optional.<EnvVariable>empty());
        service = new AiModelSettingsService(envVariableRepository, sharedModelConfigStore,
                mock(SharedModelConfigResolver.class), mock(SkillEngineInvoker.class),
                mock(AiModelRegistryCompatService.class), mock(AiModelRouter.class));
    }

    @Test
    void getSettingsExposesOnlyLocalModelFields() {
        when(envVariableRepository.findByVarName("DIFY_MODEL_PROVIDER"))
                .thenReturn(Optional.of(env("DIFY_MODEL_PROVIDER", "openai_api_compatible")));
        when(envVariableRepository.findByVarName("DIFY_MODEL_ENDPOINT"))
                .thenReturn(Optional.of(env("DIFY_MODEL_ENDPOINT", "https://api.example.com/v1")));
        when(envVariableRepository.findByVarName("DIFY_LLM_MODEL_AUDIT"))
                .thenReturn(Optional.of(env("DIFY_LLM_MODEL_AUDIT", "gpt-4o-mini")));

        AiModelSettingsDTO settings = service.getSettings();

        assertEquals("openai_api_compatible", settings.getProvider());
        assertEquals("https://api.example.com/v1", settings.getModelEndpoint());
        assertEquals("gpt-4o-mini", settings.getLlmModelAudit());
    }

    @Test
    void updateSettingsDoesNotPersistLegacyDifyConsoleKeys() {
        AiModelSettingsUpdateDTO update = new AiModelSettingsUpdateDTO();
        update.setProvider("openai_api_compatible");
        update.setModelEndpoint("https://api.example.com/v1");
        update.setModelApiKey("sk-test");

        service.updateSettings(update);

        ArgumentCaptor<EnvVariable> captor = ArgumentCaptor.forClass(EnvVariable.class);
        verify(envVariableRepository, atLeastOnce()).save(captor.capture());
        for (EnvVariable saved : captor.getAllValues()) {
            assertTrue(ALLOWED_WRITE_KEYS.contains(saved.getVarName()),
                    "未预期的键写入（Console 专用键应已下线）: " + saved.getVarName());
            assertFalse(saved.getVarName().startsWith("Dify_"), saved.getVarName());
            assertFalse("DIFY_API_URL".equals(saved.getVarName()), saved.getVarName());
        }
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
    void listAvailableModelsReturnsConfiguredLocalModels() {
        EnvVariable audit = env("DIFY_LLM_MODEL_AUDIT", "deepseek-v4-flash");
        EnvVariable custom = env("DIFY_CUSTOM_MODEL_NAME", "qwen-plus");
        when(envVariableRepository.findByVarName("DIFY_LLM_MODEL_AUDIT")).thenReturn(Optional.of(audit));
        when(envVariableRepository.findByVarName("DIFY_CUSTOM_MODEL_NAME")).thenReturn(Optional.of(custom));

        List<Map<String, String>> models = service.listAvailableModels("llm");

        assertEquals(2, models.size());
        assertEquals("deepseek-v4-flash", models.get(0).get("value"));
        assertEquals("qwen-plus", models.get(1).get("value"));

        List<Map<String, String>> embeddings = service.listAvailableModels("text-embedding");
        assertTrue(embeddings.isEmpty());
    }

    private static EnvVariable env(String name, String value) {
        EnvVariable variable = new EnvVariable();
        variable.setVarName(name);
        variable.setVarValue(value);
        variable.setEnabled(true);
        return variable;
    }
}
