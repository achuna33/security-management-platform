package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.AiProviderEntryRepository;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiProviderRegistryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ModelConfigControllerTest {

    private ModelConfigController controller;

    @BeforeEach
    void setUp() {
        EnvVariableRepository envRepo = mock(EnvVariableRepository.class);
        when(envRepo.findByVarName(anyString())).thenAnswer(invocation -> {
            String key = invocation.getArgument(0);
            if ("DIFY_LLM_MODEL_AUDIT".equals(key)) {
                return Optional.of(env("DIFY_LLM_MODEL_AUDIT", "gpt-4o-mini"));
            }
            return Optional.empty();
        });
        // 真实兼容层 + mock 依赖（registryActive=false）：走旧 env 读路径，验证契约不变
        AiModelRouter router = mock(AiModelRouter.class);
        when(router.resolveQuietly(any())).thenReturn(null);
        AiProviderRegistryService registryService = mock(AiProviderRegistryService.class);
        when(registryService.hasAnyEntry()).thenReturn(false);
        AiProviderEntryRepository entryRepo = mock(AiProviderEntryRepository.class);
        AiModelRegistryCompatService compat =
                new AiModelRegistryCompatService(router, registryService, entryRepo, envRepo);
        controller = new ModelConfigController(envRepo, compat);
    }

    @Test
    void getAvailableModelsUsesLocalConfiguredAuditModel() {
        List<Map<String, String>> models = controller.getAvailableModels("llm").getBody();
        assertEquals(1, models.size());
        assertEquals("gpt-4o-mini", models.get(0).get("value"));
    }

    @Test
    void getConfigKeepsLegacyResponseShape() {
        Map<String, String> cfg = controller.getConfig().getBody();
        assertEquals("", cfg.get("llmModelRag"));
        assertEquals("gpt-4o-mini", cfg.get("llmModelAudit"));
        assertEquals("", cfg.get("embeddingModel"));
        assertEquals("", cfg.get("embeddingProvider"));
    }

    private static EnvVariable env(String name, String value) {
        EnvVariable variable = new EnvVariable();
        variable.setVarName(name);
        variable.setVarValue(value);
        variable.setEnabled(true);
        return variable;
    }
}
