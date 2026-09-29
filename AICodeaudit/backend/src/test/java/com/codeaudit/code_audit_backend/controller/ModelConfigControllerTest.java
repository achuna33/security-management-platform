package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.AiProviderEntryRepository;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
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
    private AiModelRouter router;
    private ProjectConfigService projectConfigService;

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
        router = mock(AiModelRouter.class);
        when(router.resolveQuietly(any())).thenReturn(null);
        AiProviderRegistryService registryService = mock(AiProviderRegistryService.class);
        when(registryService.hasAnyEntry()).thenReturn(false);
        AiProviderEntryRepository entryRepo = mock(AiProviderEntryRepository.class);
        AiModelRegistryCompatService compat =
                new AiModelRegistryCompatService(router, registryService, entryRepo, envRepo);
        projectConfigService = mock(ProjectConfigService.class);
        controller = new ModelConfigController(envRepo, compat, router, projectConfigService);
    }

    @Test
    void getAvailableModelsUsesLocalConfiguredAuditModel() {
        List<Map<String, String>> models = controller.getAvailableModels("llm").getBody();
        assertEquals(1, models.size());
        assertEquals("gpt-4o-mini", models.get(0).get("value"));
    }

    @Test
    void getConfigKeepsLegacyResponseShape() {
        Map<String, String> cfg = controller.getConfig(null).getBody();
        assertEquals("", cfg.get("llmModelRag"));
        assertEquals("gpt-4o-mini", cfg.get("llmModelAudit"));
        assertEquals("", cfg.get("embeddingModel"));
        assertEquals("", cfg.get("embeddingProvider"));
    }

    @Test
    void getConfigWithProjectIdReturnsEffectiveValues() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setAiAuditModel("deepseek-chat");
        config.setAiRagModel("qwen-max");
        when(projectConfigService.getProjectConfigByProjectId(7L)).thenReturn(config);

        Map<String, String> cfg = controller.getConfig(7L).getBody();
        assertEquals("deepseek-chat", cfg.get("llmModelAudit"));
        assertEquals("qwen-max", cfg.get("llmModelRag"));
        // 未覆盖的槽位回落系统值
        assertEquals("", cfg.get("embeddingModel"));
    }

    @Test
    void getModelOptionsListsSavedModelsPerSlot() {
        Map<String, Object> options = controller.getModelOptions().getBody();
        @SuppressWarnings("unchecked")
        Map<String, Object> audit = (Map<String, Object>) options.get("audit");
        assertEquals("gpt-4o-mini", audit.get("defaultModel"));
        @SuppressWarnings("unchecked")
        List<Map<String, String>> rows = (List<Map<String, String>>) audit.get("options");
        assertEquals(1, rows.size());
        assertEquals("gpt-4o-mini", rows.get(0).get("model"));
        // 无 endpoint/key 字段（脱敏）
        assertEquals(false, rows.get(0).containsKey("endpoint"));
        assertEquals(false, rows.get(0).containsKey("apiKey"));
    }

    private static EnvVariable env(String name, String value) {
        EnvVariable variable = new EnvVariable();
        variable.setVarName(name);
        variable.setVarValue(value);
        variable.setEnabled(true);
        return variable;
    }
}
