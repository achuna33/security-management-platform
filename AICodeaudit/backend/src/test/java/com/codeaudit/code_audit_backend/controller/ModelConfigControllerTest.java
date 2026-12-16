package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.entity.AiProviderEntry;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.AiProviderEntryRepository;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiProviderRegistryService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ModelConfigControllerTest {

    private ModelConfigController controller;
    private AiModelRouter router;
    private ProjectConfigService projectConfigService;
    private AiProviderRegistryService registryService;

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
        registryService = mock(AiProviderRegistryService.class);
        when(registryService.hasAnyEntry()).thenReturn(false);
        AiProviderEntryRepository entryRepo = mock(AiProviderEntryRepository.class);
        AiModelRegistryCompatService compat =
                new AiModelRegistryCompatService(router, registryService, entryRepo, envRepo);
        projectConfigService = mock(ProjectConfigService.class);
        controller = new ModelConfigController(envRepo, compat, router, projectConfigService, registryService);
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

    @Test
    void getLiveModelOptionsRejectsUnknownSlot() {
        ResponseEntity<Map<String, Object>> response = controller.getLiveModelOptions("chat");
        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertEquals(false, response.getBody().get("success"));
        verify(registryService, never()).listEntryModels(any());
    }

    @Test
    void getLiveModelOptionsReportsMissingBindingWithoutCallingProvider() {
        ResponseEntity<Map<String, Object>> response = controller.getLiveModelOptions("embedding");
        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals(false, response.getBody().get("success"));
        assertTrue(String.valueOf(response.getBody().get("message")).contains("RAG 嵌入模型"));
        verify(registryService, never()).listEntryModels(any());
    }

    @Test
    void getLiveModelOptionsMapsSlotsToTheirBoundEntries() {
        when(router.resolveQuietly(AiPurpose.AUDIT_LLM)).thenReturn(resolvedEntry(1L, "GLM"));
        when(router.resolveQuietly(AiPurpose.RAG_LLM)).thenReturn(resolvedEntry(2L, "DeepSeek"));
        when(router.resolveQuietly(AiPurpose.RAG_EMBEDDING)).thenReturn(resolvedEntry(3L, "Ollama"));
        when(registryService.listEntryModels(any())).thenReturn(fetched(Collections.singletonList("m")));

        controller.getLiveModelOptions("audit");
        controller.getLiveModelOptions("rag");
        controller.getLiveModelOptions(" embedding ");

        verify(registryService).listEntryModels(1L);
        verify(registryService).listEntryModels(2L);
        verify(registryService).listEntryModels(3L);
    }

    @Test
    void getLiveModelOptionsReturnsModelsFromBoundEntryWithoutSensitiveFields() {
        when(router.resolveQuietly(AiPurpose.AUDIT_LLM)).thenReturn(resolvedEntry(3L, "GLM"));
        when(registryService.listEntryModels(3L)).thenReturn(fetched(Arrays.asList("glm-4.5", "glm-5.3")));

        Map<String, Object> body = controller.getLiveModelOptions("audit").getBody();

        assertEquals(true, body.get("success"));
        assertEquals(Arrays.asList("glm-4.5", "glm-5.3"), body.get("models"));
        assertEquals(2, body.get("count"));
        assertEquals("GLM", body.get("entryName"));
        // 仅模型名与条目名：不下发条目 id / endpoint / API Key
        assertFalse(body.containsKey("entryId"));
        assertFalse(body.containsKey("endpoint"));
        assertFalse(body.containsKey("apiKey"));
    }

    @Test
    void getLiveModelOptionsPropagatesProviderFailure() {
        when(router.resolveQuietly(AiPurpose.RAG_LLM)).thenReturn(resolvedEntry(2L, "Ollama"));
        Map<String, Object> failed = new LinkedHashMap<>();
        failed.put("success", false);
        failed.put("message", "拉取模型列表失败：连接超时");
        when(registryService.listEntryModels(2L)).thenReturn(failed);

        Map<String, Object> body = controller.getLiveModelOptions("rag").getBody();

        assertEquals(false, body.get("success"));
        assertEquals("拉取模型列表失败：连接超时", body.get("message"));
        assertEquals(Collections.emptyList(), body.get("models"));
    }

    private static AiModelRouter.Resolution resolvedEntry(Long id, String entryName) {
        AiProviderEntry entry = new AiProviderEntry();
        entry.setId(id);
        entry.setEntryName(entryName);
        entry.setEndpoint("https://example.invalid/v1");
        entry.setApiKeyEncrypted("enc");
        AiModelRouter.Resolution resolution = new AiModelRouter.Resolution();
        resolution.setOk(true);
        resolution.setEntry(entry);
        return resolution;
    }

    private static Map<String, Object> fetched(List<String> models) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", true);
        result.put("models", models);
        result.put("count", models.size());
        return result;
    }

    private static EnvVariable env(String name, String value) {
        EnvVariable variable = new EnvVariable();
        variable.setVarName(name);
        variable.setVarValue(value);
        variable.setEnabled(true);
        return variable;
    }
}
