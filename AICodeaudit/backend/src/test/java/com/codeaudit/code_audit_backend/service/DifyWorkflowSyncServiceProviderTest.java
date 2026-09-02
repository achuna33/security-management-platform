package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditModelSnapshot;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementInDifyPolicy;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.env.Environment;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class DifyWorkflowSyncServiceProviderTest {

    private DifyWorkflowSyncService service;

    @BeforeEach
    void setUp() {
        EnvVariableRepository envRepo = mock(EnvVariableRepository.class);
        Environment environment = mock(Environment.class);
        when(environment.getProperty("DIFY_LLM_MODEL_AUDIT")).thenReturn("glm-4.7");
        when(environment.getProperty("DIFY_LLM_MODEL_RAG")).thenReturn("Qwen/Qwen3-0.5B");
        service = new DifyWorkflowSyncService(
                envRepo,
                mock(ProjectRepository.class),
                mock(SystemRepository.class),
                environment,
                new SupplementInDifyPolicy());
    }

    @Test
    void enrichModelSnapshot_usesExplicitProvidersWhenPresent() {
        HitDefectAuditModelSnapshot enriched = service.enrichModelSnapshot(
                HitDefectAuditModelSnapshot.builder()
                        .llmModelAudit("glm-4.7")
                        .llmModelAuditProvider("langgenius/zhipuai/zhipuai")
                        .llmModelRag("Qwen/Qwen3-0.5B")
                        .llmModelRagProvider("langgenius/modelscope/modelscope")
                        .build(),
                null,
                "http://localhost");
        assertEquals("langgenius/zhipuai/zhipuai", enriched.getLlmModelAuditProvider());
        assertEquals("langgenius/modelscope/modelscope", enriched.getLlmModelRagProvider());
    }

    @Test
    void renderDslPlaceholders_includesProviderFromSnapshot() {
        String rendered = service.renderDslPlaceholders(
                "provider: ${AUDIT_LLM_PROVIDER}\nname: ${AUDIT_LLM_MODEL}",
                HitDefectAuditModelSnapshot.builder()
                        .llmModelAudit("glm-4.7")
                        .llmModelAuditProvider("langgenius/zhipuai/zhipuai")
                        .build());
        assertTrue(rendered.contains("provider: langgenius/zhipuai/zhipuai"));
        assertTrue(rendered.contains("name: glm-4.7"));
    }

    @Test
    void patchLlmModels_updatesAllAuditModelBackedNodes() {
        Map<String, Object> root = new LinkedHashMap<>();
        Map<String, Object> workflow = new LinkedHashMap<>();
        Map<String, Object> graph = new LinkedHashMap<>();
        List<Object> nodes = new ArrayList<>();
        nodes.add(modelNode("代码审计大模型", "old-audit", "old-provider", "llm"));
        nodes.add(modelNode("补码再审大模型", "old-recheck", "old-provider", "llm"));
        nodes.add(modelNode("参数提取器", "glm-4.7", "langgenius/zhipuai/zhipuai", "parameter-extractor"));
        nodes.add(modelNode("再审参数提取（16字段）", "glm-4.7", "langgenius/zhipuai/zhipuai", "parameter-extractor"));
        nodes.add(modelNode("知识库生成大模型", "old-rag", "old-provider", "llm"));
        graph.put("nodes", nodes);
        workflow.put("graph", graph);
        root.put("workflow", workflow);

        service.patchLlmModels(root, HitDefectAuditModelSnapshot.builder()
                .llmModelAudit("new-audit")
                .llmModelAuditProvider("new-audit-provider")
                .llmModelRag("new-rag")
                .llmModelRagProvider("new-rag-provider")
                .build());

        assertNodeModel(nodes, 0, "new-audit", "new-audit-provider");
        assertNodeModel(nodes, 1, "new-audit", "new-audit-provider");
        assertNodeModel(nodes, 2, "new-audit", "new-audit-provider");
        assertNodeModel(nodes, 3, "new-audit", "new-audit-provider");
        assertNodeModel(nodes, 4, "new-rag", "new-rag-provider");
    }

    private static Map<String, Object> modelNode(String title, String name, String provider, String type) {
        Map<String, Object> model = new LinkedHashMap<>();
        model.put("name", name);
        model.put("provider", provider);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("title", title);
        data.put("type", type);
        data.put("model", model);
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("data", data);
        return node;
    }

    @SuppressWarnings("unchecked")
    private static void assertNodeModel(List<Object> nodes, int index, String name, String provider) {
        Map<String, Object> node = (Map<String, Object>) nodes.get(index);
        Map<String, Object> data = (Map<String, Object>) node.get("data");
        Map<String, Object> model = (Map<String, Object>) data.get("model");
        assertEquals(name, model.get("name"));
        assertEquals(provider, model.get("provider"));
    }
}
