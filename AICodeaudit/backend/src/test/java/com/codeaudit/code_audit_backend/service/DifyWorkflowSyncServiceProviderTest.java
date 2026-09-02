package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditModelSnapshot;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementInDifyPolicy;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.env.Environment;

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
}
