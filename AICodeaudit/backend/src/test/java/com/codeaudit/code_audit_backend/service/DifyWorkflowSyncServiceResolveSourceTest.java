package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditModelSnapshot;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementInDifyPolicy;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.core.env.Environment;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@ExtendWith(MockitoExtension.class)
class DifyWorkflowSyncServiceResolveSourceTest {

    @Mock
    private EnvVariableRepository envRepo;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private SystemRepository systemRepository;
    @Mock
    private Environment environment;

    private final SupplementInDifyPolicy policy = new SupplementInDifyPolicy();
    private DifyWorkflowSyncService service;

    @BeforeEach
    void setUp() {
        service = new DifyWorkflowSyncService(
                envRepo, projectRepository, systemRepository, environment, policy);
        policy.setGlobalEnabledForTests(false);
        policy.setProjectIdsRawForTests("");
    }

    @Test
    void resolveSourceDsl_defaultWhenPolicyOff() throws Exception {
        DifyWorkflowSyncService.ResolvedDslSource source = service.resolveSourceDsl(99L, null);
        assertNull(source.errorMessage);
        assertEquals(DifyWorkflowSyncService.DSL_FLAVOR_DEFAULT, source.flavor);
        assertNotNull(source.yamlText);
        assertTrue(source.yamlText.length() > 100);
    }

    @Test
    void resolveSourceDsl_supplementWhenProjectAllowlisted() throws Exception {
        policy.setProjectIdsRawForTests("42");
        HitDefectAuditModelSnapshot snapshot = HitDefectAuditModelSnapshot.builder()
                .llmModelAudit("glm-test")
                .llmModelAuditProvider("provider-a")
                .llmModelRag("rag-test")
                .llmModelRagProvider("provider-b")
                .build();

        DifyWorkflowSyncService.ResolvedDslSource source = service.resolveSourceDsl(42L, snapshot);
        assertNull(source.errorMessage, source.errorMessage);
        assertEquals(DifyWorkflowSyncService.DSL_FLAVOR_SUPPLEMENT, source.flavor);
        assertTrue(source.yamlText.contains("是否点名补码"));
        assertTrue(source.yamlText.contains("knowledge-retrieval"));
        assertTrue(source.yamlText.contains("glm-test"));
        assertTrue(source.yamlText.contains("rag-test"));
        assertTrue(!source.yamlText.contains("${AUDIT_LLM_MODEL}"));
    }

    @Test
    void renderDslPlaceholders_replacesAllModelSlots() {
        String rendered = service.renderDslPlaceholders(
                "a=${AUDIT_LLM_MODEL};p=${AUDIT_LLM_PROVIDER};r=${RAG_LLM_MODEL};rp=${RAG_LLM_PROVIDER}",
                HitDefectAuditModelSnapshot.builder()
                        .llmModelAudit("A")
                        .llmModelAuditProvider("AP")
                        .llmModelRag("R")
                        .llmModelRagProvider("RP")
                        .build());
        assertEquals("a=A;p=AP;r=R;rp=RP", rendered);
    }
}
