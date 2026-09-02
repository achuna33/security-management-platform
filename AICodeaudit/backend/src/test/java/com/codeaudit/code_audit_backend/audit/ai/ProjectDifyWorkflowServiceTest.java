package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementInDifyPolicy;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.DifyWorkflowSyncService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.core.env.Environment;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProjectDifyWorkflowServiceTest {

    @Mock
    private ProjectRepository projectRepository;

    @Mock
    private DifyWorkflowSyncService difyWorkflowSyncService;

    @Mock
    private EnvVariableRepository envVariableRepository;

    @Mock
    private Environment environment;

    @Mock
    private SupplementInDifyPolicy supplementInDifyPolicy;

    @InjectMocks
    private ProjectDifyWorkflowService projectDifyWorkflowService;

    @BeforeEach
    void defaultPolicyOff() {
        when(supplementInDifyPolicy.isEnabled(eq(1L))).thenReturn(false);
    }

    @Test
    void ensureReady_skipsWorkflowSyncWhenApiKeyExistsAndNoExplicitModelSelection() {
        Project project = projectWithApiKey();
        when(projectRepository.findById(1L)).thenReturn(Optional.of(project));

        String error = projectDifyWorkflowService.ensureReady(1L, null);

        assertNull(error);
        verify(difyWorkflowSyncService, never()).syncProjectBareDsl(eq(1L), eq(10L), eq(null));
        verify(difyWorkflowSyncService, never())
                .syncProjectDatasetDsl(eq(1L), eq(10L), eq("dataset-1"), eq(null));
    }

    @Test
    void ensureReady_forceSyncWhenSupplementPolicyEnabledEvenIfApiKeyExists() {
        Project project = projectWithApiKey();
        when(projectRepository.findById(1L)).thenReturn(Optional.of(project));
        when(supplementInDifyPolicy.isEnabled(1L)).thenReturn(true);
        when(environment.getProperty("DIFY_LLM_MODEL_AUDIT")).thenReturn("glm-4.7");
        when(difyWorkflowSyncService.syncProjectDatasetDsl(eq(1L), eq(10L), eq("dataset-1"), eq(null)))
                .thenReturn(successResult());

        String error = projectDifyWorkflowService.ensureReady(1L, null);

        assertNull(error);
        verify(difyWorkflowSyncService).syncProjectDatasetDsl(eq(1L), eq(10L), eq("dataset-1"), eq(null));
    }

    @Test
    void ensureReady_resyncsWorkflowWhenApiKeyExistsButModelSelectionChanges() {
        Project project = projectWithApiKey();
        when(projectRepository.findById(1L)).thenReturn(Optional.of(project));
        when(difyWorkflowSyncService.syncProjectDatasetDsl(eq(1L), eq(10L), eq("dataset-1"), eq(modelSnapshot())))
                .thenReturn(successResult());

        String error = projectDifyWorkflowService.ensureReady(1L, modelSnapshot());

        assertNull(error);
        verify(difyWorkflowSyncService).syncProjectDatasetDsl(eq(1L), eq(10L), eq("dataset-1"), eq(modelSnapshot()));
    }

    @Test
    void ensureReady_returnsSyncErrorWhenExplicitModelResyncFails() {
        Project project = projectWithApiKey();
        when(projectRepository.findById(1L)).thenReturn(Optional.of(project));
        when(difyWorkflowSyncService.syncProjectDatasetDsl(eq(1L), eq(10L), eq("dataset-1"), eq(modelSnapshot())))
                .thenReturn(failureResult("当前选用的模型「glm-4.7」同步失败"));

        String error = projectDifyWorkflowService.ensureReady(1L, modelSnapshot());

        assertEquals("当前选用的模型「glm-4.7」同步失败", error);
        verify(difyWorkflowSyncService).syncProjectDatasetDsl(eq(1L), eq(10L), eq("dataset-1"), eq(modelSnapshot()));
    }

    private Project projectWithApiKey() {
        Project project = new Project();
        project.setId(1L);
        project.setSystemId(10L);
        project.setDifyApiKey("project-api-key");
        project.setRagDatasetId("dataset-1");
        return project;
    }

    private HitDefectAuditModelSnapshot modelSnapshot() {
        return HitDefectAuditModelSnapshot.builder()
                .llmModelAudit("glm-4.7")
                .llmModelAuditProvider("langgenius/zhipuai/zhipuai")
                .llmModelRag("glm-4.7")
                .llmModelRagProvider("langgenius/zhipuai/zhipuai")
                .build();
    }

    private Map<String, Object> successResult() {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("success", true);
        result.put("dslFlavor", "supplement");
        return result;
    }

    private Map<String, Object> failureResult(String message) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("success", false);
        result.put("message", message);
        result.put("difyImport", Collections.singletonMap("message", message));
        return result;
    }
}
