package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.core.env.Environment;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class NativeAgentReadinessServiceTest {

    @Mock
    private ProjectRepository projectRepository;

    @Mock
    private EnvVariableRepository envVariableRepository;

    @Mock
    private Environment environment;

    @Mock
    private SharedModelConfigResolver modelConfigResolver;

    @Mock
    private com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService registryCompat;

    @Mock
    private com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService;

    @InjectMocks
    private NativeAgentReadinessService projectDifyWorkflowService;

    @Test
    void ensureReady_okWhenNativeModelResolves() {
        when(projectRepository.findById(1L)).thenReturn(Optional.of(project(1L)));
        SharedModelConfig ok = new SharedModelConfig();
        ok.setOk(true);
        ok.setModel("glm-4.7");
        when(modelConfigResolver.resolve(isNull(), isNull(), isNull())).thenReturn(ok);

        assertNull(projectDifyWorkflowService.ensureReady(1L, null));
    }

    @Test
    void ensureReady_returnsResolverMessageWhenModelMissing() {
        when(projectRepository.findById(1L)).thenReturn(Optional.of(project(1L)));
        when(modelConfigResolver.resolve(isNull(), isNull(), isNull()))
                .thenReturn(SharedModelConfig.fail(ErrorCode.ENGINE_MODEL_UNRESOLVED, "未配置模型"));

        assertEquals("未配置模型", projectDifyWorkflowService.ensureReady(1L, null));
    }

    @Test
    void getReadiness_readyWhenModelOk() {
        when(projectRepository.findById(1L)).thenReturn(Optional.of(project(1L)));
        SharedModelConfig ok = new SharedModelConfig();
        ok.setOk(true);
        ok.setModel("deepseek-v4-flash");
        when(modelConfigResolver.resolve(any(), any(), any())).thenReturn(ok);

        Map<String, Object> status = projectDifyWorkflowService.getReadiness(1L);
        assertTrue(Boolean.TRUE.equals(status.get("ready")));
        assertFalse(Boolean.TRUE.equals(status.get("needsEnsure")));
        assertEquals("NATIVE", status.get("engine"));
        assertEquals("deepseek-v4-flash", status.get("llmModelAudit"));
    }

    private Project project(long id) {
        Project project = new Project();
        project.setId(id);
        project.setSystemId(10L);
        return project;
    }
}
