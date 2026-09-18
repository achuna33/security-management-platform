package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
        controller = new ModelConfigController(envRepo, new MockEnvironment());
    }

    @Test
    void getAvailableModelsUsesLocalConfiguredAuditModel() {
        List<Map<String, String>> models = controller.getAvailableModels("llm").getBody();
        assertEquals(1, models.size());
        assertEquals("gpt-4o-mini", models.get(0).get("value"));
    }

    private static EnvVariable env(String name, String value) {
        EnvVariable variable = new EnvVariable();
        variable.setVarName(name);
        variable.setVarValue(value);
        variable.setEnabled(true);
        return variable;
    }
}
