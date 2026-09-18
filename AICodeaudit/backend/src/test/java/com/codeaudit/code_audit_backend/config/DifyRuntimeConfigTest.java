package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class DifyRuntimeConfigTest {

    @Test
    void runtimeDifyApiUrlOverridesDatabaseValue() {
        EnvVariableRepository repo = mock(EnvVariableRepository.class);
        MockEnvironment environment = new MockEnvironment();
        environment.setProperty("DIFY_API_URL", "http://runtime-host:5001/v1/chat-messages");
        when(repo.findByVarName(anyString())).thenAnswer(invocation -> {
            String key = invocation.getArgument(0);
            if ("DIFY_API_URL".equals(key)) {
                return Optional.of(env("DIFY_API_URL", "http://db-host:3000/v1/chat-messages"));
            }
            if ("DIFY_REPORT_API_URL".equals(key)) {
                return Optional.of(env("DIFY_REPORT_API_URL", "http://db-report-host:4000/v1/chat-messages"));
            }
            return Optional.empty();
        });

        assertEquals("http://runtime-host:5001/v1/chat-messages",
                EnvConfig.readDifyApiUrl(environment, repo));
        assertEquals("http://runtime-host:5001/v1/chat-messages",
                EnvConfig.readValue(environment, repo, "DIFY_API_URL", "http://fallback/v1/chat-messages"));
        assertEquals("http://runtime-host:5001/v1/chat-messages",
                DifyRuntimeConfig.readDifyApiUrl(environment, repo));
    }

    @Test
    void runtimeReportApiUrlOverridesDatabaseValue() {
        EnvVariableRepository repo = mock(EnvVariableRepository.class);
        MockEnvironment environment = new MockEnvironment();
        environment.setProperty("DIFY_REPORT_API_URL", "http://runtime-report-host:5001/v1/chat-messages");
        when(repo.findByVarName(anyString())).thenAnswer(invocation -> {
            String key = invocation.getArgument(0);
            if ("DIFY_REPORT_API_URL".equals(key)) {
                return Optional.of(env("DIFY_REPORT_API_URL", "http://db-report-host:4000/v1/chat-messages"));
            }
            return Optional.empty();
        });

        assertEquals("http://runtime-report-host:5001/v1/chat-messages",
                EnvConfig.readDifyReportApiUrl(environment, repo));
    }

    private static EnvVariable env(String name, String value) {
        EnvVariable env = new EnvVariable();
        env.setVarName(name);
        env.setVarValue(value);
        env.setEnabled(true);
        return env;
    }
}
