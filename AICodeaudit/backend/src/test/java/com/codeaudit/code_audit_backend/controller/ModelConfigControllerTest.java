package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ModelConfigControllerTest {

    private EnvVariableRepository envRepo;
    private MockEnvironment environment;
    private HttpServer server;
    private ModelConfigController controller;

    @BeforeEach
    void setUp() throws Exception {
        envRepo = mock(EnvVariableRepository.class);
        environment = new MockEnvironment();
        when(envRepo.findByVarName(anyString())).thenAnswer(invocation -> {
            String key = invocation.getArgument(0);
            if ("DIFY_API_URL".equals(key)) {
                return Optional.of(env("DIFY_API_URL", "http://wrong-host/v1/chat-messages"));
            }
            if ("DIFY_MODEL_API_KEY".equals(key)) {
                return Optional.of(env("DIFY_MODEL_API_KEY", "test-model-key"));
            }
            return Optional.empty();
        });

        server = HttpServer.create(new InetSocketAddress(0), 0);
        server.createContext("/console/api/workspaces/current/models/model-types/llm", new JsonHandler());
        server.createContext("/v1/workspaces/current/models/model-types/llm", new JsonHandler());
        server.start();

        int port = server.getAddress().getPort();
        environment.setProperty("DIFY_API_URL", "http://127.0.0.1:" + port + "/v1/chat-messages");
        controller = new ModelConfigController(envRepo, environment);
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void getAvailableModelsUsesRuntimeDifyUrl() {
        List<java.util.Map<String, String>> models = controller.getAvailableModels("llm").getBody();

        assertEquals(1, models.size());
        assertEquals("gpt-4o-mini", models.get(0).get("value"));
    }

    private static EnvVariable env(String name, String value) {
        EnvVariable env = new EnvVariable();
        env.setVarName(name);
        env.setVarValue(value);
        env.setEnabled(true);
        return env;
    }

    private static class JsonHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String response = "{\"data\":[{\"provider\":\"langgenius/openai_api_compatible/openai_api_compatible\",\"models\":[{\"model\":\"gpt-4o-mini\",\"status\":\"active\"}]}]}";
            byte[] body = response.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }
}
