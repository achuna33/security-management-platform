package com.codeaudit.code_audit_backend.audit.ai.engine.client;

import com.alibaba.fastjson2.JSONObject;
import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;

class LlmRelayHttpTest {
    private static final String MOCK_API_KEY = "unit-test-relay-token";
    private static final String MODEL_ALIAS = "relay/vendor-model:private-alias";
    private HttpServer server;
    private String baseUrl;
    private volatile int status = 200;
    private volatile String contentType = "application/json";
    private volatile String responseBody = "{\"choices\":[{\"message\":{\"content\":\"relay ready\"},\"finish_reason\":\"stop\"}],"
            + "\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":2}}";
    private volatile CapturedRequest received;

    @BeforeEach
    void startRelay() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try {
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                try (InputStream in = exchange.getRequestBody()) {
                    byte[] buffer = new byte[1024];
                    int count;
                    while ((count = in.read(buffer)) >= 0) {
                        bytes.write(buffer, 0, count);
                    }
                }
                received = new CapturedRequest(exchange.getRequestURI().toString(), exchange.getRequestMethod(),
                        exchange.getRequestHeaders().getFirst("Authorization"),
                        exchange.getRequestHeaders().getFirst("x-api-key"),
                        exchange.getRequestHeaders().getFirst("anthropic-version"),
                        JSONObject.parseObject(new String(bytes.toByteArray(), StandardCharsets.UTF_8)));
                byte[] response = responseBody.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", contentType);
                exchange.sendResponseHeaders(status, response.length == 0 ? -1 : response.length);
                if (response.length > 0) {
                    exchange.getResponseBody().write(response);
                }
            } finally {
                exchange.close();
            }
        });
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopRelay() {
        server.stop(0);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "/", "/v1", "/v1/", "/v1/chat/completions/"})
    void sendsRootAndVersionedEndpointsWithBearerAndUnmodifiedModelAlias(String suffix) {
        AuditLlmResult result = new OpenAiCompatibleLlmClient().sendBlocking(request(suffix), null);

        assertNull(result.getError());
        assertEquals("relay ready", result.getFullAnswer());
        assertEquals("stop", result.getFinishReason());
        assertEquals(Long.valueOf(8), result.getPromptTokens());
        assertEquals(Long.valueOf(2), result.getCompletionTokens());
        assertEquals("/v1/chat/completions", received.path);
        assertEquals("POST", received.method);
        assertEquals("Bearer " + MOCK_API_KEY, received.authorization);
        assertEquals(MODEL_ALIAS, received.body.getString("model"));
        assertTrue(received.body.getBooleanValue("stream"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/v1", "/openai/v1", "/custom-prefix"})
    void preservesCustomPrefixAndQueryAtTheActualRelay(String prefix) {
        AuditLlmResult result = new OpenAiCompatibleLlmClient().sendBlocking(request(prefix + "/?region=a%2Fb"), null);
        assertNull(result.getError());
        assertEquals(prefix + "/chat/completions?region=a%2Fb", received.path);
    }

    @Test
    void receivesSseReasoningAndAnswerIncludingTheFinalUnterminatedEvent() {
        contentType = "text/event-stream";
        responseBody = ": heartbeat\n\ndata: {\"choices\":[{\"delta\":{\"reasoning_content\":\"thought\"}}]}\n\n"
                + "data: {\"choices\":[{\"delta\":{\"content\":\"answer\"},\"finish_reason\":\"stop\"}]}";
        StringBuilder streamed = new StringBuilder();
        AuditLlmResult result = new OpenAiCompatibleLlmClient().sendBlocking(request(""), new AuditLlmStreamCallback() {
            @Override
            public void onThinkingDelta(String delta) {
                streamed.append("thinking:").append(delta);
            }
            @Override
            public void onAnswerDelta(String delta) {
                streamed.append("answer:").append(delta);
            }
        });
        assertNull(result.getError());
        assertEquals("thought", result.getFullThinking());
        assertEquals("answer", result.getFullAnswer());
        assertEquals("thinking:thoughtanswer:answer", streamed.toString());
    }

    @Test
    void retainsSseToolCallsWithoutRequiringTextContent() {
        contentType = "text/event-stream";
        responseBody = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n"
                + "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"demo.java\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n"
                + "data: [DONE]\n\n";
        AuditLlmResult result = new OpenAiCompatibleLlmClient().sendBlocking(request("/v1"), null);
        assertNull(result.getError());
        assertFalse(result.hasAnswer());
        assertTrue(result.hasToolCalls());
        assertEquals("read", result.getToolCalls().get(0).getName());
        assertEquals("call_1", result.getToolCalls().get(0).getId());
        assertEquals("{\"path\":\"demo.java\"}", result.getToolCalls().get(0).getArguments());
    }

    @Test
    void retainsToolOnlyNonStreamingJsonResponses() {
        responseBody = "{\"choices\":[{\"message\":{\"content\":null,\"tool_calls\":[{\"id\":\"call_json\","
                + "\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"demo.java\\\"}\"}}]},"
                + "\"finish_reason\":\"tool_calls\"}]}";

        AuditLlmResult result = new OpenAiCompatibleLlmClient().sendBlocking(request(""), null);

        assertNull(result.getError());
        assertFalse(result.hasAnswer());
        assertTrue(result.hasToolCalls());
        assertEquals("tool_calls", result.getFinishReason());
        assertEquals("call_json", result.getToolCalls().get(0).getId());
        assertEquals("read", result.getToolCalls().get(0).getName());
        assertEquals("{\"path\":\"demo.java\"}", result.getToolCalls().get(0).getArguments());
    }

    @Test
    void acceptsJsonWhenRelayIgnoresStreamingAndOmitsItsContentType() {
        contentType = "text/plain";
        AuditLlmResult result = new OpenAiCompatibleLlmClient().sendBlocking(request(""), null);
        assertNull(result.getError());
        assertEquals("relay ready", result.getFullAnswer());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "{}", "<html>gateway</html>", "data: [DONE]\n\n", "data: not-json\n\n"})
    void emptyOrUnrecognizedResponsesCannotPassConnectionChecks(String body) {
        contentType = "text/event-stream";
        responseBody = body;
        AuditLlmResult result = new OpenAiCompatibleLlmClient().sendBlocking(request(""), null);
        assertNotNull(result.getError());
        assertEquals("STREAM_ERROR", result.getErrorCode());
        assertFalse(result.hasAnswer());
    }

    @Test
    void exposesHttpErrorsAndErrorsEmbeddedInSuccessfulJsonOrSse() {
        responseBody = "{\"error\":{\"message\":\"relay model unavailable\"}}";
        status = 401;
        AuditLlmResult httpError = new OpenAiCompatibleLlmClient().sendBlocking(request(""), null);
        assertEquals("HTTP_401", httpError.getErrorCode());
        assertNotNull(httpError.getError());

        status = 200;
        AuditLlmResult jsonError = new OpenAiCompatibleLlmClient().sendBlocking(request(""), null);
        assertEquals("ENGINE_ERROR", jsonError.getErrorCode());
        assertNotNull(jsonError.getError());

        contentType = "text/event-stream";
        responseBody = "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n"
                + "data: {\"error\":{\"message\":\"insufficient_quota\"}}\n\n";
        AuditLlmResult streamError = new OpenAiCompatibleLlmClient().sendBlocking(request(""), null);
        assertEquals("QUOTA_EXHAUSTED", streamError.getErrorCode());
        assertEquals("partial", streamError.getFullAnswer());
        assertNotNull(streamError.getError());
    }

    @Test
    void unsupportedResponsesEndpointFailsBeforeSendingCredentials() {
        AuditLlmResult result = new OpenAiCompatibleLlmClient().sendBlocking(request("/v1/responses"), null);
        assertTrue(result.getError().contains("/responses"));
        assertNull(received);
    }

    @Test
    void nativeAnthropicKeepsMessagesPathAuthSystemPromptAndSseUsage() {
        contentType = "text/event-stream";
        responseBody = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5}}}\n\n"
                + "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"native answer\"}}\n\n"
                + "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":3}}\n\n"
                + "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        AuditLlmRequest request = request("/proxy/v1");
        request.setMessages(Arrays.asList(AuditLlmMessage.system("audit instructions"), AuditLlmMessage.user("ping")));
        AuditLlmResult result = new AnthropicLlmClient().sendBlocking(request, null);
        assertNull(result.getError());
        assertEquals("native answer", result.getFullAnswer());
        assertEquals("end_turn", result.getFinishReason());
        assertEquals(Long.valueOf(5), result.getPromptTokens());
        assertEquals(Long.valueOf(3), result.getCompletionTokens());
        assertEquals("/proxy/v1/messages", received.path);
        assertEquals(MOCK_API_KEY, received.apiKey);
        assertNull(received.authorization);
        assertEquals("2023-06-01", received.anthropicVersion);
        assertEquals("audit instructions", received.body.getString("system"));
        assertEquals(MODEL_ALIAS, received.body.getString("model"));
        assertEquals(1, received.body.getJSONArray("messages").size());
    }

    @Test
    void nativeAnthropicJsonAndErrorsRemainUsable() {
        responseBody = "{\"type\":\"message\",\"content\":[{\"type\":\"text\",\"text\":\"native JSON\"}],\"stop_reason\":\"end_turn\",\"usage\":{\"input_tokens\":4,\"output_tokens\":2}}";
        AuditLlmResult result = new AnthropicLlmClient().sendBlocking(request(""), null);
        assertNull(result.getError());
        assertEquals("native JSON", result.getFullAnswer());
        assertEquals(Long.valueOf(4), result.getPromptTokens());
        responseBody = "{\"type\":\"error\",\"error\":{\"message\":\"model unavailable\"}}";
        assertNotNull(new AnthropicLlmClient().sendBlocking(request(""), null).getError());
    }

    @Test
    void nativeAnthropicTranslatesToolsAndToolResults() {
        responseBody = "{\"type\":\"message\",\"content\":[{\"type\":\"tool_use\","
                + "\"id\":\"tool_1\",\"name\":\"read\",\"input\":{\"path\":\"/target/A.java\"}}],"
                + "\"stop_reason\":\"tool_use\"}";
        JSONArray tools = new JSONArray();
        JSONObject declaration = new JSONObject();
        declaration.put("type", "function");
        JSONObject function = new JSONObject();
        function.put("name", "read");
        function.put("description", "read source");
        function.put("parameters", JSONObject.parseObject("{\"type\":\"object\",\"properties\":{}}"));
        declaration.put("function", function);
        tools.add(declaration);
        AuditLlmMessage assistant = AuditLlmMessage.assistantTools("",
                Collections.singletonList(new AuditLlmToolCall("tool_1", "read",
                        "{\"path\":\"/target/A.java\"}")));
        AuditLlmMessage result = AuditLlmMessage.tool("tool_1", "source");
        AuditLlmRequest request = request("/v1");
        request.setTools(tools);
        request.setMessages(Arrays.asList(AuditLlmMessage.user("inspect"), assistant, result));
        AuditLlmResult parsed = new AnthropicLlmClient().sendBlocking(request, null);
        assertNull(parsed.getError());
        assertTrue(parsed.hasToolCalls());
        assertEquals("tool_use", parsed.getFinishReason());
        assertEquals("read", parsed.getToolCalls().get(0).getName());
        assertEquals("read", received.body.getJSONArray("tools").getJSONObject(0).getString("name"));
        assertEquals("tool_result", received.body.getJSONArray("messages").getJSONObject(2)
                .getJSONArray("content").getJSONObject(0).getString("type"));
        assertEquals("tool_1", received.body.getJSONArray("messages").getJSONObject(2)
                .getJSONArray("content").getJSONObject(0).getString("tool_use_id"));
    }

    @Test
    void nativeDashScopeCarriesToolsAndReturnsParallelToolCalls() {
        responseBody = "{\"output\":{\"choices\":[{\"message\":{\"tool_calls\":["
                + "{\"index\":0,\"id\":\"r\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"/a\\\"}\"}},"
                + "{\"index\":1,\"id\":\"g\",\"function\":{\"name\":\"grep\",\"arguments\":\"{\\\"pattern\\\":\\\"sql\\\"}\"}}]},"
                + "\"finish_reason\":\"tool_calls\"}]}}";
        JSONArray tools = new JSONArray();
        JSONObject declaration = new JSONObject();
        declaration.put("type", "function");
        JSONObject function = new JSONObject();
        function.put("name", "read");
        function.put("parameters", JSONObject.parseObject("{\"type\":\"object\"}"));
        declaration.put("function", function);
        tools.add(declaration);
        AuditLlmRequest request = request("/dashscope");
        request.setTools(tools);
        AuditLlmResult result = new DashScopeLlmClient().sendBlocking(request, null);
        assertNull(result.getError());
        assertTrue(result.hasToolCalls());
        assertEquals(2, result.getToolCalls().size());
        assertEquals("/dashscope/api/v1/services/aigc/text-generation/generation", received.path);
        assertEquals(1, received.body.getJSONObject("parameters").getJSONArray("tools").size());
        assertEquals("auto", received.body.getJSONObject("parameters").getString("tool_choice"));
    }

    private AuditLlmRequest request(String suffix) {
        return AuditLlmRequest.builder().endpoint(baseUrl + suffix).apiKey(MOCK_API_KEY).model(MODEL_ALIAS)
                .messages(Collections.singletonList(AuditLlmMessage.user("ping"))).timeoutSeconds(5).build();
    }

    private static final class CapturedRequest {
        final String path;
        final String method;
        final String authorization;
        final String apiKey;
        final String anthropicVersion;
        final JSONObject body;

        CapturedRequest(String path, String method, String authorization, String apiKey, String anthropicVersion, JSONObject body) {
            this.path = path;
            this.method = method;
            this.authorization = authorization;
            this.apiKey = apiKey;
            this.anthropicVersion = anthropicVersion;
            this.body = body;
        }
    }
}
