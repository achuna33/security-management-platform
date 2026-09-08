package com.codeaudit.code_audit_backend.audit.ai.engine.client;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.LlmSseCodec;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.OpenAiSseCodec;

import java.net.HttpURLConnection;

/**
 * OpenAI 兼容协议客户端：POST {endpoint}/chat/completions，SSE 增量
 * choices[].delta.content / reasoning_content，[DONE] 结束。
 * endpoint 形如 https://host/v1（自动补 /chat/completions）。
 */
public class OpenAiCompatibleLlmClient extends AbstractSseLlmClient {

    @Override
    public LlmProtocol protocol() {
        return LlmProtocol.OPENAI_COMPATIBLE;
    }

    @Override
    protected LlmSseCodec codec() {
        return new OpenAiSseCodec();
    }

    @Override
    protected String endpointUrl(AuditLlmRequest request) {
        String base = trimTrailingSlash(request.getEndpoint());
        if (base.endsWith("/chat/completions")) {
            return base;
        }
        return base + "/chat/completions";
    }

    @Override
    protected String requestBody(AuditLlmRequest request) {
        JSONObject body = new JSONObject();
        body.put("model", request.getModel());
        body.put("messages", toMessageArray(request));
        body.put("stream", true);
        if (request.getTemperature() != null) {
            body.put("temperature", request.getTemperature());
        }
        if (request.getMaxTokens() != null && request.getMaxTokens() > 0) {
            body.put("max_tokens", request.getMaxTokens());
        }
        if (request.getTools() != null && !request.getTools().isEmpty()) {
            body.put("tools", request.getTools());
            body.put("tool_choice", "auto");
        }
        return toJsonString(body);
    }

    @Override
    protected void applyAuthHeaders(AuditLlmRequest request, HttpURLConnection connection) {
        if (request.getApiKey() != null && !request.getApiKey().trim().isEmpty()) {
            connection.setRequestProperty("Authorization", "Bearer " + request.getApiKey().trim());
        }
    }

    static JSONArray toMessageArray(AuditLlmRequest request) {
        JSONArray messages = new JSONArray();
        for (AuditLlmMessage message : request.getMessages()) {
            JSONObject item = new JSONObject();
            item.put("role", message.getRole());
            if (message.getToolCallId() != null && !message.getToolCallId().trim().isEmpty()) {
                item.put("tool_call_id", message.getToolCallId().trim());
            }
            if (message.getName() != null && !message.getName().trim().isEmpty()) {
                item.put("name", message.getName().trim());
            }
            if (message.hasToolCalls()) {
                JSONArray calls = new JSONArray();
                for (com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall call : message.getToolCalls()) {
                    JSONObject encoded = new JSONObject();
                    encoded.put("id", call.getId());
                    encoded.put("type", "function");
                    JSONObject function = new JSONObject();
                    function.put("name", call.getName());
                    function.put("arguments", call.getArguments() == null ? "{}" : call.getArguments());
                    encoded.put("function", function);
                    calls.add(encoded);
                }
                item.put("tool_calls", calls);
                item.put("content", message.getContent() == null ? "" : message.getContent());
            } else {
                item.put("content", message.getContent() == null ? "" : message.getContent());
            }
            messages.add(item);
        }
        return messages;
    }

    static String trimTrailingSlash(String value) {
        if (value == null || value.trim().isEmpty()) {
            return "";
        }
        String trimmed = value.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }
}
