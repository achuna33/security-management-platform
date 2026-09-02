package com.codeaudit.code_audit_backend.audit.ai.engine.client;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.AnthropicSseCodec;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.LlmSseCodec;

import java.net.HttpURLConnection;
import java.util.ArrayList;
import java.util.List;

/**
 * Anthropic Messages 协议客户端：POST {endpoint}/v1/messages，头 x-api-key + anthropic-version，
 * content_block_delta 增量（text_delta/thinking_delta），message_stop 结束。
 * system 消息抽为顶层 system 字段；max_tokens 必填（缺省 8192）。
 */
public class AnthropicLlmClient extends AbstractSseLlmClient {

    private static final int DEFAULT_MAX_TOKENS = 8192;

    @Override
    public LlmProtocol protocol() {
        return LlmProtocol.ANTHROPIC;
    }

    @Override
    protected LlmSseCodec codec() {
        return new AnthropicSseCodec();
    }

    @Override
    protected String endpointUrl(AuditLlmRequest request) {
        String base = OpenAiCompatibleLlmClient.trimTrailingSlash(request.getEndpoint());
        if (base.endsWith("/v1/messages") || base.endsWith("/messages")) {
            return base;
        }
        if (base.endsWith("/v1")) {
            return base + "/messages";
        }
        return base + "/v1/messages";
    }

    @Override
    protected String requestBody(AuditLlmRequest request) {
        JSONObject body = new JSONObject();
        body.put("model", request.getModel());
        body.put("max_tokens", request.getMaxTokens() != null && request.getMaxTokens() > 0
                ? request.getMaxTokens() : DEFAULT_MAX_TOKENS);
        if (request.getTemperature() != null) {
            body.put("temperature", request.getTemperature());
        }
        List<String> systemParts = new ArrayList<>();
        JSONArray messages = new JSONArray();
        for (AuditLlmMessage message : request.getMessages()) {
            if (AuditLlmMessage.ROLE_SYSTEM.equals(message.getRole())) {
                if (message.getContent() != null && !message.getContent().isEmpty()) {
                    systemParts.add(message.getContent());
                }
                continue;
            }
            JSONObject item = new JSONObject();
            item.put("role", message.getRole());
            item.put("content", message.getContent());
            messages.add(item);
        }
        if (!systemParts.isEmpty()) {
            body.put("system", String.join("\n\n", systemParts));
        }
        body.put("messages", messages);
        body.put("stream", true);
        return toJsonString(body);
    }

    @Override
    protected void applyAuthHeaders(AuditLlmRequest request, HttpURLConnection connection) {
        if (request.getApiKey() != null && !request.getApiKey().trim().isEmpty()) {
            connection.setRequestProperty("x-api-key", request.getApiKey().trim());
        }
        connection.setRequestProperty("anthropic-version", "2023-06-01");
    }
}
