package com.codeaudit.code_audit_backend.audit.ai.engine.client;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.DashScopeSseCodec;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.LlmSseCodec;

import java.net.HttpURLConnection;

/**
 * DashScope 原生协议客户端：POST {endpoint}/api/v1/services/aigc/text-generation/generation，
 * 头 X-DashScope-SSE: enable，incremental_output 增量，finish_reason=stop 结束。
 * endpoint 形如 https://dashscope.aliyuncs.com。
 */
public class DashScopeLlmClient extends AbstractSseLlmClient {

    private static final String GENERATION_PATH = "/api/v1/services/aigc/text-generation/generation";

    @Override
    public LlmProtocol protocol() {
        return LlmProtocol.DASHSCOPE;
    }

    @Override
    protected LlmSseCodec codec() {
        return new DashScopeSseCodec();
    }

    @Override
    protected String endpointUrl(AuditLlmRequest request) {
        String base = OpenAiCompatibleLlmClient.trimTrailingSlash(request.getEndpoint());
        if (base.endsWith(GENERATION_PATH)) {
            return base;
        }
        if (base.endsWith("/api/v1")) {
            return base + "/services/aigc/text-generation/generation";
        }
        return base + GENERATION_PATH;
    }

    @Override
    protected String requestBody(AuditLlmRequest request) {
        JSONObject body = new JSONObject();
        body.put("model", request.getModel());
        JSONObject input = new JSONObject();
        input.put("messages", OpenAiCompatibleLlmClient.toMessageArray(request));
        body.put("input", input);
        JSONObject parameters = new JSONObject();
        parameters.put("result_format", "message");
        parameters.put("incremental_output", true);
        if (request.getTemperature() != null) {
            parameters.put("temperature", request.getTemperature());
        }
        if (request.getMaxTokens() != null && request.getMaxTokens() > 0) {
            parameters.put("max_tokens", request.getMaxTokens());
        }
        body.put("parameters", parameters);
        return toJsonString(body);
    }

    @Override
    protected void applyAuthHeaders(AuditLlmRequest request, HttpURLConnection connection) {
        if (request.getApiKey() != null && !request.getApiKey().trim().isEmpty()) {
            connection.setRequestProperty("Authorization", "Bearer " + request.getApiKey().trim());
        }
        connection.setRequestProperty("X-DashScope-SSE", "enable");
    }
}
