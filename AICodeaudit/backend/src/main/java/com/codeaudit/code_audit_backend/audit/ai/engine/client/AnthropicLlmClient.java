package com.codeaudit.code_audit_backend.audit.ai.engine.client;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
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
        return LlmEndpointResolver.resolve(protocol(), request.getEndpoint());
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
        for (int index = 0; index < request.getMessages().size(); index++) {
            AuditLlmMessage message = request.getMessages().get(index);
            if (AuditLlmMessage.ROLE_SYSTEM.equals(message.getRole())) {
                if (message.getContent() != null && !message.getContent().isEmpty()) {
                    systemParts.add(message.getContent());
                }
                continue;
            }
            // Anthropic represents tool results as user content blocks. Group
            // adjacent results into one message (the API rejects a bare
            // OpenAI-style role=tool message) while preserving ordinary
            // user/assistant messages verbatim.
            if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                JSONObject item = new JSONObject();
                item.put("role", "user");
                JSONArray content = new JSONArray();
                while (index < request.getMessages().size()) {
                    AuditLlmMessage toolMessage = request.getMessages().get(index);
                    if (!AuditLlmMessage.ROLE_TOOL.equals(toolMessage.getRole())) {
                        index--;
                        break;
                    }
                    JSONObject result = new JSONObject();
                    result.put("type", "tool_result");
                    result.put("tool_use_id", toolMessage.getToolCallId());
                    result.put("content", toolMessage.getContent() == null ? "" : toolMessage.getContent());
                    content.add(result);
                    index++;
                }
                item.put("content", content);
                messages.add(item);
                continue;
            }
            JSONObject item = new JSONObject();
            item.put("role", AuditLlmMessage.ROLE_ASSISTANT.equals(message.getRole())
                    ? "assistant" : "user");
            if (message.hasToolCalls()) {
                JSONArray content = new JSONArray();
                if (message.getContent() != null && !message.getContent().trim().isEmpty()) {
                    JSONObject text = new JSONObject();
                    text.put("type", "text");
                    text.put("text", message.getContent());
                    content.add(text);
                }
                for (AuditLlmToolCall call : message.getToolCalls()) {
                    if (call == null || call.getName() == null || call.getName().trim().isEmpty()) {
                        continue;
                    }
                    JSONObject use = new JSONObject();
                    use.put("type", "tool_use");
                    use.put("id", call.getId());
                    use.put("name", call.getName());
                    use.put("input", parseJsonObject(call.getArguments()));
                    content.add(use);
                }
                item.put("content", content);
            } else {
                item.put("content", message.getContent() == null ? "" : message.getContent());
            }
            messages.add(item);
        }
        if (!systemParts.isEmpty()) {
            body.put("system", String.join("\n\n", systemParts));
        }
        body.put("messages", messages);
        JSONArray tools = anthropicTools(request.getTools());
        if (!tools.isEmpty()) {
            body.put("tools", tools);
        }
        body.put("stream", true);
        return toJsonString(body);
    }

    private static JSONObject parseJsonObject(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return new JSONObject();
        }
        try {
            JSONObject parsed = JSONObject.parseObject(raw);
            return parsed == null ? new JSONObject() : parsed;
        } catch (Exception ignored) {
            // Keep the conversation valid even when a provider returned a
            // partial tool argument; the next model turn will receive the
            // tool result/error and can retry with corrected JSON.
            return new JSONObject();
        }
    }

    /**
     * Anthropic calls the OpenAI function schema's {@code parameters}
     * {@code input_schema}.  PiAgentTools deliberately exposes the common
     * OpenAI shape, so translate it at the protocol boundary instead of
     * disabling the agent for Anthropic models.
     */
    private static JSONArray anthropicTools(JSONArray openAiTools) {
        JSONArray result = new JSONArray();
        if (openAiTools == null) {
            return result;
        }
        for (int i = 0; i < openAiTools.size(); i++) {
            JSONObject declaration = openAiTools.getJSONObject(i);
            if (declaration == null) {
                continue;
            }
            JSONObject function = declaration.getJSONObject("function");
            if (function == null) {
                continue;
            }
            String name = function.getString("name");
            if (name == null || name.trim().isEmpty()) {
                continue;
            }
            JSONObject tool = new JSONObject();
            tool.put("name", name);
            String description = function.getString("description");
            if (description != null && !description.trim().isEmpty()) {
                tool.put("description", description);
            }
            JSONObject schema = function.getJSONObject("parameters");
            tool.put("input_schema", schema == null ? new JSONObject() : schema);
            result.add(tool);
        }
        return result;
    }

    @Override
    protected void applyAuthHeaders(AuditLlmRequest request, HttpURLConnection connection) {
        if (request.getApiKey() != null && !request.getApiKey().trim().isEmpty()) {
            connection.setRequestProperty("x-api-key", request.getApiKey().trim());
        }
        connection.setRequestProperty("anthropic-version", "2023-06-01");
    }
}
