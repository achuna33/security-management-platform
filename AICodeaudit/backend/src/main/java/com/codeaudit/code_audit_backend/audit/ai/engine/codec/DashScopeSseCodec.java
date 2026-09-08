package com.codeaudit.code_audit_backend.audit.ai.engine.codec;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;

/**
 * DashScope 原生 generation SSE 编解码（incremental_output=true）：
 * data: {"output":{"choices":[{"message":{"content":..,"reasoning_content":..}}],"finish_reason":"stop"},...}
 */
public class DashScopeSseCodec extends LlmSseCodec {

    @Override
    protected FeedOutcome doFeed(String eventName, String data, AuditLlmStreamCallback callback) {
        JSONObject json = OpenAiSseCodec.parseOrNull(data);
        if (json == null) {
            return none();
        }
        JSONObject output = json.getJSONObject("output");
        if (output == null) {
            return none();
        }
        JSONObject usage = json.getJSONObject("usage");
        if (usage != null) {
            recordUsage(usage.getLong("input_tokens"), usage.getLong("output_tokens"));
        }
        JSONArray choices = output.getJSONArray("choices");
        if (choices != null && !choices.isEmpty()) {
            JSONObject message = choices.getJSONObject(0).getJSONObject("message");
            if (message != null && callback != null) {
                String reasoning = message.getString("reasoning_content");
                if (reasoning != null && !reasoning.isEmpty()) {
                    callback.onThinkingDelta(reasoning);
                }
                String content = message.getString("content");
                if (content != null && !content.isEmpty()) {
                    callback.onAnswerDelta(content);
                }
            }
        }
        String finish = output.getString("finish_reason");
        if (finish != null && !finish.isEmpty()) {
            return finished(finish);
        }
        return none();
    }

    @Override
    public String extractError(String errorBody) {
        JSONObject json = OpenAiSseCodec.parseOrNull(errorBody);
        if (json != null) {
            String message = json.getString("message");
            String code = json.getString("code");
            if (message != null && !message.trim().isEmpty()) {
                return code != null ? (code + ": " + message.trim()) : message.trim();
            }
        }
        return super.extractError(errorBody);
    }
}
