package com.codeaudit.code_audit_backend.audit.ai.engine.codec;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;

/**
 * Anthropic Messages SSE 编解码（事件名驱动）：
 * event: content_block_delta → data.delta.type=text_delta→delta.text / thinking_delta→delta.thinking
 * event: message_delta → data.delta.stop_reason；event: message_stop → 结束。
 */
public class AnthropicSseCodec extends LlmSseCodec {

    @Override
    protected FeedOutcome doFeed(String eventName, String data, AuditLlmStreamCallback callback) {
        JSONObject json = OpenAiSseCodec.parseOrNull(data);
        if (json == null) {
            return none();
        }
        String type = json.getString("type");
        String effectiveEvent = type != null && !type.isEmpty() ? type : eventName;
        if ("message_start".equals(effectiveEvent)) {
            JSONObject message = json.getJSONObject("message");
            JSONObject usage = message != null ? message.getJSONObject("usage") : null;
            if (usage != null) {
                recordUsage(usage.getLong("input_tokens"), null);
            }
            return none();
        }
        if ("content_block_delta".equals(effectiveEvent)) {
            JSONObject delta = json.getJSONObject("delta");
            if (delta != null && callback != null) {
                String deltaType = delta.getString("type");
                if ("text_delta".equals(deltaType)) {
                    String text = delta.getString("text");
                    if (text != null && !text.isEmpty()) {
                        callback.onAnswerDelta(text);
                    }
                } else if ("thinking_delta".equals(deltaType)) {
                    String thinking = delta.getString("thinking");
                    if (thinking != null && !thinking.isEmpty()) {
                        callback.onThinkingDelta(thinking);
                    }
                }
            }
            return none();
        }
        if ("message_delta".equals(effectiveEvent)) {
            JSONObject delta = json.getJSONObject("delta");
            JSONObject usage = json.getJSONObject("usage");
            if (usage != null) {
                recordUsage(null, usage.getLong("output_tokens"));
            }
            String stopReason = delta != null ? delta.getString("stop_reason") : null;
            return stopReason != null ? new FeedOutcome(false, null, null, stopReason) : none();
        }
        if ("message_stop".equals(effectiveEvent)) {
            return finished(finishReason() != null ? finishReason() : "end_turn");
        }
        if ("error".equals(effectiveEvent)) {
            JSONObject error = json.getJSONObject("error");
            if (error != null) {
                String message = error.getString("message");
                if (message != null && !message.trim().isEmpty()) {
                    return none();
                }
            }
            return none();
        }
        return none();
    }

    @Override
    public String extractError(String errorBody) {
        JSONObject json = OpenAiSseCodec.parseOrNull(errorBody);
        if (json != null) {
            JSONObject error = json.getJSONObject("error");
            if (error != null) {
                String message = error.getString("message");
                if (message != null && !message.trim().isEmpty()) {
                    return message.trim();
                }
            }
        }
        return super.extractError(errorBody);
    }
}
