package com.codeaudit.code_audit_backend.audit.ai.engine.codec;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;

/**
 * OpenAI 兼容 /chat/completions SSE 编解码：
 * data: {"choices":[{"delta":{"content":..,"reasoning_content":..},"finish_reason":null}]}
 * 结束：data: [DONE]。
 */
public class OpenAiSseCodec extends LlmSseCodec {

    @Override
    protected FeedOutcome doFeed(String eventName, String data, AuditLlmStreamCallback callback) {
        if ("[DONE]".equalsIgnoreCase(data == null ? "" : data.trim())) {
            return finished(finishReason() != null ? finishReason() : "stop");
        }
        JSONObject json = parseOrNull(data);
        if (json == null) {
            return none();
        }
        JSONObject error = json.getJSONObject("error");
        if (error != null) {
            // 错误载荷：交由传输层以错误收尾（这里以 finishReason 透传可读信息由 extractError 兜底）
            return none();
        }
        JSONArray choices = json.getJSONArray("choices");
        if (choices == null || choices.isEmpty()) {
            return none();
        }
        JSONObject choice = choices.getJSONObject(0);
        JSONObject delta = choice.getJSONObject("delta");
        String thinking = null;
        String answer = null;
        if (delta != null) {
            String reasoning = delta.getString("reasoning_content");
            if (reasoning != null && !reasoning.isEmpty()) {
                thinking = reasoning;
            }
            String content = delta.getString("content");
            if (content != null && !content.isEmpty()) {
                answer = content;
            }
        }
        String finish = choice.getString("finish_reason");
        emit(thinking, answer, callback);
        if (finish != null) {
            // finish_reason 之后通常还有 [DONE]，先记录原因、等 [DONE] 或流结束
            return new FeedOutcome(false, null, null, finish);
        }
        return none();
    }

    @Override
    public String extractError(String errorBody) {
        JSONObject json = parseOrNull(errorBody);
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

    static JSONObject parseOrNull(String text) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        try {
            return JSONObject.parseObject(text.trim());
        } catch (Exception e) {
            return null;
        }
    }

    private static void emit(String thinking, String answer, AuditLlmStreamCallback callback) {
        if (callback == null) {
            return;
        }
        if (thinking != null) {
            callback.onThinkingDelta(thinking);
        }
        if (answer != null) {
            callback.onAnswerDelta(answer);
        }
    }
}
