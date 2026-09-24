package com.codeaudit.code_audit_backend.audit.ai.engine.codec;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;

/**
 * OpenAI 兼容 /chat/completions SSE 编解码：
 * data: {"choices":[{"delta":{"content":..,"reasoning_content":..,"tool_calls":[..]},"finish_reason":null}]}
 * 结束：data: [DONE]。
 */
public class OpenAiSseCodec extends LlmSseCodec {

    private final TreeMap<Integer, AuditLlmToolCall> toolCalls = new TreeMap<Integer, AuditLlmToolCall>();

    @Override
    public List<AuditLlmToolCall> snapshotToolCalls() {
        return new ArrayList<AuditLlmToolCall>(toolCalls.values());
    }

    @Override
    protected FeedOutcome doFeed(String eventName, String data, AuditLlmStreamCallback callback) {
        if ("[DONE]".equalsIgnoreCase(data == null ? "" : data.trim())) {
            return finished(finishReason() != null ? finishReason() : "stop");
        }
        JSONObject json = parseOrNull(data);
        if (json == null) {
            return none();
        }
        if (json.get("error") != null) {
            return failed(extractError(data));
        }
        JSONObject usage = json.getJSONObject("usage");
        if (usage != null) {
            recordUsage(usage.getLong("prompt_tokens"), usage.getLong("completion_tokens"));
        }
        JSONArray choices = json.getJSONArray("choices");
        if (choices == null || choices.isEmpty()) {
            return none();
        }
        JSONObject choice = choices.getJSONObject(0);
        JSONObject delta = choice.getJSONObject("delta");
        if (delta == null) {
            delta = choice.getJSONObject("message");
        }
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
            accumulateToolCalls(delta.getJSONArray("tool_calls"));
        }
        String finish = choice.getString("finish_reason");
        emit(thinking, answer, callback);
        if (finish != null) {
            return new FeedOutcome(false, null, null, finish);
        }
        return none();
    }

    private void accumulateToolCalls(JSONArray chunks) {
        if (chunks == null || chunks.isEmpty()) {
            return;
        }
        for (int i = 0; i < chunks.size(); i++) {
            JSONObject item = chunks.getJSONObject(i);
            if (item == null) {
                continue;
            }
            int index = item.containsKey("index") ? item.getIntValue("index") : i;
            AuditLlmToolCall call = toolCalls.get(Integer.valueOf(index));
            if (call == null) {
                call = new AuditLlmToolCall();
                toolCalls.put(Integer.valueOf(index), call);
            }
            if (item.getString("id") != null && !item.getString("id").isEmpty()) {
                call.setId(item.getString("id"));
            }
            JSONObject function = item.getJSONObject("function");
            if (function == null) {
                continue;
            }
            if (function.getString("name") != null && !function.getString("name").isEmpty()) {
                call.setName(function.getString("name"));
            }
            String args = function.getString("arguments");
            if (args != null && !args.isEmpty()) {
                String current = call.getArguments() == null ? "" : call.getArguments();
                call.setArguments(appendToolArguments(current, args));
            }
        }
    }

    @Override
    public String extractError(String errorBody) {
        JSONObject json = parseOrNull(errorBody);
        if (json != null) {
            Object error = json.get("error");
            if (error instanceof JSONObject) {
                String message = ((JSONObject) error).getString("message");
                if (message != null && !message.trim().isEmpty()) {
                    return message.trim();
                }
            } else if (error != null) {
                return String.valueOf(error);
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
