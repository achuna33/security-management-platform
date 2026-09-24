package com.codeaudit.code_audit_backend.audit.ai.engine.codec;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;

/**
 * DashScope 原生 generation SSE 编解码（incremental_output=true）：
 * data: {"output":{"choices":[{"message":{"content":..,"reasoning_content":..}}],"finish_reason":"stop"},...}
 */
public class DashScopeSseCodec extends LlmSseCodec {

    private final TreeMap<Integer, AuditLlmToolCall> toolCalls = new TreeMap<Integer, AuditLlmToolCall>();

    @Override
    protected FeedOutcome doFeed(String eventName, String data, AuditLlmStreamCallback callback) {
        JSONObject json = OpenAiSseCodec.parseOrNull(data);
        if (json == null) {
            return none();
        }
        if (json.getString("code") != null && !json.getString("code").isEmpty()) {
            return failed(extractError(data));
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
            for (int choiceIndex = 0; choiceIndex < choices.size(); choiceIndex++) {
                JSONObject choice = choices.getJSONObject(choiceIndex);
                if (choice == null) {
                    continue;
                }
                JSONObject message = choice.getJSONObject("message");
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
                if (message != null) {
                    collectToolCalls(message.getJSONArray("tool_calls"));
                }
                // Some DashScope-compatible relays put tool_calls directly on
                // the choice or expose the finish reason at choice level.
                if (choice.getJSONArray("tool_calls") != null) {
                    collectToolCalls(choice.getJSONArray("tool_calls"));
                }
                if (choice.getString("finish_reason") != null
                        && output.getString("finish_reason") == null) {
                    output.put("finish_reason", choice.getString("finish_reason"));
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
    public List<AuditLlmToolCall> snapshotToolCalls() {
        return new ArrayList<AuditLlmToolCall>(toolCalls.values());
    }

    private void collectToolCalls(JSONArray calls) {
        if (calls == null) {
            return;
        }
        for (int i = 0; i < calls.size(); i++) {
            JSONObject item = calls.getJSONObject(i);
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
            if (function != null && function.getString("name") != null
                    && !function.getString("name").isEmpty()) {
                call.setName(function.getString("name"));
            } else if (item.getString("name") != null && !item.getString("name").isEmpty()) {
                call.setName(item.getString("name"));
            }
            Object rawArguments = function != null ? function.get("arguments") : item.get("arguments");
            String arguments = rawArguments instanceof String ? (String) rawArguments : null;
            if (arguments == null && rawArguments != null) {
                Object raw = rawArguments;
                arguments = raw instanceof String ? (String) raw : JSONObject.toJSONString(raw);
            }
            if (arguments != null && !arguments.isEmpty()) {
                String current = call.getArguments() == null ? "" : call.getArguments();
                call.setArguments(appendToolArguments(current, arguments));
            }
        }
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
