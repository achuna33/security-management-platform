package com.codeaudit.code_audit_backend.audit.ai.engine.codec;

import com.alibaba.fastjson2.JSONObject;
import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Anthropic Messages SSE 编解码（事件名驱动）：
 * event: content_block_delta → data.delta.type=text_delta→delta.text / thinking_delta→delta.thinking
 * event: message_delta → data.delta.stop_reason；event: message_stop → 结束。
 */
public class AnthropicSseCodec extends LlmSseCodec {

    private final TreeMap<Integer, AuditLlmToolCall> toolCalls = new TreeMap<Integer, AuditLlmToolCall>();

    @Override
    protected FeedOutcome doFeed(String eventName, String data, AuditLlmStreamCallback callback) {
        JSONObject json = OpenAiSseCodec.parseOrNull(data);
        if (json == null) {
            return none();
        }
        String type = json.getString("type");
        String effectiveEvent = type != null && !type.isEmpty() ? type : eventName;
        if ("error".equals(effectiveEvent) || json.get("error") != null) {
            return failed(extractError(data));
        }
        if ("message".equals(effectiveEvent)) {
            JSONArray content = json.getJSONArray("content");
            if (content != null && callback != null) {
                for (int i = 0; i < content.size(); i++) {
                    JSONObject block = content.getJSONObject(i);
                    if (block != null && "text".equals(block.getString("type"))) {
                        callback.onAnswerDelta(block.getString("text"));
                    } else if (block != null && "thinking".equals(block.getString("type"))) {
                        callback.onThinkingDelta(block.getString("thinking"));
                    }
                }
            }
            collectMessageToolBlocks(content);
            JSONObject usage = json.getJSONObject("usage");
            if (usage != null) {
                recordUsage(usage.getLong("input_tokens"), usage.getLong("output_tokens"));
            }
            return finished(json.getString("stop_reason"));
        }
        if ("message_start".equals(effectiveEvent)) {
            JSONObject message = json.getJSONObject("message");
            JSONObject usage = message != null ? message.getJSONObject("usage") : null;
            if (usage != null) {
                recordUsage(usage.getLong("input_tokens"), null);
            }
            return none();
        }
        if ("content_block_start".equals(effectiveEvent)) {
            int index = json.getIntValue("index");
            JSONObject block = json.getJSONObject("content_block");
            if (block != null && "tool_use".equals(block.getString("type"))) {
                AuditLlmToolCall call = new AuditLlmToolCall();
                call.setId(block.getString("id"));
                call.setName(block.getString("name"));
                JSONObject input = block.getJSONObject("input");
                call.setArguments(input == null || input.isEmpty() ? "" : input.toJSONString());
                toolCalls.put(Integer.valueOf(index), call);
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
            if (delta != null && "input_json_delta".equals(delta.getString("type"))) {
                int index = json.getIntValue("index");
                AuditLlmToolCall call = toolCalls.get(Integer.valueOf(index));
                if (call == null) {
                    call = new AuditLlmToolCall();
                    toolCalls.put(Integer.valueOf(index), call);
                }
                String partial = delta.getString("partial_json");
                if (partial != null && !partial.isEmpty()) {
                    String current = call.getArguments() == null ? "" : call.getArguments();
                    // A content_block_start input object is normally empty;
                    // avoid appending to the literal "{}" when deltas follow.
                    if ("{}".equals(current)) {
                        current = "";
                    }
                    call.setArguments(appendToolArguments(current, partial));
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
        return none();
    }

    @Override
    public List<AuditLlmToolCall> snapshotToolCalls() {
        return new ArrayList<AuditLlmToolCall>(toolCalls.values());
    }

    private void collectMessageToolBlocks(JSONArray content) {
        if (content == null) {
            return;
        }
        for (int i = 0; i < content.size(); i++) {
            JSONObject block = content.getJSONObject(i);
            if (block == null || !"tool_use".equals(block.getString("type"))) {
                continue;
            }
            AuditLlmToolCall call = new AuditLlmToolCall(block.getString("id"),
                    block.getString("name"),
                    block.getJSONObject("input") == null ? ""
                            : block.getJSONObject("input").toJSONString());
            toolCalls.put(Integer.valueOf(i), call);
        }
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
