package com.codeaudit.code_audit_backend.audit.ai.engine.codec;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier;

import java.util.Collections;
import java.util.List;

/**
 * 协议 SSE 事件编解码（纯函数）：消费「事件名 + data 载荷」，产出 thinking/answer 增量与完成状态。
 * 与传输层解耦，便于单测。
 */
public abstract class LlmSseCodec {

    private boolean done;
    private String finishReason;
    private String error;
    private Long usagePromptTokens;
    private Long usageCompletionTokens;

    /**
     * 处理一条完整 SSE 事件（data 已按 SSE 规范合并多行）。
     */
    public final void feed(String eventName, String data, AuditLlmStreamCallback callback) {
        if (done) {
            return;
        }
        FeedOutcome outcome = doFeed(eventName, data, callback);
        if (outcome != null) {
            if (outcome.done) {
                this.done = true;
            }
            if (outcome.finishReason != null) {
                this.finishReason = outcome.finishReason;
            }
        }
    }

    public final boolean isDone() {
        return done;
    }

    public final String finishReason() {
        return finishReason;
    }

    public final String error() {
        return error;
    }

    protected final FeedOutcome failed(String message) {
        error = message == null || message.trim().isEmpty() ? "模型接口返回错误" : message;
        return finished("error");
    }

    /** 流中解析到的 prompt tokens（provider 未返回为 null）。 */
    public final Long usagePromptTokens() {
        return usagePromptTokens;
    }

    /** 流中解析到的 completion tokens（provider 未返回为 null）。 */
    public final Long usageCompletionTokens() {
        return usageCompletionTokens;
    }

    /** 子类解析到 usage 时调用；后到的值覆盖先到的（final chunk 汇总优先）。 */
    protected final void recordUsage(Long promptTokens, Long completionTokens) {
        if (promptTokens != null && promptTokens >= 0) {
            this.usagePromptTokens = promptTokens;
        }
        if (completionTokens != null && completionTokens >= 0) {
            this.usageCompletionTokens = completionTokens;
        }
    }

    /**
     * Merge a streamed tool-argument fragment without duplicating providers
     * that resend the complete JSON value on every SSE frame.  It also handles
     * relays that resend a fragment with a small overlapping prefix.
     */
    protected static String appendToolArguments(String current, String incoming) {
        String left = current == null ? "" : current;
        String right = incoming == null ? "" : incoming;
        if (right.isEmpty()) {
            return left;
        }
        if (left.isEmpty()) {
            return right;
        }
        if (left.equals(right) || left.startsWith(right)) {
            return left;
        }
        if (right.startsWith(left)) {
            return right;
        }
        int overlap = Math.min(left.length(), right.length());
        while (overlap > 0) {
            if (left.regionMatches(left.length() - overlap, right, 0, overlap)) {
                return left + right.substring(overlap);
            }
            overlap--;
        }
        return left + right;
    }

    /** 流式 tool_calls 快照；默认协议无工具调用。 */
    public List<AuditLlmToolCall> snapshotToolCalls() {
        return Collections.emptyList();
    }

    /** 从非 2xx 错误响应体提取可读错误消息；无法解析时回落通用人性化处理。 */
    public String extractError(String errorBody) {
        return LlmErrorClassifier.humanize(errorBody != null ? errorBody : "");
    }

    protected abstract FeedOutcome doFeed(String eventName, String data, AuditLlmStreamCallback callback);

    protected static FeedOutcome finished(String reason) {
        return new FeedOutcome(true, null, null, reason);
    }

    protected static FeedOutcome none() {
        return null;
    }

    /** 单事件处理结果。 */
    protected static final class FeedOutcome {
        final boolean done;
        final String thinking;
        final String answer;
        final String finishReason;

        FeedOutcome(boolean done, String thinking, String answer, String finishReason) {
            this.done = done;
            this.thinking = thinking;
            this.answer = answer;
            this.finishReason = finishReason;
        }
    }
}
