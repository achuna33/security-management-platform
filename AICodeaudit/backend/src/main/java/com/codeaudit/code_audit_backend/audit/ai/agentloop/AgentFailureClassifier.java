package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier;
import org.springframework.util.StringUtils;

/**
 * W3/TODO-168：Agent 失败分类矩阵——错误码/错误文本 → 六类处置。
 * <p>
 * 此前处置散落且不一致（PI 路径吞一切异常降级 NATIVE、超时码大小写不匹配致
 * 「超时有部分答案」放行从未生效、取消被兜底重跑）。本类只做分类判定（纯函数），
 * 处置由调用方按 {@link Disposition} 执行；分类依据复用既有 {@link LlmErrorClassifier}
 * 的限流/瞬态判定，不重复造词法。
 * <p>
 * 矩阵（设计 §5 W3）：
 * <table border="1">
 *   <tr><th>类别</th><th>判定</th><th>处置</th></tr>
 *   <tr><td>CANCELLED</td><td>{@link AgentCancelledException}（异常通道，不经本类）</td><td>穿透：不重试不兜底</td></tr>
 *   <tr><td>CONFIG</td><td>ENGINE_NOT_CONFIGURED / BAD_REQUEST / 共享模型未配置类</td><td>快速失败：不重试不兜底</td></tr>
 *   <tr><td>PROVIDER_TRANSIENT</td><td>限流/瞬态流错误（isRateLimit/isTransientStream）</td><td>同端点退避重试（W4 异步化）</td></tr>
 *   <tr><td>PROVIDER_FATAL</td><td>401/403/404/5xx/连接拒绝/超时无产出</td><td>W4 failover 候选；fallback 关闭时=现状失败</td></tr>
 *   <tr><td>TIMEOUT_PARTIAL</td><td>超时且已有部分文本（hasAnswer）</td><td>保留半截答案转「需要人工复核」</td></tr>
 *   <tr><td>CONTEXT_OVERFLOW</td><td>{@link ContextGovernor#CONTEXT_OVERFLOW_CODE}</td><td>压缩后重试 1 次，仍溢出转人工复核</td></tr>
 * </table>
 */
public final class AgentFailureClassifier {

    private AgentFailureClassifier() {
    }

    public enum FailureKind {
        CANCELLED, CONFIG, PROVIDER_TRANSIENT, PROVIDER_FATAL, TIMEOUT_PARTIAL, CONTEXT_OVERFLOW, UNKNOWN_FATAL
    }

    public enum Disposition {
        /** 穿透上抛（取消）——不得触发任何新的 LLM 调用。 */
        PROPAGATE,
        /** 快速失败——错误码直出，不重试不兜底。 */
        FAIL_FAST,
        /** 同端点退避重试（限流/瞬态）。 */
        RETRY_SAME_ENDPOINT,
        /** 换端点/换模型候选（致命 Provider 错误；W4 fallback 关闭时等价 FAIL_FAST）。 */
        FAILOVER_CANDIDATE,
        /** 保留部分产出转人工复核（超时有半截答案）。 */
        PARTIAL_TO_REVIEW,
        /** 压缩后重试（上下文超窗）。 */
        COMPACT_AND_RETRY
    }

    /** wire 错误码常量（与 SkillEngineInvoker/OutcomeAdapter 现有字面量对齐）。 */
    public static final String CODE_TIMEOUT = "TIMEOUT";
    public static final String CODE_TIMEOUT_PARTIAL = "TIMEOUT_PARTIAL";
    public static final String CODE_EMPTY_RESPONSE = "EMPTY_RESPONSE";
    /** Provider 权威判定上下文超长的 wire 码（ErrorCode.LLM_CONTEXT_TOO_LONG）。 */
    public static final String WIRE_CONTEXT_TOO_LONG = "CONTEXT_TOO_LONG";

    private static final String[] CONFIG_CODES = {
            "ENGINE_NOT_CONFIGURED", "BAD_REQUEST",
            "SHARED_ENDPOINT_MISSING", "SHARED_MODEL_PROVIDER_UNRESOLVED",
            "CHAT_BUDGET_EXCEEDED", "MODEL_NOT_CONFIGURED"
    };

    private static final String[] FATAL_MARKERS = {
            "401", "403", "404", "401unauthorized", "unauthorized", "forbidden",
            "not found", "invalid api key", "invalidapikey", "authentication",
            "quota", "insufficient", "5xx", "500", "502", "503", "504",
            "connection refused", "connect timed out", "unknown host"
    };

    public static FailureKind classify(String errorCode, String errorText,
                                       boolean timedOut, boolean hasAnswer) {
        if (ContextGovernor.CONTEXT_OVERFLOW_CODE.equals(errorCode)
                || WIRE_CONTEXT_TOO_LONG.equalsIgnoreCase(errorCode)) {
            return FailureKind.CONTEXT_OVERFLOW;
        }
        if (CODE_TIMEOUT_PARTIAL.equals(errorCode) || (timedOut && hasAnswer)) {
            return FailureKind.TIMEOUT_PARTIAL;
        }
        if (CODE_TIMEOUT.equals(errorCode) || "timeout".equals(errorCode) || timedOut) {
            return FailureKind.PROVIDER_FATAL; // 超时无产出：可换端点（fallback 关闭时=现状失败）
        }
        if (errorCode != null) {
            for (String configCode : CONFIG_CODES) {
                if (configCode.equalsIgnoreCase(errorCode)) {
                    return FailureKind.CONFIG;
                }
            }
        }
        String text = errorText == null ? "" : errorText.toLowerCase(java.util.Locale.ROOT);
        if (StringUtils.hasText(text)) {
            if (LlmErrorClassifier.isRateLimit(text) || LlmErrorClassifier.isTransientStream(text)) {
                return FailureKind.PROVIDER_TRANSIENT;
            }
            for (String marker : FATAL_MARKERS) {
                if (text.contains(marker)) {
                    return FailureKind.PROVIDER_FATAL;
                }
            }
        }
        if (CODE_EMPTY_RESPONSE.equals(errorCode)) {
            return FailureKind.UNKNOWN_FATAL;
        }
        return FailureKind.UNKNOWN_FATAL;
    }

    public static Disposition disposition(FailureKind kind) {
        switch (kind) {
            case CANCELLED:
                return Disposition.PROPAGATE;
            case CONFIG:
                return Disposition.FAIL_FAST;
            case PROVIDER_TRANSIENT:
                return Disposition.RETRY_SAME_ENDPOINT;
            case PROVIDER_FATAL:
                return Disposition.FAILOVER_CANDIDATE;
            case TIMEOUT_PARTIAL:
                return Disposition.PARTIAL_TO_REVIEW;
            case CONTEXT_OVERFLOW:
                return Disposition.COMPACT_AND_RETRY;
            default:
                return Disposition.FAIL_FAST;
        }
    }
}
