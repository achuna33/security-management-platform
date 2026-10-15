package com.codeaudit.common.error;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 对外 message 脱敏：命中黑名单则回退为默认文案。
 * 规则见 errors-and-conventions.md「message 脱敏规则」。
 */
public final class MessageSanitizer {

    private static final Pattern API_KEY = Pattern.compile("(?i)(sk-|api[_-]?key|bearer\\s)");
    private static final Pattern URL = Pattern.compile("(?i)https?://");
    private static final Pattern ABS_PATH = Pattern.compile("(?i)(/Users/|/home/|/opt/|[A-Za-z]:\\\\)");
    private static final Pattern STACK = Pattern.compile("(?m)^\\s*at\\s|\\tat\\s");
    private static final Pattern SQL = Pattern.compile("(?i)\\b(SELECT|UPDATE|INSERT)\\s");

    private MessageSanitizer() {
    }

    public static String sanitize(String message, String fallback) {
        String safeFallback = fallback != null && !fallback.isEmpty()
                ? fallback
                : ErrorCode.INTERNAL_ERROR.getDefaultMessage();
        if (message == null || message.trim().isEmpty()) {
            return safeFallback;
        }
        if (isSensitive(message)) {
            return safeFallback;
        }
        return message;
    }

    /**
     * 宽松脱敏（面向已在本层做过凭证掩码的业务错误，如依赖拉取/外部工具链输出）：
     * URL 不再整条替换（仓库地址是排障关键信息），仅掩码 URL 内嵌凭证与查询串；
     * API key、ENC(、绝对路径、堆栈仍整条替换。SQL 规则不适用——工具链输出的普通英文
     * （如 "update interval of aliyun"）会误命中大小写不敏感的 SELECT/UPDATE/INSERT。
     */
    public static String sanitizePreservingUrls(String message, String fallback) {
        String safeFallback = fallback != null && !fallback.isEmpty()
                ? fallback
                : ErrorCode.INTERNAL_ERROR.getDefaultMessage();
        if (message == null || message.trim().isEmpty()) {
            return safeFallback;
        }
        if (message.contains("ENC(")
                || API_KEY.matcher(message).find()
                || ABS_PATH.matcher(message).find()
                || STACK.matcher(message).find()) {
            return safeFallback;
        }
        // 掩码 URL 内嵌凭证与查询参数，保留 host/path（排障需要仓库地址）
        return message
                .replaceAll("://[^\\s/@]+:[^\\s/@]+@", "://***:***@")
                .replaceAll("(?i)(https?://[^\\s?\"']+)(\\?[^\\s\"']*)", "$1?***");
    }

    public static boolean isSensitive(String message) {
        if (message == null || message.isEmpty()) {
            return false;
        }
        if (message.contains("ENC(")) {
            return true;
        }
        if (API_KEY.matcher(message).find()) {
            return true;
        }
        if (URL.matcher(message).find()) {
            return true;
        }
        if (ABS_PATH.matcher(message).find()) {
            return true;
        }
        if (STACK.matcher(message).find()) {
            return true;
        }
        return SQL.matcher(message).find();
    }

    /** 不可变空 details 占位，避免调用方反复 new。 */
    public static Map<String, Object> emptyDetails() {
        return Collections.emptyMap();
    }
}
