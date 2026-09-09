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
