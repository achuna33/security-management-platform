package com.codeaudit.code_audit_backend.utils;

import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 日志敏感字段脱敏。
 */
public final class SensitiveLogUtils {

    private static final String MASK = "***";
    private static final Set<String> SENSITIVE_KEYS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "password", "passwd", "pwd", "secret", "token", "authorization",
            "apikey", "api_key", "access_token", "refresh_token", "jwt",
            "credential", "private_key", "license", "bootstrap_secret"
    )));
    private static final Pattern BEARER_PATTERN = Pattern.compile("(?i)bearer\\s+\\S+");

    private SensitiveLogUtils() {
    }

    public static Map<String, String> sanitizeParams(Map<String, String> params) {
        if (params == null || params.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<String, String> sanitized = new HashMap<>(params.size());
        for (Map.Entry<String, String> entry : params.entrySet()) {
            sanitized.put(entry.getKey(), sanitizeValue(entry.getKey(), entry.getValue()));
        }
        return sanitized;
    }

    public static String sanitizeValue(String key, String value) {
        if (!StringUtils.hasText(value)) {
            return value;
        }
        if (isSensitiveKey(key)) {
            return MASK;
        }
        if (BEARER_PATTERN.matcher(value).find()) {
            return BEARER_PATTERN.matcher(value).replaceAll("Bearer " + MASK);
        }
        if (value.length() > 512) {
            return value.substring(0, 512) + "...(truncated)";
        }
        return value;
    }

    private static boolean isSensitiveKey(String key) {
        if (!StringUtils.hasText(key)) {
            return false;
        }
        String normalized = key.toLowerCase(Locale.ROOT).replace("-", "_");
        if (SENSITIVE_KEYS.contains(normalized)) {
            return true;
        }
        for (String sensitive : SENSITIVE_KEYS) {
            if (normalized.contains(sensitive)) {
                return true;
            }
        }
        return false;
    }
}
