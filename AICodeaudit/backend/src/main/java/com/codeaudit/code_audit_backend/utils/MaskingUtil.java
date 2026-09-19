package com.codeaudit.code_audit_backend.utils;

import java.util.Arrays;

/**
 * Unified API-key masking for the AI-config overview (serialization layer).
 * Independent of the credentials-tab {@code maskValue} helper in Settings.tsx.
 */
public final class MaskingUtil {

    private MaskingUtil() {
    }

    /**
     * Three-tier mask: length ≥12 keep first 3 and last 4; 8–11 keep last 2 only; <8 is {@code ****}.
     * Null or empty input yields null.
     */
    public static String mask(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        int len = value.length();
        if (len >= 12) {
            return value.substring(0, 3) + stars(len - 7) + value.substring(len - 4);
        }
        if (len >= 8) {
            return stars(len - 2) + value.substring(len - 2);
        }
        return "****";
    }

    private static String stars(int count) {
        if (count <= 0) {
            return "";
        }
        char[] chars = new char[count];
        Arrays.fill(chars, '*');
        return new String(chars);
    }
}
