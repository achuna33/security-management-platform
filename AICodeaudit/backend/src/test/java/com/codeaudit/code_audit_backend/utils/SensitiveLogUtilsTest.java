package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SensitiveLogUtilsTest {

    @Test
    void masksSensitiveKeys() {
        Map<String, String> params = new HashMap<>();
        params.put("username", "alice");
        params.put("password", "secret123");
        params.put("token", "jwt-value");

        Map<String, String> sanitized = SensitiveLogUtils.sanitizeParams(params);

        assertEquals("alice", sanitized.get("username"));
        assertEquals("***", sanitized.get("password"));
        assertEquals("***", sanitized.get("token"));
    }

    @Test
    void masksBearerTokenInValue() {
        String value = SensitiveLogUtils.sanitizeValue("header", "Bearer eyJhbGciOiJIUzI1NiJ9");
        assertTrue(value.contains("***"));
        assertTrue(value.toLowerCase().contains("bearer"));
    }

    @Test
    void truncatesLongValues() {
        StringBuilder longValue = new StringBuilder();
        for (int i = 0; i < 600; i++) {
            longValue.append('x');
        }
        String sanitized = SensitiveLogUtils.sanitizeValue("data", longValue.toString());
        assertTrue(sanitized.endsWith("...(truncated)"));
        assertTrue(sanitized.length() < longValue.length());
    }
}
