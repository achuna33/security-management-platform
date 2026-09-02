package com.codeaudit.code_audit_backend.agent;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

final class SecurityAgentEvidenceRedactor {

    static final String PLACEHOLDER = "[REDACTED]";

    private SecurityAgentEvidenceRedactor() {
    }

    static Result redact(Map<String, Object> source) {
        RedactionState state = new RedactionState();
        Map<String, Object> sanitized = new LinkedHashMap<String, Object>();
        if (source != null) {
            for (Map.Entry<String, Object> entry : source.entrySet()) {
                sanitized.put(entry.getKey(),
                        sanitize(entry.getKey(), entry.getValue(), state));
            }
        }
        return new Result(sanitized, state.applied);
    }

    private static Object sanitize(String key, Object value, RedactionState state) {
        if (isSensitiveField(key)) {
            if (value != null) {
                state.applied = true;
                return PLACEHOLDER;
            }
            return null;
        }
        if (value instanceof Map) {
            Map<?, ?> input = (Map<?, ?>) value;
            Map<String, Object> output = new LinkedHashMap<String, Object>();
            for (Map.Entry<?, ?> entry : input.entrySet()) {
                String nestedKey = entry.getKey() == null ? "" : String.valueOf(entry.getKey());
                output.put(nestedKey, sanitize(nestedKey, entry.getValue(), state));
            }
            return output;
        }
        if (value instanceof Iterable) {
            List<Object> output = new ArrayList<Object>();
            for (Object item : (Iterable<?>) value) {
                output.add(sanitize("", item, state));
            }
            return output;
        }
        if (PLACEHOLDER.equals(value)) {
            state.applied = true;
        }
        return value;
    }

    private static boolean isSensitiveField(String key) {
        if (key == null) {
            return false;
        }
        String normalized = key.trim().toLowerCase(Locale.ROOT)
                .replace("-", "")
                .replace("_", "");
        return "value".equals(normalized)
                || "rawvalue".equals(normalized)
                || "secretvalue".equals(normalized)
                || "password".equals(normalized)
                || "token".equals(normalized)
                || "apikey".equals(normalized)
                || "privatekey".equals(normalized)
                || "authorizationheader".equals(normalized)
                || "credential".equals(normalized)
                || "plaintext".equals(normalized)
                || "returnedvalue".equals(normalized);
    }

    static final class Result {
        private final Map<String, Object> facts;
        private final boolean applied;

        private Result(Map<String, Object> facts, boolean applied) {
            this.facts = facts;
            this.applied = applied;
        }

        Map<String, Object> getFacts() {
            return facts;
        }

        boolean isApplied() {
            return applied;
        }
    }

    private static final class RedactionState {
        private boolean applied;
    }
}
