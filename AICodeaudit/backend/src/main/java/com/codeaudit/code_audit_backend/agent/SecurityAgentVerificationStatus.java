package com.codeaudit.code_audit_backend.agent;

import org.springframework.util.StringUtils;

import java.util.Locale;

public enum SecurityAgentVerificationStatus {
    STATIC_DETECTED,
    AI_ACCEPTED,
    AI_REJECTED,
    VERIFY_PLANNED,
    VERIFY_RUNNING,
    VERIFIED,
    DISPROVED,
    INCONCLUSIVE,
    SKIPPED_POLICY,
    SKIPPED_ENVIRONMENT,
    VERIFY_ERROR;

    public String value() {
        return name();
    }

    public static String normalize(String value) {
        if (!StringUtils.hasText(value)) {
            return STATIC_DETECTED.value();
        }
        String normalized = value.trim().toUpperCase(Locale.ROOT);
        if ("STATIC_EVIDENCE".equals(normalized) || "STATIC".equals(normalized)) {
            return STATIC_DETECTED.value();
        }
        for (SecurityAgentVerificationStatus status : values()) {
            if (status.name().equals(normalized)) {
                return status.value();
            }
        }
        return STATIC_DETECTED.value();
    }
}
