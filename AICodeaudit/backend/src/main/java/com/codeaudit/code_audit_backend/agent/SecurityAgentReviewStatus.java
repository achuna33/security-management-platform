package com.codeaudit.code_audit_backend.agent;

import org.springframework.util.StringUtils;

import java.util.Locale;

public enum SecurityAgentReviewStatus {
    UNREVIEWED,
    ACCEPTED,
    REJECTED,
    ERROR;

    public String value() {
        return name();
    }

    public static String normalize(String value) {
        if (!StringUtils.hasText(value)) {
            return UNREVIEWED.value();
        }
        String normalized = value.trim().toUpperCase(Locale.ROOT);
        for (SecurityAgentReviewStatus status : values()) {
            if (status.name().equals(normalized)) {
                return status.value();
            }
        }
        return UNREVIEWED.value();
    }
}
