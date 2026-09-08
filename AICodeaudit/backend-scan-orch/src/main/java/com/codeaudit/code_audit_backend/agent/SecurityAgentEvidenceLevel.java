package com.codeaudit.code_audit_backend.agent;

import org.springframework.util.StringUtils;

import java.util.Locale;

public enum SecurityAgentEvidenceLevel {
    E0,
    E1,
    E2,
    E3,
    E4;

    public String value() {
        return name();
    }

    public static String normalize(String value) {
        if (!StringUtils.hasText(value)) {
            return E1.value();
        }
        String normalized = value.trim().toUpperCase(Locale.ROOT);
        for (SecurityAgentEvidenceLevel level : values()) {
            if (level.name().equals(normalized)) {
                return level.value();
            }
        }
        return E1.value();
    }
}
