package com.codeaudit.code_audit_backend.finding;

import java.util.Locale;

public enum FindingSeverity {
    CRITICAL("CRITICAL"),
    HIGH("HIGH"),
    MEDIUM("MEDIUM"),
    LOW("LOW");

    private final String value;

    FindingSeverity(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }

    public static String normalize(String severity) {
        if (severity == null || severity.trim().isEmpty()) {
            throw new IllegalArgumentException("severity 不能为空");
        }
        String normalized = severity.trim().toUpperCase(Locale.ROOT);
        for (FindingSeverity fs : values()) {
            if (fs.value.equals(normalized)) {
                return fs.value;
            }
        }
        throw new IllegalArgumentException("不支持的等级: " + severity);
    }
}
