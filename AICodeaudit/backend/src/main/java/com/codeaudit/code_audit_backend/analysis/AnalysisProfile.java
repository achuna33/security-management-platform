package com.codeaudit.code_audit_backend.analysis;

import org.springframework.util.StringUtils;

public enum AnalysisProfile {
    FAST,
    BALANCED,
    DEEP,
    VERIFY_ONLY;

    public static String normalize(String profile) {
        if (!StringUtils.hasText(profile)) {
            return FAST.name();
        }
        String value = profile.trim().replace('-', '_').toUpperCase();
        for (AnalysisProfile p : values()) {
            if (p.name().equals(value)) {
                return p.name();
            }
        }
        return FAST.name();
    }
}
