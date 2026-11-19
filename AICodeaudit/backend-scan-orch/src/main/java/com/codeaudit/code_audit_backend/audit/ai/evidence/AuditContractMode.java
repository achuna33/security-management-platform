package com.codeaudit.code_audit_backend.audit.ai.evidence;

public enum AuditContractMode {
    LEGACY, SHADOW_V2, ENFORCE_V2;

    public static AuditContractMode parse(String value) {
        if (value == null || value.trim().isEmpty()) return LEGACY;
        try {
            return valueOf(value.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("INVALID_AUDIT_CONTRACT_MODE");
        }
    }

    public static long shadowBudget(Long value) {
        if (value == null) return 0;
        if (value < 0 || value > 1000000000L) throw new IllegalArgumentException("INVALID_SHADOW_TOKEN_BUDGET");
        return value;
    }
}
