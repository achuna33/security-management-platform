package com.codeaudit.code_audit_backend.analysis.framework;

public final class FrameworkModelHealth {

    private final boolean healthy;
    private final String reason;

    public FrameworkModelHealth(boolean healthy, String reason) {
        this.healthy = healthy;
        this.reason = reason;
    }

    public boolean isHealthy() {
        return healthy;
    }

    public String getReason() {
        return reason;
    }
}
