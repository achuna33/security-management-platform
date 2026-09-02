package com.codeaudit.code_audit_backend.integration.vulnops;

/**
 * Shared header / authority names for AICodeaudit ↔ vuln-ops integration.
 * Sync token must be configured explicitly on both sides (no built-in default).
 */
public final class IntegrationSyncConstants {

    public static final String TOKEN_HEADER = "X-Integration-Token";

    private IntegrationSyncConstants() {
    }
}
