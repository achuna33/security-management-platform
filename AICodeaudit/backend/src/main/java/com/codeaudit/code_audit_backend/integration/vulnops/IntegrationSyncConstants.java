package com.codeaudit.code_audit_backend.integration.vulnops;

/**
 * AICodeaudit 与漏洞运营系统之间的内置集成同步密钥（X-Integration-Token）。
 * 两侧须保持一致，无需在界面或 .env 中单独配置。
 */
public final class IntegrationSyncConstants {

    public static final String DEFAULT_SYNC_TOKEN = "codeaudit-vulnops-internal-sync-v1";

    private IntegrationSyncConstants() {
    }
}
