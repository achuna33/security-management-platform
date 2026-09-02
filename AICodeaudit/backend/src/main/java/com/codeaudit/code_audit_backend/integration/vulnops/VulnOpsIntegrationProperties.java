package com.codeaudit.code_audit_backend.integration.vulnops;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Data
@Component
@ConfigurationProperties(prefix = "vuln-ops")
public class VulnOpsIntegrationProperties {

    /** Vuln-ops API base URL；运行时以系统设置（system_settings）为准 */
    private String apiBaseUrl = "";

    /**
     * Shared integration token (X-Integration-Token).
     * Must match vuln-ops {@code integration.sast.sync-token}; no built-in default.
     */
    private String syncToken = "";

    /** 默认关闭，需在「系统设置 → 漏洞运营集成」启用并填写地址与令牌 */
    private boolean enabled = false;

    /** Push system档案 to vuln-ops after create/update */
    private boolean autoSyncOnChange = true;

    /** Push findings to vuln-ops after scan merge */
    private boolean autoSyncFindingsOnScan = true;

    /** Max findings per batch request */
    private int findingBatchSize = 200;

    /** 同步到漏洞运营的台账状态，逗号分隔；默认仅 confirmed（已确认漏洞） */
    private String syncFindingStatuses = "confirmed";

    /** 失败/待同步台账定时重试（轻量，非完整 outbox） */
    private boolean syncRetryEnabled = true;

    /** 重试调度间隔（毫秒） */
    private long syncRetryIntervalMs = 300_000L;

    /** 距上次同步尝试至少间隔多少分钟才再试 */
    private int syncRetryCooldownMinutes = 5;

    /** 每次调度最多重试条数 */
    private int syncRetryBatchSize = 50;

    public boolean isConfigured() {
        return enabled && hasText(apiBaseUrl) && hasText(syncToken);
    }

    public java.util.Set<String> getSyncFindingStatusSet() {
        return FindingSyncEligibility.parseStatuses(syncFindingStatuses);
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }
}
