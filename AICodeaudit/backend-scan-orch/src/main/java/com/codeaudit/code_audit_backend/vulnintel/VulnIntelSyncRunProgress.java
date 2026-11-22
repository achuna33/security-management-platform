package com.codeaudit.code_audit_backend.vulnintel;

import lombok.extern.slf4j.Slf4j;

/**
 * 漏洞库同步任务进度写入门面，独立类以避免匿名内部类通过 synthetic accessor 调用 outer private 方法。
 * 实际落库委托 {@link VulnIntelSyncRunProgressStore}（REQUIRES_NEW），保证进度立即提交。
 */
@Slf4j
public class VulnIntelSyncRunProgress {

    private final Long runId;
    private final VulnIntelSyncRunProgressStore progressStore;

    public VulnIntelSyncRunProgress(Long runId, VulnIntelSyncRunProgressStore progressStore) {
        this.runId = runId;
        this.progressStore = progressStore;
    }

    public void update(int files, int entries, String currentEco, String stage) {
        update(files, entries, currentEco, stage, null, null);
    }

    public void update(int files, int entries, String currentEco, String stage, Integer currentEcoFiles) {
        update(files, entries, currentEco, stage, null, currentEcoFiles);
    }

    public void update(int files, int entries, String currentEco, String stage, String error) {
        update(files, entries, currentEco, stage, error, null);
    }

    public void update(int files, int entries, String currentEco, String stage, String error, Integer currentEcoFiles) {
        try {
            progressStore.update(runId, files, entries, currentEco, stage, error, currentEcoFiles);
        } catch (Exception ex) {
            log.warn("Failed to update vuln intel sync progress runId={}: {}", runId, ex.getMessage());
        }
    }

    public void finish(String status, int files, int entries, String error) {
        try {
            progressStore.finish(runId, status, files, entries, error);
        } catch (Exception ex) {
            log.error("Failed to finish vuln intel sync run id={}: {}", runId, ex.getMessage(), ex);
        }
    }

    public void failIfStillRunning(String message) {
        try {
            progressStore.markFailedIfRunning(runId, message);
        } catch (Exception ex) {
            log.error("Failed to mark vuln intel run as failed id={}: {}", runId, ex.getMessage(), ex);
        }
    }
}
