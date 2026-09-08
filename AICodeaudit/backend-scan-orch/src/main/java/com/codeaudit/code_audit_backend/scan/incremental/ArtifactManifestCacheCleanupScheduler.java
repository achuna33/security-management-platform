package com.codeaudit.code_audit_backend.scan.incremental;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
@Slf4j
public class ArtifactManifestCacheCleanupScheduler {

    private final ArtifactManifestCacheService cacheService;
    private final IncrementalScanRuntimeMetrics runtimeMetrics;

    @Value("${scan.incremental.manifest-cache-cleanup-enabled:true}")
    private boolean cleanupEnabled;

    @Value("${scan.incremental.manifest-cache-retention-days:90}")
    private int retentionDays;

    @Scheduled(cron = "${scan.incremental.manifest-cache-cleanup-cron:0 30 3 * * ?}")
    public void cleanup() {
        if (!cleanupEnabled) {
            return;
        }
        try {
            int deleted = cacheService.deleteExpired(retentionDays);
            runtimeMetrics.recordManifestCleanup(deleted, true);
            if (deleted > 0) {
                log.info("Manifest cache cleanup completed retentionDays={} deleted={}",
                        Math.max(1, retentionDays), deleted);
            }
        } catch (Exception ex) {
            runtimeMetrics.recordManifestCleanup(0, false);
            log.warn("Manifest cache cleanup failed retentionDays={}: {}",
                    Math.max(1, retentionDays), ex.getMessage());
        }
    }
}
