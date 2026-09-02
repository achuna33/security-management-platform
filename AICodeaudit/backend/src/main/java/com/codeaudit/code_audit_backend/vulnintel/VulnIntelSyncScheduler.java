package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@Profile("!vuln-intel-worker")
@RequiredArgsConstructor
@Slf4j
public class VulnIntelSyncScheduler {

    private final VulnIntelSyncService syncService;
    private final VulnIntelQueryService queryService;

    @Value("${vuln.intel.sync.scheduled-enabled:false}")
    private boolean scheduledEnabled;

    @Scheduled(cron = "${vuln.intel.sync.cron:0 0 3 * * SUN}")
    public void scheduledSync() {
        if (!scheduledEnabled) {
            return;
        }
        if (!queryService.isEnabled()) {
            log.info("Skip scheduled vuln intel sync: vuln intel disabled");
            return;
        }
        if (syncService.isSyncing()) {
            log.info("Skip scheduled vuln intel sync: already running");
            return;
        }
        try {
            log.info("Starting scheduled weekly vuln intel sync");
            syncService.startSyncAsync("all", false, VulnIntelSyncService.TRIGGER_SCHEDULED);
        } catch (Exception ex) {
            log.error("Scheduled vuln intel sync failed to start: {}", ex.getMessage(), ex);
        }
    }
}
