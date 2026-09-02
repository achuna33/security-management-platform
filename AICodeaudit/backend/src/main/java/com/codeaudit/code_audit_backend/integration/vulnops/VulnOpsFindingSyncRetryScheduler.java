package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;

/**
 * Lightweight retry for findings that failed or never completed sync to vuln-ops.
 * Full outbox/DLQ can replace this later; this covers transient network/API failures.
 */
@Component
public class VulnOpsFindingSyncRetryScheduler {

    private static final Logger logger = LoggerFactory.getLogger(VulnOpsFindingSyncRetryScheduler.class);

    private final VulnOpsIntegrationProperties properties;
    private final VulnOpsFindingSyncService findingSyncService;
    private final ProjectFindingRepository projectFindingRepository;

    public VulnOpsFindingSyncRetryScheduler(
            VulnOpsIntegrationProperties properties,
            VulnOpsFindingSyncService findingSyncService,
            ProjectFindingRepository projectFindingRepository) {
        this.properties = properties;
        this.findingSyncService = findingSyncService;
        this.projectFindingRepository = projectFindingRepository;
    }

    @Scheduled(fixedDelayString = "${vuln-ops.sync-retry-interval-ms:300000}")
    public void retryFailedSyncs() {
        if (!properties.isSyncRetryEnabled() || !findingSyncService.isConfigured()) {
            return;
        }
        LocalDateTime before = LocalDateTime.now().minusMinutes(
                Math.max(properties.getSyncRetryCooldownMinutes(), 1));
        int batchSize = Math.max(properties.getSyncRetryBatchSize(), 1);
        List<String> statuses = Arrays.asList(
                VulnOpsFindingSyncStatus.FAILED,
                VulnOpsFindingSyncStatus.PENDING,
                VulnOpsFindingSyncStatus.PARTIAL);
        List<ProjectFinding> candidates = projectFindingRepository.findVulnOpsSyncRetryCandidates(
                statuses, before, PageRequest.of(0, batchSize));
        if (candidates.isEmpty()) {
            return;
        }
        int ok = 0;
        int fail = 0;
        for (ProjectFinding finding : candidates) {
            if (!FindingSyncEligibility.isEligible(finding, properties.getSyncFindingStatusSet())) {
                continue;
            }
            try {
                findingSyncService.syncFinding(finding, finding.getLastSeenTaskId());
                ok++;
            } catch (Exception ex) {
                fail++;
                logger.warn("Vuln-ops sync retry failed findingId={}: {}", finding.getId(), ex.getMessage());
            }
        }
        if (ok > 0 || fail > 0) {
            logger.info("Vuln-ops sync retry finished candidates={} ok={} fail={}",
                    candidates.size(), ok, fail);
        }
    }
}
