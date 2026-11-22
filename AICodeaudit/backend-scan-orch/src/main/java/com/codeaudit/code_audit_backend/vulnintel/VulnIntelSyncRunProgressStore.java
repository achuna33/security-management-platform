package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;

/**
 * 漏洞库同步任务进度/终态写入，REQUIRES_NEW 独立事务：
 * 即使调用方（如历史遗留的长事务）尚未提交，进度也立即落库，
 * vuln_intel_sync_run 行锁只瞬时持有，不随外层任务拖长。
 */
@Component
@RequiredArgsConstructor
public class VulnIntelSyncRunProgressStore {

    private final VulnIntelSyncRunRepository syncRunRepository;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void update(Long runId, int files, int entries, String currentEco, String stage,
            String error, Integer currentEcoFiles) {
        syncRunRepository.findById(runId).ifPresent(run -> {
            run.setFilesProcessed(files);
            run.setEntriesUpserted(entries);
            if (StringUtils.hasText(currentEco)) {
                run.setCurrentEcosystem(currentEco);
            }
            if (StringUtils.hasText(stage)) {
                run.setSyncStage(stage);
            }
            if (currentEcoFiles != null) {
                run.setCurrentEcosystemFilesProcessed(currentEcoFiles);
            } else if ("downloading".equals(stage) || "starting".equals(stage)) {
                run.setCurrentEcosystemFilesProcessed(0);
            }
            if (error != null) {
                run.setErrorMessage(error);
            }
            syncRunRepository.save(run);
        });
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void finish(Long runId, String status, int files, int entries, String error) {
        syncRunRepository.findById(runId).ifPresent(run -> {
            run.setStatus(status);
            run.setFinishedAt(LocalDateTime.now());
            run.setFilesProcessed(files);
            run.setEntriesUpserted(entries);
            run.setErrorMessage(error);
            run.setSyncStage("done");
            run.setCurrentEcosystem(null);
            syncRunRepository.save(run);
        });
    }

    /** 仅当任务仍处 running 时原子置为 failed，保留既有计数。 */
    public boolean markFailedIfRunning(Long runId, String reason) {
        return syncRunRepository.markRunFailedIfRunning(runId, LocalDateTime.now(), reason) > 0;
    }
}
