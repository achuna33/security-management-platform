package com.codeaudit.code_audit_backend.vulnintel;

import lombok.extern.slf4j.Slf4j;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;

/**
 * 漏洞库同步任务进度写入，独立类以避免匿名内部类通过 synthetic accessor 调用 outer private 方法。
 */
@Slf4j
public class VulnIntelSyncRunProgress {

    private final Long runId;
    private final VulnIntelSyncRunRepository syncRunRepository;

    public VulnIntelSyncRunProgress(Long runId, VulnIntelSyncRunRepository syncRunRepository) {
        this.runId = runId;
        this.syncRunRepository = syncRunRepository;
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
        } catch (Exception ex) {
            log.warn("Failed to update vuln intel sync progress runId={}: {}", runId, ex.getMessage());
        }
    }

    public void finish(String status, int files, int entries, String error) {
        try {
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
        } catch (Exception ex) {
            log.error("Failed to finish vuln intel sync run id={}: {}", runId, ex.getMessage(), ex);
        }
    }

    public void failIfStillRunning(String message) {
        try {
            syncRunRepository.findById(runId).ifPresent(run -> {
                if ("running".equals(run.getStatus())) {
                    int files = run.getFilesProcessed() != null ? run.getFilesProcessed() : 0;
                    int entries = run.getEntriesUpserted() != null ? run.getEntriesUpserted() : 0;
                    finish("failed", files, entries, message);
                }
            });
        } catch (Exception ex) {
            log.error("Failed to mark vuln intel run as failed id={}: {}", runId, ex.getMessage(), ex);
        }
    }
}
