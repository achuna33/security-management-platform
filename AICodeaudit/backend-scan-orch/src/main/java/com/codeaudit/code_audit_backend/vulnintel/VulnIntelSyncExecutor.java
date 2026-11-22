package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSON;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/**
 * 漏洞库同步实际执行逻辑（Web 进程内回退与独立 Worker 进程共用）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class VulnIntelSyncExecutor {

    private final VulnIntelSyncWorker syncWorker;
    private final OsvZipImporter osvZipImporter;
    private final VulnIntelNvdEnrichmentWorker nvdEnrichmentWorker;
    private final VulnIntelRemoteSnapshotService snapshotService;
    private final VulnIntelSyncValidator syncValidator;
    private final VulnIntelEntryRepository entryRepository;
    private final VulnIntelSyncRunRepository syncRunRepository;
    private final VulnIntelSyncRunProgressStore progressStore;

    @Value("${vuln.intel.nvd.enrich.after-sync:true}")
    private boolean nvdEnrichAfterSync;

    @Value("${vuln.intel.sync.ecosystems:Maven,npm}")
    private String syncEcosystemsConfig;

    public void executeRun(Long runId) throws Exception {
        VulnIntelSyncRun run = syncRunRepository.findById(runId)
                .orElseThrow(() -> new IllegalArgumentException("同步任务不存在: " + runId));
        if (!"running".equals(run.getStatus())) {
            log.warn("Skip vuln intel worker runId={} status={}", runId, run.getStatus());
            return;
        }
        String operation = run.getOperation() != null ? run.getOperation() : "sync";
        VulnIntelSyncRunProgress progress = new VulnIntelSyncRunProgress(runId, progressStore);
        try {
            if ("sync".equals(operation)) {
                boolean force = Boolean.TRUE.equals(run.getForceFullDownload());
                List<String> ecosystems = resolveEcosystemsForRun(run);
                executeOnlineSync(runId, progress, ecosystems, force);
            } else if ("import_batch".equals(operation)) {
                executeBatchImport(runId, progress, run);
            } else if ("import".equals(operation)) {
                executeImport(runId, progress, run);
            } else if ("nvd_enrich".equals(operation)) {
                executeNvdEnrich(runId, progress);
            } else {
                progress.finish("failed", 0, 0, "未知任务类型: " + operation);
            }
        } catch (Throwable t) {
            log.error("Vuln intel worker crashed runId={}: {}", runId, t.getMessage(), t);
            progress.failIfStillRunning(VulnIntelSyncErrorHelper.taskFailureMessage(t));
            throw t;
        }
    }

    private List<String> resolveEcosystemsForRun(VulnIntelSyncRun run) {
        String eco = run.getEcosystem();
        if (eco == null || eco.trim().isEmpty() || "all".equalsIgnoreCase(eco.trim())) {
            List<String> list = new ArrayList<String>();
            for (String part : syncEcosystemsConfig.split(",")) {
                if (part != null && !part.trim().isEmpty()) {
                    list.add(com.codeaudit.code_audit_backend.component.EcosystemNormalizer.toOsv(part.trim()));
                }
            }
            if (list.isEmpty()) {
                list.add("Maven");
                list.add("npm");
            }
            return list;
        }
        return java.util.Collections.singletonList(
                com.codeaudit.code_audit_backend.component.EcosystemNormalizer.toOsv(eco.trim()));
    }

    public void executeOnlineSync(Long runId, VulnIntelSyncRunProgress progress,
            List<String> ecosystems, boolean forceFullDownload) {
        int totalFiles = 0;
        int totalEntries = 0;
        List<String> errors = new ArrayList<String>();
        List<String> warnings = new ArrayList<String>();
        for (String eco : ecosystems) {
            final int baseFiles = totalFiles;
            final int baseEntries = totalEntries;
            long entriesBefore = entryRepository.countByEcosystem(eco);
            try {
                log.info("Vuln intel sync starting ecosystem={} runId={} force={}", eco, runId, forceFullDownload);
                progress.update(baseFiles, baseEntries, eco, "downloading", 0);
                VulnIntelSyncWorker.SyncCounts counts = syncWorker.syncEcosystem(
                        eco,
                        forceFullDownload,
                        new OsvImportProgressListener() {
                            @Override
                            public void onProgress(int filesProcessed, int entriesUpserted) {
                                progress.update(baseFiles + filesProcessed, baseEntries + entriesUpserted,
                                        eco, "importing", filesProcessed);
                            }
                        },
                        new OsvSyncStageListener() {
                            @Override
                            public void onStage(String ecosystem, String stage) {
                                progress.update(baseFiles, baseEntries, ecosystem, stage, 0);
                            }
                        });
                totalFiles += counts.filesProcessed;
                totalEntries += counts.entriesUpserted;
                progress.update(totalFiles, totalEntries, eco, "importing");
                appendSkipWarnings(warnings, eco, counts);
                warnings.addAll(syncValidator.validateAfterImport(eco, counts, entriesBefore));
                log.info("Vuln intel sync finished ecosystem={} files={} entries={} skipped={} pruned={}",
                        eco, counts.filesProcessed, counts.entriesUpserted, counts.filesSkipped, counts.entriesPruned);
            } catch (Exception ex) {
                log.error("Vuln intel sync failed ecosystem={} runId={}: {}", eco, runId, ex.getMessage(), ex);
                errors.add(eco + ": " + VulnIntelSyncErrorHelper.safeMessage(ex));
            }
        }
        String warningMsg = warnings.isEmpty() ? null : String.join("; ", warnings);
        if (errors.isEmpty()) {
            if (nvdEnrichAfterSync && totalEntries > 0) {
                warningMsg = runNvdEnrichAfterSync(runId, progress, warningMsg);
            }
            progress.finish("success", totalFiles, totalEntries, warningMsg);
            log.info("Vuln intel full sync completed runId={} files={} entries={}", runId, totalFiles, totalEntries);
        } else if (errors.size() < ecosystems.size()) {
            String msg = "部分生态同步失败: " + String.join("; ", errors);
            if (warningMsg != null) {
                msg = msg + " | " + warningMsg;
            }
            if (nvdEnrichAfterSync && totalEntries > 0) {
                msg = runNvdEnrichAfterSync(runId, progress, msg);
            }
            progress.finish("success", totalFiles, totalEntries, msg);
            log.warn("Vuln intel partial sync runId={}: {}", runId, msg);
        } else {
            String msg = String.join("; ", errors);
            if (warningMsg != null) {
                msg = msg + " | " + warningMsg;
            }
            progress.finish("failed", totalFiles, totalEntries, msg);
        }
    }

    public void executeImport(Long runId, VulnIntelSyncRunProgress progress, VulnIntelSyncRun run) {
        int totalFiles = 0;
        int totalEntries = 0;
        String ecosystem = run.getEcosystem();
        boolean replaceExisting = !Boolean.FALSE.equals(run.getForceFullDownload());
        try {
            progress.update(0, 0, ecosystem, "importing", 0);
            InputStream inputStream = openImportStream(run);
            VulnIntelSyncWorker.SyncCounts counts = osvZipImporter.importZip(
                    inputStream, ecosystem, replaceExisting, new OsvImportProgressListener() {
                        @Override
                        public void onProgress(int filesProcessed, int entriesUpserted) {
                            progress.update(filesProcessed, entriesUpserted, ecosystem, "importing", filesProcessed);
                        }
                    });
            totalFiles = counts.filesProcessed;
            totalEntries = counts.entriesUpserted;
            progress.update(totalFiles, totalEntries, ecosystem, "importing");
            if (replaceExisting) {
                snapshotService.clearEcosystem(ecosystem);
            }
            progress.finish("success", totalFiles, totalEntries, null);
            log.info("Vuln intel offline import completed runId={} ecosystem={} entries={}", runId, ecosystem, totalEntries);
        } catch (Exception ex) {
            log.error("Vuln intel offline import failed runId={}: {}", runId, ex.getMessage(), ex);
            progress.finish("failed", totalFiles, totalEntries, VulnIntelSyncErrorHelper.safeMessage(ex));
        } finally {
            deleteImportFileQuietly(run.getImportFilePath());
        }
    }

    public void executeBatchImport(Long runId, VulnIntelSyncRunProgress progress, VulnIntelSyncRun run) {
        int totalFiles = 0;
        int totalEntries = 0;
        List<String> errors = new ArrayList<String>();
        List<String> zipPaths = new ArrayList<String>();
        String manifestPath = run.getImportFilePath();
        try {
            VulnIntelImportManifest manifest = readImportManifest(manifestPath);
            boolean replaceExisting = manifest.isReplaceExisting();
            List<VulnIntelImportManifest.Item> items = manifest.getItems();
            if (items == null || items.isEmpty()) {
                throw new IllegalStateException("批量导入清单为空");
            }
            for (VulnIntelImportManifest.Item item : items) {
                if (item == null || item.getFilePath() == null) {
                    continue;
                }
                zipPaths.add(item.getFilePath());
            }
            for (VulnIntelImportManifest.Item item : items) {
                if (item == null || item.getFilePath() == null || item.getEcosystem() == null) {
                    continue;
                }
                final String ecosystem = item.getEcosystem();
                final int baseFiles = totalFiles;
                final int baseEntries = totalEntries;
                try {
                    progress.update(baseFiles, baseEntries, ecosystem, "importing", 0);
                    InputStream inputStream = Files.newInputStream(Paths.get(item.getFilePath()));
                    VulnIntelSyncWorker.SyncCounts counts = osvZipImporter.importZip(
                            inputStream, ecosystem, replaceExisting, new OsvImportProgressListener() {
                                @Override
                                public void onProgress(int filesProcessed, int entriesUpserted) {
                                    progress.update(baseFiles + filesProcessed, baseEntries + entriesUpserted,
                                            ecosystem, "importing", filesProcessed);
                                }
                            });
                    totalFiles += counts.filesProcessed;
                    totalEntries += counts.entriesUpserted;
                    progress.update(totalFiles, totalEntries, ecosystem, "importing");
                    if (replaceExisting) {
                        snapshotService.clearEcosystem(ecosystem);
                    }
                    log.info("Vuln intel batch import finished ecosystem={} entries={}", ecosystem, counts.entriesUpserted);
                } catch (Exception ex) {
                    log.error("Vuln intel batch import failed ecosystem={} runId={}: {}",
                            ecosystem, runId, ex.getMessage(), ex);
                    errors.add(ecosystem + ": " + VulnIntelSyncErrorHelper.safeMessage(ex));
                }
            }
            if (errors.isEmpty()) {
                progress.finish("success", totalFiles, totalEntries, null);
            } else if (errors.size() < items.size()) {
                progress.finish("success", totalFiles, totalEntries, "部分生态导入失败: " + String.join("; ", errors));
            } else {
                progress.finish("failed", totalFiles, totalEntries, String.join("; ", errors));
            }
        } catch (Exception ex) {
            log.error("Vuln intel batch import failed runId={}: {}", runId, ex.getMessage(), ex);
            progress.finish("failed", totalFiles, totalEntries, VulnIntelSyncErrorHelper.safeMessage(ex));
        } finally {
            deleteImportFileQuietly(manifestPath);
            for (String zipPath : zipPaths) {
                deleteImportFileQuietly(zipPath);
            }
        }
    }

    public void executeNvdEnrich(Long runId, VulnIntelSyncRunProgress progress) {
        final int[] progressCounts = new int[] {0, 0};
        try {
            progress.update(0, 0, "all", "enriching");
            VulnIntelNvdEnrichmentWorker.EnrichCounts counts = nvdEnrichmentWorker.enrichAll(
                    new java.util.function.IntConsumer() {
                        @Override
                        public void accept(int value) {
                            progressCounts[0] = value;
                            progress.update(value, progressCounts[1], "all", "enriching");
                        }
                    });
            progressCounts[0] = counts.cveCandidates;
            progressCounts[1] = counts.entriesUpdated;
            progress.update(counts.cveFetched + counts.cveFailed, progressCounts[1], "all", "enriching");
            String msg = counts.cveFailed > 0
                    ? "部分 CVE 拉取失败: " + counts.cveFailed + " 条"
                    : null;
            progress.finish("success", counts.cveCandidates, progressCounts[1], msg);
            log.info("NVD enrich completed runId={} cves={} updated={}", runId, counts.cveFetched, progressCounts[1]);
        } catch (Exception ex) {
            log.error("NVD enrich failed runId={}: {}", runId, ex.getMessage(), ex);
            progress.finish("failed", progressCounts[0], progressCounts[1], VulnIntelSyncErrorHelper.safeMessage(ex));
        } catch (Throwable t) {
            log.error("NVD enrich crashed runId={}: {}", runId, t.getMessage(), t);
            progress.finish("failed", progressCounts[0], progressCounts[1], VulnIntelSyncErrorHelper.taskFailureMessage(t));
        }
    }

    private VulnIntelImportManifest readImportManifest(String manifestPath) throws Exception {
        if (manifestPath == null || manifestPath.trim().isEmpty()) {
            throw new IllegalStateException("批量导入缺少 manifest 文件");
        }
        byte[] bytes = Files.readAllBytes(Paths.get(manifestPath));
        VulnIntelImportManifest manifest = JSON.parseObject(bytes, VulnIntelImportManifest.class);
        if (manifest == null) {
            throw new IllegalStateException("无法解析批量导入 manifest");
        }
        return manifest;
    }

    private InputStream openImportStream(VulnIntelSyncRun run) throws Exception {
        if (run.getImportFilePath() != null && !run.getImportFilePath().trim().isEmpty()) {
            return Files.newInputStream(Paths.get(run.getImportFilePath()));
        }
        throw new IllegalStateException("离线导入缺少文件路径");
    }

    private void deleteImportFileQuietly(String path) {
        if (path == null || path.trim().isEmpty()) {
            return;
        }
        try {
            Files.deleteIfExists(Paths.get(path));
        } catch (Exception ex) {
            log.warn("Failed to delete import temp file {}: {}", path, ex.getMessage());
        }
    }

    private String runNvdEnrichAfterSync(Long runId, VulnIntelSyncRunProgress progress, String existingWarnings) {
        try {
            log.info("Starting post-sync NVD enrichment runId={}", runId);
            progress.update(0, 0, "all", "enriching");
            VulnIntelNvdEnrichmentWorker.EnrichCounts counts = nvdEnrichmentWorker.enrichAll(
                    new java.util.function.IntConsumer() {
                        @Override
                        public void accept(int value) {
                            progress.update(value, 0, "all", "enriching");
                        }
                    });
            String nvdNote = "NVD 补强完成：更新 " + counts.entriesUpdated + " 条";
            if (counts.cveFailed > 0) {
                nvdNote = nvdNote + "，" + counts.cveFailed + " 个 CVE 拉取失败";
            }
            if (existingWarnings == null || existingWarnings.trim().isEmpty()) {
                return nvdNote;
            }
            return existingWarnings + " | " + nvdNote;
        } catch (Exception ex) {
            log.warn("Post-sync NVD enrichment failed runId={}: {}", runId, ex.getMessage());
            String failNote = "NVD 补强失败: " + VulnIntelSyncErrorHelper.safeMessage(ex);
            if (existingWarnings == null || existingWarnings.trim().isEmpty()) {
                return failNote;
            }
            return existingWarnings + " | " + failNote;
        }
    }

    private void appendSkipWarnings(List<String> warnings, String eco, VulnIntelSyncWorker.SyncCounts counts) {
        if (counts == null) {
            return;
        }
        if (counts.skippedUnchanged) {
            warnings.add(eco + ": 远程 all.zip 未变化，已跳过下载与导入");
            return;
        }
        if (counts.filesSkipped > 0) {
            warnings.add(eco + ": 跳过 " + counts.filesSkipped + " 个损坏/超大条目（已继续导入其余数据）");
        }
        if (counts.saveFailures > 0) {
            warnings.add(eco + ": " + counts.saveFailures + " 条记录写入失败（已跳过并继续）");
        }
    }
}
