package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;

@Component
@RequiredArgsConstructor
@Slf4j
public class VulnIntelSyncWorker {

    private final OsvZipImporter osvZipImporter;
    private final OsvZipRemoteClient remoteClient;
    private final VulnIntelRemoteSnapshotService snapshotService;
    private final VulnIntelEntryRepository entryRepository;

    public SyncCounts syncEcosystem(String ecosystem, OsvImportProgressListener progressListener) throws Exception {
        return syncEcosystem(ecosystem, false, progressListener, null);
    }

    public SyncCounts syncEcosystem(
            String ecosystem,
            OsvImportProgressListener progressListener,
            OsvSyncStageListener stageListener) throws Exception {
        return syncEcosystem(ecosystem, false, progressListener, stageListener);
    }

    public SyncCounts syncEcosystem(
            String ecosystem,
            boolean forceFullDownload,
            OsvImportProgressListener progressListener,
            OsvSyncStageListener stageListener) throws Exception {
        log.info("Starting OSV online sync for ecosystem={} force={}", ecosystem, forceFullDownload);
        if (stageListener != null) {
            safeStage(stageListener, ecosystem, "downloading");
        }

        OsvZipFetchResult fetch = remoteClient.fetchZip(ecosystem, forceFullDownload, snapshotService);
        if (fetch.isSkipped()) {
            SyncCounts skipped = new SyncCounts();
            skipped.skippedUnchanged = true;
            skipped.unchangedEtag = fetch.getRemoteMetadata() != null ? fetch.getRemoteMetadata().getEtag() : null;
            if (stageListener != null) {
                safeStage(stageListener, ecosystem, "skipped");
            }
            log.info("OSV sync skipped unchanged ecosystem={}", ecosystem);
            return skipped;
        }

        File tempZip = fetch.getTempZip();
        try {
            if (stageListener != null) {
                safeStage(stageListener, ecosystem, "importing");
            }
            try (InputStream fis = new BufferedInputStream(Files.newInputStream(tempZip.toPath()))) {
                SyncCounts counts = osvZipImporter.importZip(fis, ecosystem, false, progressListener);
                snapshotService.recordSuccessfulImport(
                        ecosystem,
                        fetch.getRemoteMetadata(),
                        entryRepository.countByEcosystem(ecosystem));
                return counts;
            }
        } finally {
            if (tempZip != null && tempZip.exists() && !tempZip.delete()) {
                log.warn("Failed to delete temp OSV zip: {}", tempZip.getAbsolutePath());
            }
        }
    }

    /** @deprecated use overload with listeners */
    public SyncCounts syncEcosystem(String ecosystem) throws Exception {
        return syncEcosystem(ecosystem, false, null, null);
    }

    private void safeStage(OsvSyncStageListener listener, String ecosystem, String stage) {
        try {
            listener.onStage(ecosystem, stage);
        } catch (Exception ex) {
            log.warn("Stage listener failed ecosystem={} stage={}: {}", ecosystem, stage, ex.getMessage());
        }
    }

    public static class SyncCounts {
        public int filesProcessed;
        public int entriesUpserted;
        /** 损坏、超大或无法解析的 advisory 文件数 */
        public int filesSkipped;
        /** 写入 DB 失败的行数 */
        public int saveFailures;
        /** 远端 all.zip 未变化，跳过下载与导入 */
        public boolean skippedUnchanged;
        public String unchangedEtag;
        /** upsert 模式下清理的过期条目数 */
        public int entriesPruned;
    }
}
