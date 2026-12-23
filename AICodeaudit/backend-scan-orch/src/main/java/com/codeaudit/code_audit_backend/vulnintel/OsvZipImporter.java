package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.BufferedInputStream;
import java.io.InputStream;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;

/**
 * 解析 OSV 生态 all.zip（在线下载或离线上传共用）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class OsvZipImporter {

    private static final int BATCH_SIZE = 200;
    private static final int PROGRESS_NOTIFY_INTERVAL = 50;

    private final OsvZipBatchWriter batchWriter;

    @Value("${vuln.intel.sync.max-entry-bytes:52428800}")
    private int maxEntryBytes;

    public VulnIntelSyncWorker.SyncCounts importZip(
            InputStream inputStream, String ecosystem, boolean replaceExisting) throws Exception {
        return importZip(inputStream, ecosystem, replaceExisting, null);
    }

    public VulnIntelSyncWorker.SyncCounts importZip(
            InputStream inputStream,
            String ecosystem,
            boolean replaceExisting,
            OsvImportProgressListener progressListener) throws Exception {
        final boolean upsertMode = !replaceExisting;
        if (replaceExisting) {
            safeDeleteEcosystem(ecosystem);
        }
        final LocalDateTime batchSyncedAt = LocalDateTime.now();
        VulnIntelSyncWorker.SyncCounts counts = new VulnIntelSyncWorker.SyncCounts();
        List<VulnIntelEntry> batch = new ArrayList<VulnIntelEntry>();
        int lastNotifiedFiles = 0;

        try (BufferedInputStream bis = new BufferedInputStream(inputStream);
             ZipInputStream zis = new ZipInputStream(bis, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                try {
                    if (entry.isDirectory() || !entry.getName().endsWith(".json")) {
                        continue;
                    }
                    counts.filesProcessed++;
                    if (entry.getSize() > maxEntryBytes && entry.getSize() > 0) {
                        counts.filesSkipped++;
                        log.warn("Skip oversized OSV entry {} size={} ecosystem={}",
                                entry.getName(), entry.getSize(), ecosystem);
                        continue;
                    }
                    byte[] bytes = readEntryBytes(zis, maxEntryBytes);
                    if (bytes.length == 0) {
                        continue;
                    }
                    JSONObject vuln;
                    try {
                        vuln = JSON.parseObject(bytes);
                    } catch (Exception parseEx) {
                        counts.filesSkipped++;
                        log.warn("Skip invalid JSON {} ecosystem={}: {}",
                                entry.getName(), ecosystem, parseEx.getMessage());
                        continue;
                    }
                    List<VulnIntelEntry> mapped;
                    try {
                        mapped = OsvVulnJsonMapper.mapAdvisory(vuln, ecosystem, batchSyncedAt);
                    } catch (Exception mapEx) {
                        counts.filesSkipped++;
                        log.warn("Skip unmappable OSV entry {} ecosystem={}: {}",
                                entry.getName(), ecosystem, mapEx.getMessage());
                        continue;
                    }
                    batch.addAll(mapped);
                    if (batch.size() >= BATCH_SIZE) {
                        flushBatch(batch, counts, ecosystem, upsertMode);
                        lastNotifiedFiles = notifyProgress(progressListener, counts, lastNotifiedFiles);
                    }
                    if (counts.filesProcessed == 1
                            || counts.filesProcessed % PROGRESS_NOTIFY_INTERVAL == 0) {
                        log.info("OSV import {} progress: files={} entries={} skipped={}",
                                ecosystem, counts.filesProcessed, counts.entriesUpserted, counts.filesSkipped);
                        lastNotifiedFiles = notifyProgress(progressListener, counts, lastNotifiedFiles);
                    }
                } catch (Exception entryEx) {
                    counts.filesSkipped++;
                    log.warn("Skip OSV zip entry {} ecosystem={}: {}",
                            entry.getName(), ecosystem, entryEx.getMessage());
                } finally {
                    zis.closeEntry();
                }
            }
        }
        if (!batch.isEmpty()) {
            flushBatch(batch, counts, ecosystem, upsertMode);
        }
        if (upsertMode) {
            try {
                counts.entriesPruned = batchWriter.pruneStaleEntries(ecosystem, batchSyncedAt);
                log.info("OSV prune stale ecosystem={} removed={}", ecosystem, counts.entriesPruned);
            } catch (Exception ex) {
                log.warn("OSV prune stale failed ecosystem={}: {}", ecosystem, ex.getMessage());
            }
        }
        notifyProgress(progressListener, counts, lastNotifiedFiles);
        log.info("OSV import finished ecosystem={} files={} entries={} skipped={} saveFailures={}",
                ecosystem, counts.filesProcessed, counts.entriesUpserted, counts.filesSkipped, counts.saveFailures);
        return counts;
    }

    private void safeDeleteEcosystem(String ecosystem) {
        try {
            batchWriter.deleteEcosystem(ecosystem);
        } catch (Exception ex) {
            log.warn("Failed to clear ecosystem {} before import, continuing: {}", ecosystem, ex.getMessage());
        }
    }

    private void flushBatch(List<VulnIntelEntry> batch, VulnIntelSyncWorker.SyncCounts counts, String ecosystem,
            boolean upsertMode) {
        if (batch.isEmpty()) {
            return;
        }
        List<VulnIntelEntry> toSave = new ArrayList<VulnIntelEntry>(batch);
        batch.clear();
        try {
            int saved = upsertMode ? batchWriter.upsertBatchAll(toSave) : batchWriter.saveBatchAll(toSave);
            counts.entriesUpserted += saved;
        } catch (Exception batchEx) {
            log.warn("OSV batch save failed ecosystem={} size={} retrying row-by-row: {}",
                    ecosystem, toSave.size(), batchEx.getMessage());
            int saved = 0;
            for (VulnIntelEntry entry : toSave) {
                try {
                    saved += upsertMode ? batchWriter.upsertOne(entry) : batchWriter.saveOne(entry);
                } catch (Exception rowEx) {
                    log.warn("Skip OSV row {}|{}|{}: {}",
                            entry.getEcosystem(), entry.getPackageName(), entry.getOsvId(), rowEx.getMessage());
                }
            }
            counts.entriesUpserted += saved;
            counts.saveFailures += toSave.size() - saved;
        }
    }

    private int notifyProgress(
            OsvImportProgressListener listener,
            VulnIntelSyncWorker.SyncCounts counts,
            int lastNotifiedFiles) {
        if (listener != null) {
            try {
                listener.onProgress(counts.filesProcessed, counts.entriesUpserted);
            } catch (Exception ex) {
                log.warn("Progress listener failed: {}", ex.getMessage());
            }
        }
        return counts.filesProcessed;
    }

    private byte[] readEntryBytes(InputStream in, int maxBytes) throws Exception {
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        int total = 0;
        while ((n = in.read(buf)) > 0) {
            total += n;
            if (total > maxBytes) {
                throw new IllegalStateException("zip entry exceeds max size " + maxBytes);
            }
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }
}
