package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * NVD 补强编排：限速 sleep 与 CVE HTTP 拉取在事务外执行，
 * 每个 CVE 的落库走 {@link VulnIntelNvdEnrichBatchWriter} 独立短事务。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class VulnIntelNvdEnrichmentWorker {

    private final VulnIntelEntryRepository entryRepository;
    private final CveMetadataRepository cveMetadataRepository;
    private final VulnIntelNvdClient nvdClient;
    private final VulnIntelNvdEnrichBatchWriter enrichBatchWriter;

    @Value("${vuln.intel.nvd.enrich.max-cves:0}")
    private int maxCves;

    public static class EnrichCounts {
        public int cveCandidates;
        public int cveFetched;
        public int entriesUpdated;
        public int cveFailed;
    }

    public EnrichCounts enrichAll(java.util.function.IntConsumer progressCallback) throws InterruptedException {
        EnrichCounts counts = new EnrichCounts();
        Set<String> cveIds = collectDistinctCveIds();
        counts.cveCandidates = cveIds.size();
        if (progressCallback != null) {
            progressCallback.accept(0);
        }

        int processed = 0;
        for (String cveId : cveIds) {
            try {
                if (maxCves > 0 && processed >= maxCves) {
                    log.info("NVD enrich reached max-cves limit {}", maxCves);
                    break;
                }
                CveMetadata existing = cveMetadataRepository.findById(cveId).orElse(null);
                if (existing != null && existing.getSyncedAt() != null
                        && existing.getSyncedAt().isAfter(java.time.LocalDateTime.now().minusDays(7))) {
                    counts.entriesUpdated += enrichBatchWriter.apply(existing);
                    processed++;
                    continue;
                }

                Thread.sleep(nvdClient.getRequestDelayMs());
                CveMetadata fetched = nvdClient.fetchCveMetadata(cveId);
                processed++;
                if (fetched == null) {
                    counts.cveFailed++;
                } else {
                    counts.entriesUpdated += enrichBatchWriter.saveAndApply(fetched);
                    counts.cveFetched++;
                }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw ex;
            } catch (Exception ex) {
                processed++;
                counts.cveFailed++;
                log.warn("NVD enrich skip CVE {}: {}", cveId, ex.getMessage());
            }
            if (progressCallback != null && processed % 10 == 0) {
                safeProgress(progressCallback, processed);
            }
            if (processed % 50 == 0) {
                log.info("NVD enrich progress: {}/{}", processed, cveIds.size());
            }
        }
        if (progressCallback != null) {
            safeProgress(progressCallback, processed);
        }
        return counts;
    }

    private void safeProgress(java.util.function.IntConsumer progressCallback, int value) {
        try {
            progressCallback.accept(value);
        } catch (Exception ex) {
            log.warn("NVD enrich progress callback failed: {}", ex.getMessage());
        }
    }

    private Set<String> collectDistinctCveIds() {
        Set<String> result = new HashSet<String>();
        for (String cveIds : entryRepository.findCveIdsColumn()) {
            if (!org.springframework.util.StringUtils.hasText(cveIds)) {
                continue;
            }
            for (String part : cveIds.split(",")) {
                String cve = part.trim().toUpperCase(Locale.ROOT);
                if (cve.startsWith("CVE-")) {
                    result.add(cve);
                }
            }
        }
        return result;
    }
}
