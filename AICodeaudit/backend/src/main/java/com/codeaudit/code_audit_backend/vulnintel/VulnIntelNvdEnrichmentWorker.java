package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Component
@RequiredArgsConstructor
@Slf4j
public class VulnIntelNvdEnrichmentWorker {

    private final VulnIntelEntryRepository entryRepository;
    private final CveMetadataRepository cveMetadataRepository;
    private final VulnIntelNvdClient nvdClient;

    @Value("${vuln.intel.nvd.enrich.max-cves:0}")
    private int maxCves;

    public static class EnrichCounts {
        public int cveCandidates;
        public int cveFetched;
        public int entriesUpdated;
        public int cveFailed;
    }

    @Transactional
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
                    applyMetadataToEntries(cveId, existing, counts);
                    processed++;
                    continue;
                }

                Thread.sleep(nvdClient.getRequestDelayMs());
                CveMetadata fetched = nvdClient.fetchCveMetadata(cveId);
                processed++;
                if (fetched == null) {
                    counts.cveFailed++;
                } else {
                    cveMetadataRepository.save(fetched);
                    counts.cveFetched++;
                    applyMetadataToEntries(cveId, fetched, counts);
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

    private void applyMetadataToEntries(String cveId, CveMetadata meta, EnrichCounts counts) {
        List<VulnIntelEntry> entries = entryRepository.findByCveIdMatch(cveId);
        for (VulnIntelEntry entry : entries) {
            boolean updated = false;
            if (meta.getCvssScore() != null) {
                entry.setCvssScore(meta.getCvssScore());
                updated = true;
            }
            if (StringUtils.hasText(meta.getCvssSeverity())) {
                entry.setSeverity(meta.getCvssSeverity());
                updated = true;
            }
            if (StringUtils.hasText(meta.getCveId())) {
                entry.setPrimaryCve(meta.getCveId());
                updated = true;
            }
            if (!StringUtils.hasText(entry.getSummary()) && StringUtils.hasText(meta.getDescription())) {
                String desc = meta.getDescription().trim();
                entry.setSummary(desc.length() > 2000 ? desc.substring(0, 2000) : desc);
                updated = true;
            }
            if (updated) {
                entryRepository.save(entry);
                counts.entriesUpdated++;
            }
        }
    }

    private Set<String> collectDistinctCveIds() {
        Set<String> result = new HashSet<String>();
        List<VulnIntelEntry> all = entryRepository.findByCveIdsIsNotNull();
        for (VulnIntelEntry entry : all) {
            if (!StringUtils.hasText(entry.getCveIds())) {
                continue;
            }
            for (String part : entry.getCveIds().split(",")) {
                String cve = part.trim().toUpperCase(Locale.ROOT);
                if (cve.startsWith("CVE-")) {
                    result.add(cve);
                }
            }
        }
        return result;
    }
}
