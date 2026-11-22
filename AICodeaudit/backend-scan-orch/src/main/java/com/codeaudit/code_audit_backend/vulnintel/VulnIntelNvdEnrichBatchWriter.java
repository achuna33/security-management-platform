package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.List;

/**
 * NVD 补强每 CVE 独立事务写入：HTTP 拉取与限速 sleep 必须留在事务外，
 * 避免整轮补强退化成数小时级单事务（曾长期持有 vuln_intel_sync_run 行锁拖死连接池）。
 */
@Component
@RequiredArgsConstructor
public class VulnIntelNvdEnrichBatchWriter {

    private final VulnIntelEntryRepository entryRepository;
    private final CveMetadataRepository cveMetadataRepository;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int saveAndApply(CveMetadata meta) {
        cveMetadataRepository.save(meta);
        return applyMetadataToEntries(meta);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int apply(CveMetadata meta) {
        return applyMetadataToEntries(meta);
    }

    private int applyMetadataToEntries(CveMetadata meta) {
        int updated = 0;
        List<VulnIntelEntry> entries = entryRepository.findByCveIdMatch(meta.getCveId());
        for (VulnIntelEntry entry : entries) {
            boolean changed = false;
            if (meta.getCvssScore() != null) {
                entry.setCvssScore(meta.getCvssScore());
                changed = true;
            }
            if (StringUtils.hasText(meta.getCvssSeverity())) {
                entry.setSeverity(meta.getCvssSeverity());
                changed = true;
            }
            if (StringUtils.hasText(meta.getCveId())) {
                entry.setPrimaryCve(meta.getCveId());
                changed = true;
            }
            if (!StringUtils.hasText(entry.getSummary()) && StringUtils.hasText(meta.getDescription())) {
                String desc = meta.getDescription().trim();
                entry.setSummary(desc.length() > 2000 ? desc.substring(0, 2000) : desc);
                changed = true;
            }
            if (changed) {
                entryRepository.save(entry);
                updated++;
            }
        }
        return updated;
    }
}
