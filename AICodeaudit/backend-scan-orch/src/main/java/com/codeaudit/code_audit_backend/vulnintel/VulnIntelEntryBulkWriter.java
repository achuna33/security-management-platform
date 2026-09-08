package com.codeaudit.code_audit_backend.vulnintel;

import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import javax.persistence.EntityManager;
import javax.persistence.PersistenceContext;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.List;

/**
 * MySQL upsert 写入，避免在线同步时先删库造成的空窗期。
 */
@Component
public class VulnIntelEntryBulkWriter {

    private static final String UPSERT_SQL =
            "INSERT INTO vuln_intel_entries ("
                    + "ecosystem, package_name, osv_id, cve_ids, severity, summary, published, modified, "
                    + "affected_versions, details_url, synced_at, cvss_score, primary_cve) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    + "ON DUPLICATE KEY UPDATE "
                    + "cve_ids = VALUES(cve_ids), "
                    + "severity = VALUES(severity), "
                    + "summary = VALUES(summary), "
                    + "published = VALUES(published), "
                    + "modified = VALUES(modified), "
                    + "affected_versions = VALUES(affected_versions), "
                    + "details_url = VALUES(details_url), "
                    + "synced_at = VALUES(synced_at)";

    @PersistenceContext
    private EntityManager entityManager;

    private final VulnIntelEntryRepository entryRepository;

    public VulnIntelEntryBulkWriter(VulnIntelEntryRepository entryRepository) {
        this.entryRepository = entryRepository;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int upsertBatch(List<VulnIntelEntry> batch) {
        if (batch == null || batch.isEmpty()) {
            return 0;
        }
        int saved = 0;
        for (VulnIntelEntry entry : batch) {
            saved += upsertOne(entry);
        }
        return saved;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int upsertOne(VulnIntelEntry entry) {
        return entityManager.createNativeQuery(UPSERT_SQL)
                .setParameter(1, entry.getEcosystem())
                .setParameter(2, entry.getPackageName())
                .setParameter(3, entry.getOsvId())
                .setParameter(4, entry.getCveIds())
                .setParameter(5, entry.getSeverity())
                .setParameter(6, entry.getSummary())
                .setParameter(7, toTimestamp(entry.getPublished()))
                .setParameter(8, toTimestamp(entry.getModified()))
                .setParameter(9, entry.getAffectedVersions())
                .setParameter(10, entry.getDetailsUrl())
                .setParameter(11, toTimestamp(entry.getSyncedAt()))
                .setParameter(12, entry.getCvssScore())
                .setParameter(13, entry.getPrimaryCve())
                .executeUpdate();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int pruneStaleEntries(String ecosystem, LocalDateTime batchSyncedAt) {
        return entryRepository.deleteByEcosystemAndSyncedAtBefore(ecosystem, batchSyncedAt);
    }

    private Timestamp toTimestamp(LocalDateTime value) {
        return value != null ? Timestamp.valueOf(value) : null;
    }
}
