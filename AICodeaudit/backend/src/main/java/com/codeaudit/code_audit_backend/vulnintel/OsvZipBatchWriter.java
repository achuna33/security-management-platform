package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 每批独立事务写入，避免整包导入占用单一大事务。
 */
@Component
@RequiredArgsConstructor
public class OsvZipBatchWriter {

    private final VulnIntelEntryRepository entryRepository;
    private final VulnIntelEntryBulkWriter bulkWriter;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void deleteEcosystem(String ecosystem) {
        entryRepository.deleteByEcosystem(ecosystem);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int saveBatchAll(List<VulnIntelEntry> batch) {
        entryRepository.saveAll(batch);
        return batch.size();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int upsertBatchAll(List<VulnIntelEntry> batch) {
        return bulkWriter.upsertBatch(batch);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int upsertOne(VulnIntelEntry entry) {
        return bulkWriter.upsertOne(entry);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int pruneStaleEntries(String ecosystem, LocalDateTime batchSyncedAt) {
        return bulkWriter.pruneStaleEntries(ecosystem, batchSyncedAt);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int saveOne(VulnIntelEntry entry) {
        entryRepository.save(entry);
        return 1;
    }
}
