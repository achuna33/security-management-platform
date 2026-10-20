package com.codeaudit.code_audit_backend.analysis.chain.store;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * TODO-153/PR-E：链持久化计数器——分支计数/快照有序/reset。
 */
class ChainPersistenceStatsTest {

    @Test
    void 各分支计数与快照() {
        ChainPersistenceStats stats = new ChainPersistenceStats();
        stats.incrementAttempted();
        stats.incrementAttempted();
        stats.addSnapshotChains(3);
        stats.addEnvelopeChains(2);
        stats.addPhpMapperChains(1);
        stats.incrementSkippedNoInput();
        stats.incrementSkippedUnknownFormat();
        stats.incrementFailures();

        Map<String, Long> snapshot = stats.snapshot();
        assertEquals(Long.valueOf(2), snapshot.get("attempted"));
        assertEquals(Long.valueOf(3), snapshot.get("snapshotChains"));
        assertEquals(Long.valueOf(2), snapshot.get("envelopeChains"));
        assertEquals(Long.valueOf(1), snapshot.get("phpMapperChains"));
        assertEquals(Long.valueOf(1), snapshot.get("skippedNoInput"));
        assertEquals(Long.valueOf(1), snapshot.get("skippedUnknownFormat"));
        assertEquals(Long.valueOf(1), snapshot.get("failures"));
        // 键序稳定（诊断端点契约）
        assertEquals("[attempted, snapshotChains, envelopeChains, phpMapperChains, "
                        + "skippedNoInput, skippedUnknownFormat, failures]",
                snapshot.keySet().toString());
    }

    @Test
    void reset归零_重复计数累加() {
        ChainPersistenceStats stats = new ChainPersistenceStats();
        stats.incrementAttempted();
        stats.incrementAttempted();
        assertEquals(Long.valueOf(2), stats.snapshot().get("attempted"));
        stats.reset();
        assertEquals(Long.valueOf(0), stats.snapshot().get("attempted"));
    }
}
