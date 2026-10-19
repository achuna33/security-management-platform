package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.service.ProjectDeletionCleanupService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * 跨存储删除对账回归（2026-10 整改）：
 * MySQL 事务回滚时 Neo4j/blob 清理不得执行；提交后才执行；无事务上下文退化为直接执行。
 */
@ExtendWith(MockitoExtension.class)
class ProjectDeleteCrossStoreOrderTest {

    @Mock
    private ProjectDeletionCleanupService cleanupService;

    @InjectMocks
    private ProjectServiceImpl service;

    @BeforeEach
    void setUp() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
    }

    @AfterEach
    void tearDown() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
    }

    @Test
    void rollbackSkipsPurge() {
        TransactionSynchronizationManager.initSynchronization();

        service.runPurgeAfterCommit(7L);

        List<TransactionSynchronization> syncs = TransactionSynchronizationManager.getSynchronizations();
        assertEquals(1, syncs.size());
        syncs.get(0).afterCompletion(TransactionSynchronization.STATUS_ROLLED_BACK);
        verify(cleanupService, never()).purgeProjectArtifacts(7L);
        assertTrue(true, "MySQL 回滚时 Neo4j/blob 清理不得执行（跨存储一致性对账点）");
    }

    @Test
    void commitRunsPurge() {
        TransactionSynchronizationManager.initSynchronization();

        service.runPurgeAfterCommit(7L);

        TransactionSynchronizationManager.getSynchronizations().get(0)
                .afterCompletion(TransactionSynchronization.STATUS_COMMITTED);
        verify(cleanupService).purgeProjectArtifacts(7L);
    }

    @Test
    void noTransactionContextFallsBackToImmediatePurge() {
        service.runPurgeAfterCommit(9L);
        verify(cleanupService).purgeProjectArtifacts(9L);
    }

    @Test
    void purgeFailureAfterCommitIsSwallowed() {
        org.mockito.Mockito.doThrow(new IllegalStateException("neo4j down"))
                .when(cleanupService).purgeProjectArtifacts(1L);
        TransactionSynchronizationManager.initSynchronization();

        service.runPurgeAfterCommit(1L);

        // 提交后清理失败仅记日志（孤儿可重入清理），不得向上抛
        TransactionSynchronizationManager.getSynchronizations().get(0)
                .afterCompletion(TransactionSynchronization.STATUS_COMMITTED);
        verify(cleanupService).purgeProjectArtifacts(1L);
    }
}
