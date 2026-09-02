package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FindingSnapshotSyncServiceTest {

    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private FindingDiffResultCache findingDiffResultCache;

    private FindingSnapshotSyncService service;

    @BeforeEach
    void setUp() {
        service = new FindingSnapshotSyncService(
                auditTaskRepository,
                vulnerabilityRepository,
                componentVulnerabilityRepository,
                findingDiffResultCache);
    }

    @Test
    void syncStatusInvalidatesDiffEvenWhenNoLatestSnapshotExists() {
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                7L, AuditTask.TaskStatus.success)).thenReturn(Optional.empty());

        service.syncFindingStatusToLatestSnapshots(7L, 11L, FindingStatus.FIXED.getValue());

        verify(findingDiffResultCache).invalidateProjectAfterCommit(7L);
    }
}
