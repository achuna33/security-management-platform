package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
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

    @Test
    void syncStatusUsesScanScopeForSastRowsAndComponentScopeForScaRows() {
        // TODO-114 双口径：SAST 行同步到最新正式扫描任务（100），SCA 行同步到组件口径最新任务
        // （对话快照 200，endTime 更新）——单池取最新会让 SAST 行同步落空
        AuditTask scanTask = new AuditTask();
        scanTask.setId(100L);
        scanTask.setTaskKind(AuditTask.TaskKind.SCAN);
        AuditTask snapshotTask = new AuditTask();
        snapshotTask.setId(200L);
        snapshotTask.setTaskKind(AuditTask.TaskKind.CHAT_SNAPSHOT);
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                7L, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN))
                .thenReturn(java.util.Optional.of(scanTask));
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                7L, AuditTask.TaskStatus.success))
                .thenReturn(java.util.Optional.of(snapshotTask));

        Vulnerability sastRow = new Vulnerability();
        sastRow.setFindingId(11L);
        when(vulnerabilityRepository.findByAuditTaskId(100L))
                .thenReturn(java.util.Collections.singletonList(sastRow));
        ComponentVulnerability scaRow = new ComponentVulnerability();
        scaRow.setFindingId(11L);
        when(componentVulnerabilityRepository.findByAuditTaskId(200L))
                .thenReturn(java.util.Collections.singletonList(scaRow));

        service.syncFindingStatusToLatestSnapshots(7L, 11L, FindingStatus.FIXED.getValue());

        assertEquals(FindingStatus.FIXED.getValue(), sastRow.getStatus());
        assertEquals(FindingStatus.FIXED.getValue(), scaRow.getStatus());
        verify(vulnerabilityRepository).save(sastRow);
        verify(componentVulnerabilityRepository).save(scaRow);
    }
}
