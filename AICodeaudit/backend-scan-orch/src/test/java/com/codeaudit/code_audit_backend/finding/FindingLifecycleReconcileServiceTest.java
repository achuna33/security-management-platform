package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 存量台账巡检与纠正（TODO-235）：只认「最新正式扫描仍在报出」的疑似已修复；预演不写库。
 */
@ExtendWith(MockitoExtension.class)
class FindingLifecycleReconcileServiceTest {

    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private FindingMergeService findingMergeService;

    private FindingLifecycleReconcileService service;
    private ProjectFinding stillReported;
    private ProjectFinding trulyAbsent;
    private ProjectFinding retiredByEngineSwitch;

    @BeforeEach
    void setUp() {
        service = new FindingLifecycleReconcileService(
                projectFindingRepository, vulnerabilityRepository, componentVulnerabilityRepository,
                auditTaskRepository, new FindingFingerprintService(), findingMergeService);
        AuditTask latest = new AuditTask();
        latest.setId(300L);
        latest.setProject(new Project());
        latest.setStatus(AuditTask.TaskStatus.success);
        lenient().when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                eq(7L), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN)))
                .thenReturn(Optional.of(latest));

        Vulnerability row = new Vulnerability();
        row.setId(1L);
        row.setFile("src/A.java");
        row.setMethodName("query");
        row.setType("INJECTION");
        row.setSlink("rule-sql");
        row.setFindingId(501L);
        lenient().when(vulnerabilityRepository.findByAuditTaskId(300L))
                .thenReturn(Collections.singletonList(row));
        lenient().when(componentVulnerabilityRepository.findByAuditTaskId(300L))
                .thenReturn(Collections.emptyList());

        stillReported = candidate(501L, "src/A.java", FindingResolutionTypes.PENDING_CODE_FIXED);
        trulyAbsent = candidate(502L, "src/B.java", FindingResolutionTypes.PENDING_CODE_FIXED);
        retiredByEngineSwitch = candidate(503L, "src/A.java", FindingResolutionTypes.ENGINE_SWITCH);
        lenient().when(projectFindingRepository
                .findByProject_IdAndStatus(7L, FindingStatus.FIXED_CANDIDATE.getValue()))
                .thenReturn(Arrays.asList(stillReported, trulyAbsent, retiredByEngineSwitch));
    }

    @Test
    void dryRun_listsOnlyPendingCandidatesThatLatestScanStillReports() {
        FindingLifecycleReconcileService.ReconcileReport report = service.reconcile(7L, true);

        assertEquals(true, report.isDryRun());
        assertEquals(300L, report.getLatestTaskId());
        assertEquals(3, report.getPendingCandidates());
        assertEquals(1, report.getSuspicious().size(), "确实缺席的不算；引擎切换退役的不在这里处理");
        assertEquals(501L, report.getSuspicious().get(0).getFindingId());
        assertEquals(0, report.getWithdrawn());
        verify(findingMergeService, never()).withdrawCandidatesStillReported(any(), anyList(), any(), anyString());
    }

    @Test
    void reconcile_reopensExactlyTheSuspiciousCandidates() {
        when(findingMergeService.withdrawCandidatesStillReported(eq(7L), anyList(), eq(300L),
                eq(FindingLifecycleReconcileService.OPERATOR))).thenAnswer(inv -> {
                    ((List<ProjectFinding>) inv.getArgument(1)).get(0).setStatus(FindingStatus.OPEN.getValue());
                    return 1;
                });

        FindingLifecycleReconcileService.ReconcileReport report = service.reconcile(7L, false);

        assertEquals(false, report.isDryRun());
        assertEquals(1, report.getWithdrawn());
        ArgumentCaptor<List<ProjectFinding>> captor = ArgumentCaptor.forClass(List.class);
        verify(findingMergeService).withdrawCandidatesStillReported(eq(7L), captor.capture(), eq(300L),
                eq(FindingLifecycleReconcileService.OPERATOR));
        assertEquals(Collections.singletonList(stillReported), captor.getValue());
        assertEquals(FindingStatus.OPEN.getValue(), stillReported.getStatus());
        assertEquals(FindingStatus.FIXED_CANDIDATE.getValue(), trulyAbsent.getStatus(), "确实缺席的不动");
        assertEquals(FindingStatus.FIXED_CANDIDATE.getValue(), retiredByEngineSwitch.getStatus());
    }

    @Test
    void nothingToReconcileWhenCandidateMatchesByFingerprintOnly() {
        // 最新扫描的行尚未回填 findingId（当时台账关闭）：按指纹也能认出来
        Vulnerability row = new Vulnerability();
        row.setId(2L);
        row.setFile("src/C.java");
        row.setMethodName("query");
        row.setType("INJECTION");
        row.setSlink("rule-sql");
        when(vulnerabilityRepository.findByAuditTaskId(300L)).thenReturn(Collections.singletonList(row));
        ProjectFinding unlinked = candidate(504L, "src/C.java", FindingResolutionTypes.PENDING_CODE_FIXED);
        when(projectFindingRepository.findByProject_IdAndStatus(7L, FindingStatus.FIXED_CANDIDATE.getValue()))
                .thenReturn(Collections.singletonList(unlinked));

        FindingLifecycleReconcileService.ReconcileReport report = service.reconcile(7L, true);

        assertEquals(1, report.getSuspicious().size());
        assertEquals(504L, report.getSuspicious().get(0).getFindingId());
    }

    @Test
    void noFormalScan_returnsReasonWithoutTouchingLedger() {
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                eq(7L), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN)))
                .thenReturn(Optional.empty());

        FindingLifecycleReconcileService.ReconcileReport report = service.reconcile(7L, false);

        assertEquals("no_formal_scan", report.getSkippedReason());
        assertNull(report.getLatestTaskId());
        verify(projectFindingRepository, never()).findByProject_IdAndStatus(any(), any());
    }

    private ProjectFinding candidate(Long id, String file, String resolution) {
        Vulnerability row = new Vulnerability();
        row.setFile(file);
        row.setMethodName("query");
        row.setType("INJECTION");
        row.setSlink("rule-sql");
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setKind("sast");
        finding.setStatus(FindingStatus.FIXED_CANDIDATE.getValue());
        finding.setResolutionType(resolution);
        finding.setFingerprint(new FindingFingerprintService().sastFingerprintV3(7L, row));
        finding.setTitle("SQL 注入");
        return finding;
    }
}
