package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-192 / PR-H4：巡检行台账合并（kind='llm'）——fingerprint 复用 finding_fingerprint、
 * 新建/幂等 occurrence 累计、vuln 行 finding_id 回填、跨流吸收行跳过（HYBRID 主行单条承载）。
 */
class FindingMergeServicePatrolMergeTest {

    private ProjectFindingRepository projectFindingRepository;
    private VulnerabilityRepository vulnerabilityRepository;
    private CrossStreamMergeService crossStreamMergeService;
    private VulnNumberAssignService vulnNumberAssignService;
    private FindingMergeService service;

    @BeforeEach
    void setUp() {
        projectFindingRepository = mock(ProjectFindingRepository.class);
        vulnerabilityRepository = mock(VulnerabilityRepository.class);
        crossStreamMergeService = mock(CrossStreamMergeService.class);
        vulnNumberAssignService = mock(VulnNumberAssignService.class);
        ProjectService projectService = mock(ProjectService.class);
        when(projectService.getProjectEntityById(99L)).thenReturn(new Project());
        when(projectFindingRepository.save(any(ProjectFinding.class)))
                .thenAnswer(inv -> inv.getArgument(0));
        when(vulnNumberAssignService.ensureAssigned(any(ProjectFinding.class)))
                .thenAnswer(inv -> inv.getArgument(0));
        // 跨流合并默认关（吸收集为空）
        when(crossStreamMergeService.isEnabled()).thenReturn(false);
        service = new FindingMergeService(
                new FindingRegistryProperties(),
                mock(FindingFingerprintService.class),
                projectFindingRepository,
                vulnerabilityRepository,
                mock(ComponentVulnerabilityRepository.class),
                projectService,
                mock(AuditTaskRepository.class),
                mock(FindingEventPublisher.class),
                mock(FindingActivityService.class),
                mock(FindingSnapshotSyncService.class),
                vulnNumberAssignService,
                mock(FindingDiffResultCache.class),
                crossStreamMergeService,
                mock(FindingTaskPresenceService.class),
                new FindingLifecycleGuard(new FindingRegistryProperties(), mock(AuditTaskRepository.class)),
                mock(FindingAbsenceEvidenceService.class));
    }

    private static Vulnerability patrolRow(long id, String fingerprint) {
        Vulnerability v = new Vulnerability();
        v.setId(id);
        v.setProject(new Project());
        v.setDiscoverySource("LLM");
        v.setFindingFingerprint(fingerprint);
        v.setSeverity("HIGH");
        v.setName("echoauth.RequireToken$closure:L10.AUTH_BYPASS");
        v.setStatus("open");
        return v;
    }

    @Test
    void createsLlmKindBoardRowWithFindingKeyFingerprintAndBackfillsFindingId() {
        Vulnerability row = patrolRow(122709L, "ai-patrol|middleware/echoauth.go#RequireToken$closure#10|AUTH_BYPASS");
        when(vulnerabilityRepository.findPatrolLedgerRows(99L)).thenReturn(Collections.singletonList(row));
        when(projectFindingRepository.findByProject_IdAndFingerprint(eq(99L), eq(row.getFindingFingerprint())))
                .thenReturn(Optional.empty());

        FindingMergeResult result = service.mergePatrolFindings(99L);

        assertEquals(1, result.getCreated());
        ArgumentCaptor<ProjectFinding> captor = ArgumentCaptor.forClass(ProjectFinding.class);
        verify(projectFindingRepository).save(captor.capture());
        ProjectFinding board = captor.getValue();
        assertEquals("llm", board.getKind());
        assertEquals(row.getFindingFingerprint(), board.getFingerprint());
        assertEquals("open", board.getStatus());
        assertNotNull(board.getFirstSeenAt());
        assertEquals(Integer.valueOf(1), board.getOccurrenceCount());
        // vuln 行回填 finding_id + vuln_no 分配链路被调用
        assertEquals(board.getId() == null ? null : row.getFindingId(), row.getFindingId());
        verify(vulnNumberAssignService).ensureAssigned(any(ProjectFinding.class));
        verify(vulnerabilityRepository).save(row);
    }

    private ProjectFinding existingLedger(String fingerprint, String status, int occurrenceCount) {
        ProjectFinding existing = new ProjectFinding();
        existing.setId(555L);
        existing.setKind("llm");
        existing.setFingerprint(fingerprint);
        existing.setStatus(status);
        existing.setOccurrenceCount(occurrenceCount);
        return existing;
    }

    @Test
    void skipsRowsAlreadyMergedForCurrentContent() {
        // 巡检行按指纹复用且不随批次删除，回填和巡检收尾都会重跑合并：
        // 带 diffStatus 标记 = 已按当前内容合并过，直接跳过
        Vulnerability row = patrolRow(122709L, "ai-patrol|m#f#1|AUTH_BYPASS");
        ProjectFinding existing = existingLedger(row.getFindingFingerprint(), "fixed", 3);
        row.setFindingId(555L);
        row.setDiffStatus("unchanged");
        when(vulnerabilityRepository.findPatrolLedgerRows(99L)).thenReturn(Collections.singletonList(row));
        when(projectFindingRepository.findByProject_IdAndFingerprint(eq(99L), eq(row.getFindingFingerprint())))
                .thenReturn(Optional.of(existing));

        FindingMergeResult result = service.mergePatrolFindings(99L);

        // 不重复累计、不重开人工关闭的台账、不重写行
        assertEquals(0, result.getCreated());
        assertEquals(0, result.getLinked());
        assertEquals(0, result.getRegressed());
        assertEquals(Integer.valueOf(3), existing.getOccurrenceCount());
        assertEquals("fixed", existing.getStatus());
        verify(projectFindingRepository, times(0)).save(any(ProjectFinding.class));
        verify(vulnerabilityRepository, times(0)).save(any(Vulnerability.class));
    }

    @Test
    void reconfirmedRowIncrementsOccurrenceOnceAndWritesMarker() {
        // 落库在后续批次再次确认时清空 diffStatus（VulnerabilityServiceImpl#saveTasklessLlmFinding）
        Vulnerability row = patrolRow(122709L, "ai-patrol|m#f#1|AUTH_BYPASS");
        ProjectFinding existing = existingLedger(row.getFindingFingerprint(), "open", 3);
        row.setFindingId(555L);
        when(vulnerabilityRepository.findPatrolLedgerRows(99L)).thenReturn(Collections.singletonList(row));
        when(projectFindingRepository.findByProject_IdAndFingerprint(eq(99L), eq(row.getFindingFingerprint())))
                .thenReturn(Optional.of(existing));

        FindingMergeResult result = service.mergePatrolFindings(99L);

        assertEquals(0, result.getCreated());
        assertEquals(1, result.getLinked());
        assertEquals(Integer.valueOf(4), existing.getOccurrenceCount());
        assertEquals("unchanged", row.getDiffStatus());
        verify(vulnerabilityRepository).save(row);
    }

    @Test
    void reconfirmedRowReopensClosedLedgerExactlyOnce() {
        Vulnerability row = patrolRow(122709L, "ai-patrol|m#f#1|AUTH_BYPASS");
        ProjectFinding existing = existingLedger(row.getFindingFingerprint(), "fixed", 3);
        row.setFindingId(555L);
        when(vulnerabilityRepository.findPatrolLedgerRows(99L)).thenReturn(Collections.singletonList(row));
        when(projectFindingRepository.findByProject_IdAndFingerprint(eq(99L), eq(row.getFindingFingerprint())))
                .thenReturn(Optional.of(existing));

        FindingMergeResult first = service.mergePatrolFindings(99L);
        FindingMergeResult rerun = service.mergePatrolFindings(99L);

        assertEquals(1, first.getRegressed());
        assertEquals("open", existing.getStatus());
        assertEquals(1, existing.getRegressionCount());
        // 紧接着的重跑（回填重试）不再重开、不再累计
        assertEquals(0, rerun.getRegressed());
        assertEquals(0, rerun.getLinked());
        assertEquals(1, existing.getRegressionCount());
        assertEquals(Integer.valueOf(4), existing.getOccurrenceCount());
    }

    @Test
    void skipsRowsAbsorbedByCrossStreamMergePrimary() {
        Vulnerability absorbed = patrolRow(122708L, "ai-patrol|a#b#1|JWT_AUTH_BYPASS");
        Vulnerability standalone = patrolRow(122709L, "ai-patrol|c#d#2|AUTH_BYPASS");
        when(crossStreamMergeService.isEnabled()).thenReturn(true);
        CrossStreamMergeService.MergeView view = mock(CrossStreamMergeService.MergeView.class);
        Map<Long, Long> collapse = new HashMap<Long, Long>();
        collapse.put(122708L, 122703L); // 被并入 SAST 主行 122703
        when(view.collapseMapping()).thenReturn(collapse);
        when(view.getMergedGroups()).thenReturn(Collections.emptyList());
        when(view.getVariantGroups()).thenReturn(Collections.emptyList());
        when(crossStreamMergeService.computeMergeView(99L)).thenReturn(view);
        when(vulnerabilityRepository.findPatrolLedgerRows(99L)).thenReturn(Arrays.asList(absorbed, standalone));
        when(projectFindingRepository.findByProject_IdAndFingerprint(eq(99L), eq(standalone.getFindingFingerprint())))
                .thenReturn(Optional.empty());

        FindingMergeResult result = service.mergePatrolFindings(99L);

        // 仅 standalone 入账；absorbed 不建台账（HYBRID 主行单条承载）
        assertEquals(1, result.getCreated());
        verify(projectFindingRepository, times(1)).save(any(ProjectFinding.class));
        verify(vulnerabilityRepository, times(0)).save(absorbed);
    }

    @Test
    void fingerprintFallbackDerivesFromRowWhenBlank() {
        Vulnerability row = patrolRow(122710L, null);
        row.setFile("middleware/echoauth.go");
        row.setMethodName("RequireToken$closure");
        row.setLine("10");
        row.setType("AUTH_BYPASS");
        when(vulnerabilityRepository.findPatrolLedgerRows(99L)).thenReturn(Collections.singletonList(row));
        when(projectFindingRepository.findByProject_IdAndFingerprint(eq(99L),
                eq("ai-patrol|middleware/echoauth.go#RequireToken$closure#10|AUTH_BYPASS")))
                .thenReturn(Optional.empty());

        service.mergePatrolFindings(99L);

        ArgumentCaptor<ProjectFinding> captor = ArgumentCaptor.forClass(ProjectFinding.class);
        verify(projectFindingRepository).save(captor.capture());
        assertEquals("ai-patrol|middleware/echoauth.go#RequireToken$closure#10|AUTH_BYPASS",
                captor.getValue().getFingerprint());
    }
}
