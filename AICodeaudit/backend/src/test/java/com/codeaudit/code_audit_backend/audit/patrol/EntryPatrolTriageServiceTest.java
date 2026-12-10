package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService.EntryPatrolTriageException;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService.PatrolTriageResult;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.finding.FindingDiffResultCache;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 采信 / 驳回：有关联台账走台账处置并写流水（备注带原因、操作人取登录用户）；
 * 只有快照行时更新快照行；结论不是 confirmed / review 时 409；结果不存在 404；驳回原因必填且 ≤500 字。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolTriageServiceTest {

    private static final long RESULT_ID = 9001L;
    private static final long SNAPSHOT_ID = 456L;
    private static final long FINDING_ID = 123L;
    private static final long PROJECT_ID = 7L;

    @Mock
    private EntryPatrolResultRepository resultRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private FindingTriageService findingTriageService;
    @Mock
    private FindingDiffResultCache findingDiffResultCache;

    private EntryPatrolTriageService service;

    @BeforeEach
    void setUp() {
        service = new EntryPatrolTriageService(resultRepository, vulnerabilityRepository,
                projectFindingRepository, findingTriageService, findingDiffResultCache);
    }

    // ------------------------------------------------------------------
    // 有关联台账：走台账处置，写流水
    // ------------------------------------------------------------------

    @Test
    void adopt_withALedgerRow_triagesThroughTheLedgerWithThePatrolRemarkAndTheSignedInUser() {
        stubConfirmedResultWithLedger();

        PatrolTriageResult result = service.adopt(RESULT_ID, "alice");

        assertEquals(Long.valueOf(FINDING_ID), result.getFindingId());
        assertEquals(Long.valueOf(SNAPSHOT_ID), result.getSnapshotId());
        assertEquals("confirmed", result.getStatus());
        ArgumentCaptor<UpdateFindingStatusRequest> request = ArgumentCaptor.forClass(UpdateFindingStatusRequest.class);
        // 台账处置按台账自己的项目校验归属；操作人是当前登录用户；备注写明结论来自入口巡检
        verify(findingTriageService).updateFindingStatus(eq(PROJECT_ID), eq(FINDING_ID), request.capture(), eq("alice"));
        assertEquals("confirmed", request.getValue().getStatus());
        assertEquals("入口巡检：采信 Agent 论证", request.getValue().getRemark());
        // 走了台账就不再直接改快照行（快照行同步由台账域负责）
        verify(vulnerabilityRepository, never()).save(any());
    }

    @Test
    void reject_withALedgerRow_marksItFalsePositiveAndCarriesTheReasonIntoTheRemark() {
        stubConfirmedResultWithLedger();

        PatrolTriageResult result = service.reject(RESULT_ID, "  网关已统一校验鉴权，入口不可达 ", "bob");

        assertEquals("false_positive", result.getStatus());
        assertEquals(Long.valueOf(FINDING_ID), result.getFindingId());
        ArgumentCaptor<UpdateFindingStatusRequest> request = ArgumentCaptor.forClass(UpdateFindingStatusRequest.class);
        verify(findingTriageService).updateFindingStatus(eq(PROJECT_ID), eq(FINDING_ID), request.capture(), eq("bob"));
        assertEquals("false_positive", request.getValue().getStatus());
        assertEquals("入口巡检：驳回，原因：网关已统一校验鉴权，入口不可达", request.getValue().getRemark(),
                "原因去首尾空白后随备注进台账流水");
    }

    @Test
    void adopt_reportsTheStatusTheLedgerEndedUpWith() {
        stubConfirmedResultWithLedger();
        // 台账是处置的事实源：它落定的状态是什么就回什么，不拿请求的状态冒充
        ProjectFindingDTO updated = new ProjectFindingDTO();
        updated.setStatus("false_positive");
        when(findingTriageService.updateFindingStatus(anyLong(), anyLong(), any(), anyString())).thenReturn(updated);

        assertEquals("false_positive", service.adopt(RESULT_ID, "alice").getStatus());
    }

    @Test
    void reviewVerdict_isTriagableToo() {
        EntryPatrolResult review = result("review", SNAPSHOT_ID, null);
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(review));
        when(vulnerabilityRepository.findById(SNAPSHOT_ID)).thenReturn(Optional.of(snapshot(null, PROJECT_ID)));
        when(vulnerabilityRepository.save(any(Vulnerability.class))).thenAnswer(invocation -> invocation.getArgument(0));

        PatrolTriageResult result = service.adopt(RESULT_ID, "alice");

        assertEquals("confirmed", result.getStatus());
        assertNull(result.getFindingId());
    }

    @Test
    void ledgerRejectionIsPassedThroughWithItsStatus() {
        stubConfirmedResultWithLedger();
        when(findingTriageService.updateFindingStatus(anyLong(), anyLong(), any(), anyString()))
                .thenThrow(new FindingTriageService.FindingTriageException(404, "台账不属于该项目"));

        EntryPatrolTriageException failure = assertThrows(EntryPatrolTriageException.class,
                () -> service.adopt(RESULT_ID, "alice"));

        assertEquals(404, failure.getStatus());
        assertEquals("台账不属于该项目", failure.getMessage());
        verify(vulnerabilityRepository, never()).save(any());
    }

    @Test
    void ledgerProjectFallsBackToTheSnapshotThenThePatrolRow() {
        ProjectFinding orphanFinding = new ProjectFinding();
        orphanFinding.setId(FINDING_ID);
        EntryPatrolResult row = result("confirmed", SNAPSHOT_ID, null);
        row.setProjectId(66L);
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(row));

        when(vulnerabilityRepository.findById(SNAPSHOT_ID))
                .thenReturn(Optional.of(snapshot(FINDING_ID, PROJECT_ID)))
                .thenReturn(Optional.of(snapshot(FINDING_ID, null)));
        when(projectFindingRepository.findById(FINDING_ID)).thenReturn(Optional.of(orphanFinding));

        service.adopt(RESULT_ID, "alice");
        verify(findingTriageService).updateFindingStatus(eq(PROJECT_ID), eq(FINDING_ID), any(), eq("alice"));

        service.adopt(RESULT_ID, "alice");
        verify(findingTriageService).updateFindingStatus(eq(66L), eq(FINDING_ID), any(), eq("alice"));
    }

    // ------------------------------------------------------------------
    // 只有快照行：更新快照行状态
    // ------------------------------------------------------------------

    @Test
    void adopt_withOnlyASnapshotRow_updatesTheSnapshotRowAndLeavesTheLedgerAlone() {
        EntryPatrolResult row = result("confirmed", SNAPSHOT_ID, null);
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(row));
        Vulnerability snapshot = snapshot(null, PROJECT_ID);
        when(vulnerabilityRepository.findById(SNAPSHOT_ID)).thenReturn(Optional.of(snapshot));
        when(vulnerabilityRepository.save(any(Vulnerability.class))).thenAnswer(invocation -> invocation.getArgument(0));

        PatrolTriageResult result = service.adopt(RESULT_ID, "alice");

        assertEquals("confirmed", snapshot.getStatus());
        verify(vulnerabilityRepository).save(snapshot);
        verify(findingTriageService, never()).updateFindingStatus(any(), any(), any(), any());
        verify(projectFindingRepository, never()).findById(any());
        assertEquals(Long.valueOf(SNAPSHOT_ID), result.getSnapshotId());
        assertNull(result.getFindingId(), "没有台账就没有 findingId");
        assertEquals("confirmed", result.getStatus());
        // 快照口径的状态变更同样让版本对比缓存失效
        verify(findingDiffResultCache).invalidateProjectAfterCommit(PROJECT_ID);
    }

    @Test
    void reject_withOnlyASnapshotRow_marksTheSnapshotFalsePositive() {
        EntryPatrolResult row = result("review", SNAPSHOT_ID, null);
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(row));
        Vulnerability snapshot = snapshot(null, null);
        when(vulnerabilityRepository.findById(SNAPSHOT_ID)).thenReturn(Optional.of(snapshot));
        when(vulnerabilityRepository.save(any(Vulnerability.class))).thenAnswer(invocation -> invocation.getArgument(0));

        PatrolTriageResult result = service.reject(RESULT_ID, "误报", "alice");

        assertEquals("false_positive", snapshot.getStatus());
        assertEquals("false_positive", result.getStatus());
        assertNull(result.getFindingId());
        // 快照行没有项目：无从失效缓存，也不报错
        verify(findingDiffResultCache, never()).invalidateProjectAfterCommit(any());
    }

    @Test
    void aDanglingLedgerIdFallsBackToTheSnapshotRow() {
        // 快照行还挂着 findingId，但台账行已经不在了：按只有快照行处理
        EntryPatrolResult row = result("confirmed", SNAPSHOT_ID, null);
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(row));
        Vulnerability snapshot = snapshot(FINDING_ID, PROJECT_ID);
        when(vulnerabilityRepository.findById(SNAPSHOT_ID)).thenReturn(Optional.of(snapshot));
        when(projectFindingRepository.findById(FINDING_ID)).thenReturn(Optional.<ProjectFinding>empty());
        when(vulnerabilityRepository.save(any(Vulnerability.class))).thenAnswer(invocation -> invocation.getArgument(0));

        PatrolTriageResult result = service.adopt(RESULT_ID, "alice");

        assertEquals("confirmed", snapshot.getStatus());
        assertNull(result.getFindingId());
        verify(findingTriageService, never()).updateFindingStatus(any(), any(), any(), any());
    }

    @Test
    void aReviewRowAuditedByTheDeepAuditPassTriagesTheVulnerabilityTheDeepAuditCreated() {
        // 一审 review 行没有 vulnerabilityId；深审确认后新建的漏洞挂在 deepVulnerabilityId 上
        EntryPatrolResult row = result("review", null, 900L);
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(row));
        when(vulnerabilityRepository.findById(900L)).thenReturn(Optional.of(snapshot(900L, null, PROJECT_ID)));
        when(vulnerabilityRepository.save(any(Vulnerability.class))).thenAnswer(invocation -> invocation.getArgument(0));

        PatrolTriageResult result = service.adopt(RESULT_ID, "alice");

        assertEquals(Long.valueOf(900L), result.getSnapshotId());
        verify(vulnerabilityRepository, never()).findById(SNAPSHOT_ID);
    }

    // ------------------------------------------------------------------
    // 状态码
    // ------------------------------------------------------------------

    @Test
    void aVerdictOtherThanConfirmedOrReview_isRejectedWith409AndNothingIsWritten() {
        String[] verdicts = {"rejected", "skipped", "failed", "", null, "CONFIRMED_BUT_SOMETHING_ELSE"};
        for (String verdict : verdicts) {
            EntryPatrolResult row = result(verdict, SNAPSHOT_ID, null);
            when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(row));

            EntryPatrolTriageException adoptFailure = assertThrows(EntryPatrolTriageException.class,
                    () -> service.adopt(RESULT_ID, "alice"), "verdict=" + verdict);
            EntryPatrolTriageException rejectFailure = assertThrows(EntryPatrolTriageException.class,
                    () -> service.reject(RESULT_ID, "原因", "alice"), "verdict=" + verdict);

            assertEquals(409, adoptFailure.getStatus(), "verdict=" + verdict);
            assertEquals("VERDICT_NOT_TRIAGEABLE", adoptFailure.getCode());
            String shownVerdict = verdict == null || verdict.isEmpty() ? "（空）" : verdict;
            assertTrue(adoptFailure.getMessage().contains(shownVerdict),
                    "响应体写明当前的结论：" + adoptFailure.getMessage());
            assertEquals(409, rejectFailure.getStatus(), "verdict=" + verdict);
        }
        verify(vulnerabilityRepository, never()).findById(any());
        verify(vulnerabilityRepository, never()).save(any());
        verify(findingTriageService, never()).updateFindingStatus(any(), any(), any(), any());
    }

    @Test
    void aMissingResult_is404() {
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.<EntryPatrolResult>empty());

        EntryPatrolTriageException failure = assertThrows(EntryPatrolTriageException.class,
                () -> service.adopt(RESULT_ID, "alice"));

        assertEquals(404, failure.getStatus());
        assertEquals("RESULT_NOT_FOUND", failure.getCode());
        assertTrue(failure.getMessage().contains("9001"), failure.getMessage());
        verify(vulnerabilityRepository, never()).findById(any());
    }

    @Test
    void aResultWithoutALinkedSnapshot_is409() {
        EntryPatrolResult row = result("confirmed", null, null);
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(row));

        EntryPatrolTriageException failure = assertThrows(EntryPatrolTriageException.class,
                () -> service.adopt(RESULT_ID, "alice"));

        assertEquals(409, failure.getStatus());
        assertEquals("NO_LINKED_SNAPSHOT", failure.getCode());
        assertTrue(failure.getMessage().contains("没有关联"), failure.getMessage());
    }

    @Test
    void aLinkedSnapshotThatNoLongerExists_is409() {
        EntryPatrolResult row = result("confirmed", SNAPSHOT_ID, null);
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(row));
        when(vulnerabilityRepository.findById(SNAPSHOT_ID)).thenReturn(Optional.<Vulnerability>empty());

        EntryPatrolTriageException failure = assertThrows(EntryPatrolTriageException.class,
                () -> service.reject(RESULT_ID, "原因", "alice"));

        assertEquals(409, failure.getStatus());
        assertEquals("SNAPSHOT_NOT_FOUND", failure.getCode());
        verify(findingTriageService, never()).updateFindingStatus(any(), any(), any(), any());
    }

    // ------------------------------------------------------------------
    // 驳回原因
    // ------------------------------------------------------------------

    @Test
    void reject_requiresANonBlankReason() {
        for (String reason : new String[]{null, "", "   ", "\n\t"}) {
            EntryPatrolTriageException failure = assertThrows(EntryPatrolTriageException.class,
                    () -> service.reject(RESULT_ID, reason, "alice"), "reason=[" + reason + "]");
            assertEquals(400, failure.getStatus(), "reason=[" + reason + "]");
            assertEquals("REASON_REQUIRED", failure.getCode());
        }
        // 原因不合法时不该去查库
        verify(resultRepository, never()).findById(any());
        verify(findingTriageService, never()).updateFindingStatus(any(), any(), any(), any());
    }

    @Test
    void reject_capsTheReasonAt500Characters() {
        EntryPatrolTriageException failure = assertThrows(EntryPatrolTriageException.class,
                () -> service.reject(RESULT_ID, repeat('因', 501), "alice"));
        assertEquals(400, failure.getStatus());
        assertEquals("REASON_TOO_LONG", failure.getCode());
        assertTrue(failure.getMessage().contains("500"), failure.getMessage());
        verify(resultRepository, never()).findById(any());

        // 恰好 500 字（含首尾空白 502 个字符）可以通过，并按去空白后的长度计
        stubConfirmedResultWithLedger();
        PatrolTriageResult result = service.reject(RESULT_ID, "  " + repeat('因', 500) + "  ", "alice");
        assertEquals("false_positive", result.getStatus());
        ArgumentCaptor<UpdateFindingStatusRequest> request = ArgumentCaptor.forClass(UpdateFindingStatusRequest.class);
        verify(findingTriageService).updateFindingStatus(eq(PROJECT_ID), eq(FINDING_ID), request.capture(), eq("alice"));
        assertEquals(EntryPatrolTriageService.REMARK_REJECT_PREFIX.length() + 500, request.getValue().getRemark().length());
    }

    // ------------------------------------------------------------------
    // 处置状态回显（2026-12-11 产品评审 P0-2）：dispositionStatuses / enrichDispositionStatus
    // ------------------------------------------------------------------

    @Test
    void dispositionStatuses_withEmptyIds_skipsTheRepository() {
        assertTrue(service.dispositionStatuses(java.util.Collections.emptyList()).isEmpty());
        verify(vulnerabilityRepository, never()).findAllById(any());
    }

    @Test
    void dispositionStatuses_mapsSnapshotIdToItsStatus() {
        Vulnerability snap = snapshot(SNAPSHOT_ID, FINDING_ID, PROJECT_ID);
        snap.setStatus("false_positive");
        when(vulnerabilityRepository.findAllById(any()))
                .thenReturn(java.util.Collections.singletonList(snap));

        assertEquals("false_positive", service.dispositionStatuses(java.util.Collections.singleton(SNAPSHOT_ID)).get(SNAPSHOT_ID));
    }

    @Test
    void enrichDispositionStatus_prefersVulnerabilityIdAndFallsBackToDeepVulnerabilityId() {
        Vulnerability primary = snapshot(100L, FINDING_ID, PROJECT_ID);
        primary.setStatus("confirmed");
        Vulnerability deep = snapshot(200L, FINDING_ID, PROJECT_ID);
        deep.setStatus("risk_accepted");
        when(vulnerabilityRepository.findAllById(any())).thenReturn(java.util.Arrays.asList(primary, deep));

        java.util.List<java.util.Map<String, Object>> rows = new java.util.ArrayList<>();
        rows.add(rowOf(100L, null));   // 只有一审快照
        rows.add(rowOf(100L, 200L));   // 两个都有：vulnerabilityId（100=confirmed）优先于 deep（200=risk_accepted）
        rows.add(rowOf(null, 200L));   // 仅有深审快照 → 退 deep（200=risk_accepted）
        rows.add(rowOf(null, null));   // 无关联快照
        service.enrichDispositionStatus(rows);

        assertEquals("confirmed", rows.get(0).get("dispositionStatus"));
        assertEquals("confirmed", rows.get(1).get("dispositionStatus"));
        assertEquals("risk_accepted", rows.get(2).get("dispositionStatus"));
        assertNull(rows.get(3).get("dispositionStatus"));
    }

    @Test
    void enrichDispositionStatus_onlyQueriesDistinctSnapshotIdsOnce() {
        Vulnerability snap = snapshot(SNAPSHOT_ID, FINDING_ID, PROJECT_ID);
        snap.setStatus("open");
        when(vulnerabilityRepository.findAllById(any()))
                .thenReturn(java.util.Collections.singletonList(snap));

        java.util.List<java.util.Map<String, Object>> rows = new java.util.ArrayList<>();
        rows.add(rowOf(SNAPSHOT_ID, null));
        rows.add(rowOf(SNAPSHOT_ID, null));
        service.enrichDispositionStatus(rows);

        assertEquals("open", rows.get(0).get("dispositionStatus"));
        assertEquals("open", rows.get(1).get("dispositionStatus"));
        @SuppressWarnings("unchecked")
        ArgumentCaptor<java.util.Collection<Long>> captor = ArgumentCaptor.forClass(java.util.Collection.class);
        verify(vulnerabilityRepository, org.mockito.Mockito.times(1)).findAllById(captor.capture());
        assertEquals(1, captor.getValue().size());
    }

    @Test
    void enrichDispositionStatus_withNoLinkedSnapshots_skipsTheRepository() {
        java.util.List<java.util.Map<String, Object>> rows = new java.util.ArrayList<>();
        rows.add(rowOf(null, null));
        service.enrichDispositionStatus(rows);
        assertNull(rows.get(0).get("dispositionStatus"));
        verify(vulnerabilityRepository, never()).findAllById(any());
    }

    private static java.util.Map<String, Object> rowOf(Long vulnerabilityId, Long deepVulnerabilityId) {
        java.util.Map<String, Object> row = new java.util.HashMap<>();
        row.put("vulnerabilityId", vulnerabilityId);
        row.put("deepVulnerabilityId", deepVulnerabilityId);
        return row;
    }

    // ------------------------------------------------------------------
    // 构造辅助
    // ------------------------------------------------------------------

    private void stubConfirmedResultWithLedger() {
        EntryPatrolResult row = result("confirmed", SNAPSHOT_ID, null);
        when(resultRepository.findById(RESULT_ID)).thenReturn(Optional.of(row));
        when(vulnerabilityRepository.findById(SNAPSHOT_ID)).thenReturn(Optional.of(snapshot(FINDING_ID, PROJECT_ID)));
        ProjectFinding finding = new ProjectFinding();
        finding.setId(FINDING_ID);
        Project project = new Project();
        project.setId(PROJECT_ID);
        finding.setProject(project);
        when(projectFindingRepository.findById(FINDING_ID)).thenReturn(Optional.of(finding));
        // 回显请求里的状态：处置层应原样回报台账落定的状态。重新 stub 时 Mockito 会用 null 参数再调一次这个答案，所以要对 null 安全
        when(findingTriageService.updateFindingStatus(anyLong(), anyLong(), any(), anyString()))
                .thenAnswer(invocation -> statusEcho(invocation.getArgument(2)));
    }

    private static ProjectFindingDTO statusEcho(UpdateFindingStatusRequest request) {
        ProjectFindingDTO dto = new ProjectFindingDTO();
        dto.setId(FINDING_ID);
        dto.setStatus(request == null ? null : request.getStatus());
        return dto;
    }

    private static EntryPatrolResult result(String verdict, Long vulnerabilityId, Long deepVulnerabilityId) {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setId(RESULT_ID);
        row.setProjectId(PROJECT_ID);
        row.setVerdict(verdict);
        row.setVulnerabilityId(vulnerabilityId);
        row.setDeepVulnerabilityId(deepVulnerabilityId);
        return row;
    }

    private static Vulnerability snapshot(Long findingId, Long projectId) {
        return snapshot(SNAPSHOT_ID, findingId, projectId);
    }

    private static Vulnerability snapshot(long snapshotId, Long findingId, Long projectId) {
        Vulnerability snapshot = new Vulnerability();
        snapshot.setId(snapshotId);
        snapshot.setFindingId(findingId);
        snapshot.setStatus("open");
        if (projectId != null) {
            Project project = new Project();
            project.setId(projectId);
            snapshot.setProject(project);
        }
        return snapshot;
    }

    private static String repeat(char symbol, int count) {
        StringBuilder builder = new StringBuilder(count);
        for (int i = 0; i < count; i++) {
            builder.append(symbol);
        }
        return builder.toString();
    }
}
