package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingResult;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.dto.FindingActivityLogDTO;
import com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.FindingCommentRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 台账处置的结果体验增强（TODO-238）：处置到期时间只在风险接受/已忽略下生效、fixed 下可显式指定
 * code_fixed / manual_closed、不认同 AI 与提交复测只记流水不改状态、批量处置回失败明细。
 */
@ExtendWith(MockitoExtension.class)
class FindingTriageServiceDispositionTest {

    private static final Long PROJECT_ID = 7L;
    private static final LocalDateTime EXPIRY = LocalDateTime.of(2027, 1, 31, 0, 0);

    @Mock
    private FindingRegistryProperties properties;
    @Mock
    private FindingFingerprintService fingerprintService;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private FindingCommentRepository findingCommentRepository;
    @Mock
    private ProjectService projectService;
    @Mock
    private FindingActivityService findingActivityService;
    @Mock
    private FindingSnapshotSyncService findingSnapshotSyncService;
    @Mock
    private FindingEventPublisher findingEventPublisher;
    @Mock
    private FindingQueryService findingQueryService;
    @Mock
    private FindingDiffResultCache findingDiffResultCache;
    @Mock
    private ObjectProvider<VulnOpsFindingSyncService> vulnOpsFindingSyncServiceProvider;
    @Mock
    private FindingTaskPresenceService presenceService;
    @Mock
    private FindingConfirmedDualPublisher findingConfirmedDualPublisher;

    @InjectMocks
    private FindingTriageService service;

    /* ───────────────────── 处置到期时间 ───────────────────── */

    @Test
    void riskAcceptedAndIgnoredStoreExpiry_acceptingIsoDateTimeDateOnlyAndOffset() {
        ProjectFinding accepted = finding(21L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 21L)).thenReturn(accepted);
        service.updateFindingStatus(PROJECT_ID, 21L, request("risk_accepted", null, "2027-01-31T00:00:00"), "alice");
        assertEquals(EXPIRY, accepted.getStatusExpiresAt());
        assertEquals("risk_accepted", accepted.getStatus());

        // 纯日期按当天 23:59:59 到期（「到期日」当天仍有效）
        ProjectFinding ignored = finding(22L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 22L)).thenReturn(ignored);
        service.updateFindingStatus(PROJECT_ID, 22L, request("ignored", null, "2027-01-31"), "alice");
        assertEquals(LocalDateTime.of(2027, 1, 31, 23, 59, 59), ignored.getStatusExpiresAt());
    }

    @Test
    void otherStatusesIgnoreTheFieldAndClearAnyPreviousExpiry() {
        // 此前风险接受带到期时间，改成已确认：字段被忽略，旧的到期时间一并清空
        ProjectFinding finding = finding(23L, "ignored");
        finding.setStatusExpiresAt(EXPIRY);
        when(findingQueryService.loadFinding(PROJECT_ID, 23L)).thenReturn(finding);

        service.updateFindingStatus(PROJECT_ID, 23L, request("confirmed", null, "2028-06-30T00:00:00"), "alice");

        assertEquals("confirmed", finding.getStatus());
        assertNull(finding.getStatusExpiresAt(), "非风险接受/已忽略状态不得保留到期时间");
        verify(findingConfirmedDualPublisher).publishIfConfirmed(eq(23L), eq("ignored"), eq("confirmed"));
    }

    @Test
    void omittedExpiryKeepsTheCurrentOneWhenStatusIsUnchanged() {
        ProjectFinding finding = finding(24L, "risk_accepted");
        finding.setStatusExpiresAt(EXPIRY);
        when(findingQueryService.loadFinding(PROJECT_ID, 24L)).thenReturn(finding);

        // 同状态、没填备注、没带到期时间：什么都没改，不落库、不记流水
        service.updateFindingStatus(PROJECT_ID, 24L, request("risk_accepted", null, null), "alice");

        assertEquals(EXPIRY, finding.getStatusExpiresAt());
        verify(projectFindingRepository, never()).save(any(ProjectFinding.class));
        verify(findingActivityService, never()).log(any(), any(), any(), any(), any(), any());
    }

    @Test
    void changedExpiryOnSameStatusIsWrittenAndLogged() {
        ProjectFinding finding = finding(25L, "risk_accepted");
        finding.setStatusExpiresAt(EXPIRY);
        when(findingQueryService.loadFinding(PROJECT_ID, 25L)).thenReturn(finding);
        LocalDateTime later = EXPIRY.plusMonths(3);

        service.updateFindingStatus(PROJECT_ID, 25L, request("risk_accepted", null, later.toString()), "alice");

        assertEquals(later, finding.getStatusExpiresAt());
        verify(projectFindingRepository).save(finding);
        // 流水快照里带上到期时间的前后值，审计能看出「风险接受延长到什么时候」
        ArgumentCaptor<Map<String, Object>> before = ArgumentCaptor.forClass(Map.class);
        ArgumentCaptor<Map<String, Object>> after = ArgumentCaptor.forClass(Map.class);
        verify(findingActivityService).log(eq(finding), eq("status_change"), before.capture(), after.capture(),
                eq("alice"), any());
        assertEquals(EXPIRY.toString(), before.getValue().get("statusExpiresAt"));
        assertEquals(later.toString(), after.getValue().get("statusExpiresAt"));
    }

    @Test
    void pastOrMalformedExpiryIsRejected() {
        ProjectFinding finding = finding(26L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 26L)).thenReturn(finding);

        FindingTriageService.FindingTriageException past = assertThrows(
                FindingTriageService.FindingTriageException.class,
                () -> service.updateFindingStatus(PROJECT_ID, 26L,
                        request("risk_accepted", null, "2000-01-01T00:00:00"), "alice"));
        assertEquals(400, past.getStatus());

        FindingTriageService.FindingTriageException malformed = assertThrows(
                FindingTriageService.FindingTriageException.class,
                () -> service.updateFindingStatus(PROJECT_ID, 26L,
                        request("risk_accepted", null, "下个月底"), "alice"));
        assertEquals(400, malformed.getStatus());

        // 格式不对的值不能在到期校验之前落库
        assertNull(finding.getStatusExpiresAt());
        assertEquals("open", finding.getStatus());
        verify(projectFindingRepository, never()).save(any(ProjectFinding.class));
    }

    @Test
    void parseStatusExpiresAt_acceptsOffsetTimestampsAndSpaceSeparator() {
        // 前端 Date.toISOString() 带 Z：换算到系统时区，而不是被当成格式错误
        LocalDateTime fromOffset = FindingTriageService.parseStatusExpiresAt("2027-03-01T00:00:00Z");
        assertEquals(java.time.OffsetDateTime.parse("2027-03-01T00:00:00Z")
                .atZoneSameInstant(java.time.ZoneId.systemDefault()).toLocalDateTime(), fromOffset);
        assertEquals(LocalDateTime.of(2027, 3, 1, 9, 30),
                FindingTriageService.parseStatusExpiresAt("2027-03-01 09:30"));
        assertEquals(LocalDateTime.of(2027, 3, 1, 23, 59, 59),
                FindingTriageService.parseStatusExpiresAt("2027-03-01"));
        assertNull(FindingTriageService.parseStatusExpiresAt("   "));
        assertNull(FindingTriageService.parseStatusExpiresAt("2027-13-45"));
    }

    /* ───────────────────── 修复方式归因 ───────────────────── */

    @Test
    void fixedAcceptsCodeFixedAndManualClosedExplicitly_andDefaultsToManualClosed() {
        // 「确认已修复」= 扫描已验证的修复，必须落 code_fixed（此前被忽略、错标成「未经复测」）
        ProjectFinding verified = finding(31L, "fixed_candidate");
        when(findingQueryService.loadFinding(PROJECT_ID, 31L)).thenReturn(verified);
        service.updateFindingStatus(PROJECT_ID, 31L, request("fixed", null, null, "code_fixed"), "alice");
        assertEquals(FindingResolutionTypes.CODE_FIXED, verified.getResolutionType());
        assertFalse("manual_closed".equals(verified.getResolutionType()));

        ProjectFinding manual = finding(32L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 32L)).thenReturn(manual);
        service.updateFindingStatus(PROJECT_ID, 32L, request("fixed", null, null, "Manual_Closed"), "alice");
        assertEquals(FindingResolutionTypes.MANUAL_CLOSED, manual.getResolutionType());

        ProjectFinding defaulted = finding(33L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 33L)).thenReturn(defaulted);
        service.updateFindingStatus(PROJECT_ID, 33L, request("fixed", null, null, null), "alice");
        assertEquals(FindingResolutionTypes.MANUAL_CLOSED, defaulted.getResolutionType());

        // 既有取值不变
        ProjectFinding controlAdded = finding(34L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 34L)).thenReturn(controlAdded);
        service.updateFindingStatus(PROJECT_ID, 34L, request("fixed", null, null, "control_added"), "alice");
        assertEquals(FindingResolutionTypes.CONTROL_ADDED, controlAdded.getResolutionType());
    }

    @Test
    void fixedOnlyResolutionsAreIgnoredUnderOtherStatuses() {
        ProjectFinding finding = finding(35L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 35L)).thenReturn(finding);

        service.updateFindingStatus(PROJECT_ID, 35L, request("confirmed", null, null, "code_fixed"), "alice");

        assertEquals("confirmed", finding.getStatus());
        assertNull(finding.getResolutionType(), "code_fixed 只与 fixed 联动，其余状态不落归因");
    }

    /* ───────────────────── 不认同 AI / 提交复测 ───────────────────── */

    @Test
    void dissentRequiresReasonWithinLimitAndOnlyWritesActivity() {
        // 理由校验在读台账之前：空理由直接 400
        assertEquals(400, assertThrows(FindingTriageService.FindingTriageException.class,
                () -> service.dissentAi(PROJECT_ID, 41L, "   ", "alice")).getStatus());
        assertEquals(400, assertThrows(FindingTriageService.FindingTriageException.class,
                () -> service.dissentAi(PROJECT_ID, 41L, null, "alice")).getStatus());
        assertEquals(400, assertThrows(FindingTriageService.FindingTriageException.class,
                () -> service.dissentAi(PROJECT_ID, 41L,
                        String.join("", java.util.Collections.nCopies(501, "长")), "alice")).getStatus());
        verify(findingQueryService, never()).loadFinding(anyLong(), anyLong());
        verify(findingActivityService, never()).logAndReturn(any(), any(), any(), any(), any(), any());

        ProjectFinding finding = finding(42L, "confirmed");
        finding.setAiAuditConclusion("存在漏洞！");
        when(findingQueryService.loadFinding(PROJECT_ID, 42L)).thenReturn(finding);
        FindingActivityLog row = new FindingActivityLog();
        row.setId(88001L);
        row.setAction("ai_dissent");
        row.setFinding(finding);
        row.setOperatorUsername("alice");
        row.setAfterJson("{\"reason\":\"已有全局白名单\"}");
        row.setCreatedAt(LocalDateTime.of(2026, 12, 2, 10, 0));
        row.setAuditTaskId(500L);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> after = ArgumentCaptor.forClass(Map.class);
        when(findingActivityService.logAndReturn(eq(finding), eq("ai_dissent"), isNull(), after.capture(),
                eq("alice"), eq(500L))).thenReturn(row);

        FindingActivityLogDTO dto = service.dissentAi(PROJECT_ID, 42L, "  已有全局白名单 ", "alice");

        assertEquals(Long.valueOf(88001L), dto.getId());
        assertEquals("ai_dissent", dto.getAction());
        assertEquals("alice", dto.getOperatorUsername());
        assertEquals(Long.valueOf(500L), dto.getAuditTaskId());
        assertEquals("存在漏洞！", after.getValue().get("aiAuditConclusion"));
        assertEquals("已有全局白名单", after.getValue().get("reason"), "理由去掉首尾空白后原样记录");
        // 只记流水：状态与 AI 结论都不动
        assertEquals("confirmed", finding.getStatus());
        assertEquals("存在漏洞！", finding.getAiAuditConclusion());
        verify(projectFindingRepository, never()).save(any(ProjectFinding.class));
        verify(findingEventPublisher, never()).statusChanged(any(), any(), any(), any());
    }

    @Test
    void dissentAcceptsReasonOfExactlyFiveHundredCharacters() {
        ProjectFinding finding = finding(43L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 43L)).thenReturn(finding);

        service.dissentAi(PROJECT_ID, 43L, String.join("", java.util.Collections.nCopies(500, "长")), "alice");

        verify(findingActivityService).logAndReturn(eq(finding), eq("ai_dissent"), isNull(), any(),
                eq("alice"), eq(500L));
    }

    @Test
    void retestRequestOnlyWritesActivity_andRemarkIsOptional() {
        ProjectFinding finding = finding(44L, "confirmed");
        when(findingQueryService.loadFinding(PROJECT_ID, 44L)).thenReturn(finding);
        FindingActivityLog row = new FindingActivityLog();
        row.setId(88002L);
        row.setAction("retest_request");
        when(findingActivityService.logAndReturn(eq(finding), eq("retest_request"), isNull(), any(),
                eq("bob"), eq(500L))).thenReturn(row);

        FindingActivityLogDTO dto = service.requestRetest(PROJECT_ID, 44L, " 改完后复测 ", "bob");

        assertEquals(Long.valueOf(88002L), dto.getId());
        assertEquals("retest_request", dto.getAction());
        assertEquals("confirmed", finding.getStatus(), "提交复测不改状态");
        verify(findingEventPublisher, never()).statusChanged(any(), any(), any(), any());

        // 没填备注：after 里 remark 为 null，同样记一条流水
        service.requestRetest(PROJECT_ID, 44L, "  ", "bob");
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> after = ArgumentCaptor.forClass(Map.class);
        verify(findingActivityService, times(2)).logAndReturn(eq(finding), eq("retest_request"), isNull(),
                after.capture(), eq("bob"), eq(500L));
        assertEquals("改完后复测", after.getAllValues().get(0).get("remark"));
        assertNull(after.getAllValues().get(1).get("remark"));
    }

    /* ───────────────────── 批量处置失败明细 ───────────────────── */

    @Test
    void batchStatusReportsFailedIdsAlongsideCounts() {
        ProjectFinding ok = finding(51L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 51L)).thenReturn(ok);
        when(findingQueryService.loadFinding(PROJECT_ID, 52L))
                .thenThrow(new FindingTriageService.FindingTriageException(404, "台账不存在: 52"));
        when(findingQueryService.loadFinding(PROJECT_ID, 53L))
                .thenThrow(new FindingTriageService.FindingTriageException(404, "台账不存在: 53"));
        when(findingQueryService.loadFinding(PROJECT_ID, 54L)).thenReturn(finding(54L, "open"));
        BatchUpdateFindingStatusRequest request = new BatchUpdateFindingStatusRequest();
        request.setFindingIds(Arrays.asList(51L, 52L, 53L, 54L));
        request.setStatus("confirmed");
        request.setRemark("批量确认");

        BatchUpdateFindingResult result = service.batchUpdateStatus(PROJECT_ID, request, "alice");

        assertEquals(2, result.getUpdated());
        assertEquals(2, result.getFailed());
        assertEquals(Arrays.asList(52L, 53L), result.getFailedIds());
        assertEquals("confirmed", ok.getStatus());
    }

    /* ───────────────────── 工具 ───────────────────── */

    /* ───────────────────── 批量提交复测（TODO-240）───────────────────── */

    @Test
    void batchRetestLogsRetestRequestForConfirmedFindingsOnly_andCountsFailures() {
        ProjectFinding confirmed = finding(21L, "confirmed");
        ProjectFinding open = finding(22L, "open");
        when(findingQueryService.loadFinding(PROJECT_ID, 21L)).thenReturn(confirmed);
        when(findingQueryService.loadFinding(PROJECT_ID, 22L)).thenReturn(open);
        when(findingActivityService.logAndReturn(any(), any(), any(), any(), any(), any()))
                .thenReturn(new FindingActivityLog());

        BatchUpdateFindingResult result = service.batchRequestRetest(
                PROJECT_ID, Arrays.asList(21L, 22L, 23L), "第 3 批整改完成，请复测", "alice");

        assertEquals(1, result.getUpdated(), "只有已确认的能提交复测");
        assertEquals(2, result.getFailed(), "非已确认 / 不存在的台账计失败");
        assertEquals(Arrays.asList(22L, 23L), result.getFailedIds());

        ArgumentCaptor<String> action = ArgumentCaptor.forClass(String.class);
        org.mockito.Mockito.verify(findingActivityService).logAndReturn(
                any(), action.capture(), any(), any(), any(), any());
        assertEquals("retest_request", action.getValue(), "与单条 requestRetest 同语义：只记流水不改状态");
        assertEquals("confirmed", confirmed.getStatus(), "不改状态");
    }

    @Test
    void batchRetestRejectsEmptyAndOversizedBatches() {
        FindingTriageService.FindingTriageException empty = assertThrows(FindingTriageService.FindingTriageException.class,
                () -> service.batchRequestRetest(PROJECT_ID, java.util.Collections.<Long>emptyList(), null, "alice"));
        assertEquals(400, empty.getStatus());

        java.util.List<Long> tooMany = new java.util.ArrayList<Long>();
        for (long id = 1; id <= FindingTriageService.BATCH_RETEST_MAX + 1; id++) {
            tooMany.add(id);
        }
        FindingTriageService.FindingTriageException oversized = assertThrows(FindingTriageService.FindingTriageException.class,
                () -> service.batchRequestRetest(PROJECT_ID, tooMany, null, "alice"));
        assertEquals(400, oversized.getStatus());
        assertEquals("一次最多提交 " + FindingTriageService.BATCH_RETEST_MAX + " 条复测", oversized.getMessage());
    }

    private static ProjectFinding finding(Long id, String status) {
        Project project = new Project();
        project.setId(PROJECT_ID);
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setProject(project);
        finding.setKind("sast");
        finding.setFingerprint("fp-" + id);
        finding.setStatus(status);
        finding.setLastSeenTaskId(500L);
        return finding;
    }

    private static UpdateFindingStatusRequest request(String status, String remark, String statusExpiresAt) {
        return request(status, remark, statusExpiresAt, null);
    }

    private static UpdateFindingStatusRequest request(String status,
                                                      String remark,
                                                      String statusExpiresAt,
                                                      String resolutionType) {
        UpdateFindingStatusRequest request = new UpdateFindingStatusRequest();
        request.setStatus(status);
        request.setRemark(remark);
        request.setStatusExpiresAt(statusExpiresAt);
        request.setResolutionType(resolutionType);
        return request;
    }
}
