package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.FindingTaskPresenceRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

/**
 * 复测结论单（TODO-240 B2）：三态判定（再次检出 / 未再检出 / 无法判定）、可比性守卫降级、
 * 名单 = 请求之后第一次成功正式扫描、错误码。只读：不发事件、不写状态。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class RetestSummaryServiceTest {

    private static final Long PROJECT_ID = 7L;
    private static final Long TASK_ID = 500L;
    private static final Long BASELINE_TASK_ID = 488L;

    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private FindingTaskPresenceRepository presenceRepository;
    @Mock
    private FindingLifecycleGuard lifecycleGuard;
    @Mock
    private FindingRowEnhancer rowEnhancer;
    @Mock
    private com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository activityLogRepository;
    @Mock
    private com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsApiClient vulnOpsApiClient;
    @Mock
    private com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingRepository systemMappingRepository;
    @Mock
    private com.codeaudit.code_audit_backend.repository.ProjectRepository projectRepository;

    private RetestSummaryService service;

    @BeforeEach
    void setUp() {
        FindingFollowUpFacts followUpFacts = new FindingFollowUpFacts(activityLogRepository,
                auditTaskRepository, vulnOpsApiClient, systemMappingRepository, projectRepository,
                new ObjectMapper());
        service = new RetestSummaryService(auditTaskRepository, projectFindingRepository,
                presenceRepository, lifecycleGuard, rowEnhancer, followUpFacts, new ObjectMapper());
        lenient().when(lifecycleGuard.evaluate(any(AuditTask.class), any(AuditTask.class), any()))
                .thenReturn(FindingLifecycleGuard.Verdict.allowed());
        lenient().when(rowEnhancer.snapshotFacts(anyCollection()))
                .thenReturn(new HashMap<Long, FindingSnapshotFacts>());
        lenient().when(rowEnhancer.assigneeNames(anyCollection()))
                .thenReturn(new HashMap<Long, String>());
        lenient().when(auditTaskRepository.findById(TASK_ID)).thenReturn(java.util.Optional.of(
                task(TASK_ID, "2026-01-01T08:00:00", "2026-01-01T09:00:00")));
        lenient().when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                eq(PROJECT_ID), any(), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN),
                eq(TASK_ID)))
                .thenReturn(Optional.of(task(BASELINE_TASK_ID, "2025-12-01T08:00:00", "2025-12-01T09:00:00")));
        lenient().when(presenceRepository.findFindingIdsByTaskId(TASK_ID))
                .thenReturn(new HashSet<Long>());
    }

    /* ═══════════════════ 再次检出 ═══════════════════ */

    @Test
    void findingPresentInThisScan_isDetected() {
        stubRetestRequest(1L, "2025-12-15T10:00:00");
        stubScan(TASK_ID, "2026-01-01T08:00:00");
        stubFinding(finding(1L, "confirmed"));
        when(presenceRepository.findFindingIdsByTaskId(TASK_ID)).thenReturn(new HashSet<Long>(
                Collections.singletonList(1L)));

        Map<String, Object> body = service.summary(PROJECT_ID, TASK_ID);

        assertEquals(TASK_ID, body.get("taskId"));
        assertEquals(BASELINE_TASK_ID, body.get("baselineTaskId"));
        assertEquals(Boolean.TRUE, body.get("comparable"));
        assertEquals(1, body.get("total"));
        assertEquals(1, body.get("detected"));
        assertEquals(0, body.get("notDetected"));
        assertEquals(0, body.get("undetermined"));
        Map<?, ?> item = item(body, 0);
        assertEquals("detected", item.get("conclusion"));
        assertNull(item.get("reasonCode"));
    }

    /** lastSeenTaskId 兜底：出现记录机制上线前的任务按快照行关联兜底。 */
    @Test
    void lastSeenTaskIdFallbackCountsAsDetected() {
        stubRetestRequest(1L, "2025-12-15T10:00:00");
        stubScan(TASK_ID, "2026-01-01T08:00:00");
        ProjectFinding finding = finding(1L, "confirmed");
        finding.setLastSeenTaskId(TASK_ID);
        stubFinding(finding);

        Map<String, Object> body = service.summary(PROJECT_ID, TASK_ID);

        assertEquals(1, body.get("detected"));
    }

    /* ═══════════════════ 未再检出 ═══════════════════ */

    @Test
    void absentWithLifecycleRecordAndComparable_isNotDetected() {
        stubRetestRequest(1L, "2025-12-15T10:00:00");
        stubScan(TASK_ID, "2026-01-01T08:00:00");
        ProjectFinding finding = finding(1L, "fixed_candidate");
        finding.setLastAbsentTaskId(TASK_ID);
        finding.setAbsenceEvidence("{\"code\":\"FILE_DELETED\",\"absentTaskId\":500}");
        stubFinding(finding);

        Map<String, Object> body = service.summary(PROJECT_ID, TASK_ID);

        assertEquals(1, body.get("notDetected"));
        Map<?, ?> item = item(body, 0);
        assertEquals("not_detected", item.get("conclusion"));
        assertEquals("strong", item.get("evidenceLevel"), "落点文件已删除 = 强证据");
    }

    /** 不可比（守卫阻断）时除再次检出外一律无法判定。 */
    @Test
    void guardBlocked_downgradesEverythingExceptDetectedToUndetermined() {
        stubRetestRequest(1L, "2025-12-15T10:00:00");
        stubRetestRequest(2L, "2025-12-15T10:00:00");
        stubScan(TASK_ID, "2026-01-01T08:00:00");
        ProjectFinding absent = finding(1L, "fixed_candidate");
        absent.setLastAbsentTaskId(TASK_ID);
        ProjectFinding detected = finding(2L, "confirmed");
        stubFinding(absent, detected);
        when(presenceRepository.findFindingIdsByTaskId(TASK_ID)).thenReturn(
                new HashSet<Long>(Collections.singletonList(2L)));
        when(lifecycleGuard.evaluate(any(AuditTask.class), any(AuditTask.class), any()))
                .thenReturn(FindingLifecycleGuard.Verdict.blocked(
                        Collections.singletonList(FindingLifecycleGuard.REASON_SCOPE_CHANGED)));

        Map<String, Object> body = service.summary(PROJECT_ID, TASK_ID);

        assertEquals(Boolean.FALSE, body.get("comparable"));
        assertEquals(1, body.get("detected"));
        assertEquals(0, body.get("notDetected"));
        assertEquals(1, body.get("undetermined"));
        Map<?, ?> item = item(body, 0);
        assertEquals("undetermined", item.get("conclusion"));
        assertEquals("not_comparable", item.get("reasonCode"));
        assertTrue(String.valueOf(item.get("reason")).contains("扫描范围变化"),
                "守卫原因翻译成用户语言");
        @SuppressWarnings("unchecked")
        List<Map<?, ?>> comparability = (List<Map<?, ?>>) body.get("comparability");
        assertEquals("scope_changed", comparability.get(0).get("key"));
    }

    /** 没有基线：同样只能「无法判定」。 */
    @Test
    void noBaseline_meansNotComparable() {
        stubRetestRequest(1L, "2025-12-15T10:00:00");
        stubScan(TASK_ID, "2026-01-01T08:00:00");
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                eq(PROJECT_ID), any(), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN),
                eq(TASK_ID)))
                .thenReturn(Optional.empty());
        ProjectFinding finding = finding(1L, "fixed_candidate");
        finding.setLastAbsentTaskId(TASK_ID);
        stubFinding(finding);

        Map<String, Object> body = service.summary(PROJECT_ID, TASK_ID);

        assertEquals(Boolean.FALSE, body.get("comparable"));
        assertNull(body.get("baselineTaskId"));
        assertEquals(1, body.get("undetermined"));
        assertEquals("not_comparable", item(body, 0).get("reasonCode"));
    }

    /* ═══════════════════ 无法判定：没有出现记录也没有缺席 ═══════════════════ */

    @Test
    void noPresenceRecordAndNoAbsence_isUndeterminedWithReason() {
        stubRetestRequest(1L, "2025-12-15T10:00:00");
        stubScan(TASK_ID, "2026-01-01T08:00:00");
        stubFinding(finding(1L, "confirmed"));

        Map<String, Object> body = service.summary(PROJECT_ID, TASK_ID);

        assertEquals(1, body.get("undetermined"));
        Map<?, ?> item = item(body, 0);
        assertEquals("no_presence_record", item.get("reasonCode"));
        assertTrue(String.valueOf(item.get("reason")).contains("扫描范围未覆盖"));
    }

    /* ═══════════════════ 名单：请求之后的第一次成功正式扫描 ═══════════════════ */

    @Test
    void rosterOnlyContainsFindingsForWhichThisIsTheFirstScanAfterTheRequest() {
        // finding 1：请求（12-15）之后、本次（01-05）之前已扫过一轮（12-20）→ 不在本次名单
        stubRetestRequest(1L, "2025-12-15T10:00:00");
        // finding 2：请求（12-18）晚于中间那轮（12-20 之前发起）→ 本次是第一次 → 在名单
        stubRetestRequest(2L, "2025-12-21T10:00:00");
        stubScan(BASELINE_TASK_ID, "2025-12-01T08:00:00");
        AuditTask middle = task(495L, "2025-12-20T08:00:00", "2025-12-20T09:00:00");
        AuditTask current = task(TASK_ID, "2026-01-05T08:00:00", "2026-01-05T09:00:00");
        when(auditTaskRepository.findCompletedFormalScans(
                PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN))
                .thenReturn(Arrays.asList(task(BASELINE_TASK_ID, "2025-12-01T08:00:00", "2025-12-01T09:00:00"),
                        middle, current));
        stubFinding(finding(1L, "confirmed"), finding(2L, "confirmed"));

        Map<String, Object> body = service.summary(PROJECT_ID, TASK_ID);

        assertEquals(1, body.get("total"), "中间已有过一轮扫描的请求不属于本次结论单");
        assertEquals(2L, ((Map<?, ?>) item(body, 0)).get("findingId"));
    }

    /* ═══════════════════ 缺省任务与归属校验 ═══════════════════ */

    @Test
    void withoutTaskId_usesLatestSuccessfulFormalScan() {
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN))
                .thenReturn(Optional.of(task(TASK_ID, "2026-01-01T08:00:00", "2026-01-01T09:00:00")));

        Map<String, Object> body = service.summary(PROJECT_ID, null);

        assertEquals(TASK_ID, body.get("taskId"));
        assertEquals(0, body.get("total"));
    }

    @Test
    void taskFromAnotherProject_is404() {
        AuditTask otherProjectTask = task(999L, null, null);
        Project other = new Project();
        other.setId(888L);
        otherProjectTask.setProject(other);
        when(auditTaskRepository.findById(999L)).thenReturn(Optional.of(otherProjectTask));

        RetestSummaryService.RetestSummaryException ex = assertThrows(
                RetestSummaryService.RetestSummaryException.class,
                () -> service.summary(PROJECT_ID, 999L));
        assertEquals(404, ex.getStatus());
    }

    @Test
    void chatSnapshotAndUnfinishedTasksAreRejected() {
        AuditTask snapshot = task(600L, null, null);
        snapshot.setTaskKind(AuditTask.TaskKind.CHAT_SNAPSHOT);
        when(auditTaskRepository.findById(600L)).thenReturn(Optional.of(snapshot));
        assertEquals(400, assertThrows(RetestSummaryService.RetestSummaryException.class,
                () -> service.summary(PROJECT_ID, 600L)).getStatus());

        AuditTask running = task(601L, null, null);
        running.setStatus(AuditTask.TaskStatus.running);
        when(auditTaskRepository.findById(601L)).thenReturn(Optional.of(running));
        assertEquals(409, assertThrows(RetestSummaryService.RetestSummaryException.class,
                () -> service.summary(PROJECT_ID, 601L)).getStatus());
    }

    /* ═══════════════════ 工具 ═══════════════════ */

    /** 多次登记要累积（Mockito 后写覆盖前写），返回行 = [findingId, 最近请求时间]。 */
    private final List<Object[]> retestRequestRows = new ArrayList<Object[]>();

    private void stubRetestRequest(Long findingId, String time) {
        retestRequestRows.add(new Object[]{findingId,
                java.sql.Timestamp.valueOf(LocalDateTime.parse(time))});
        when(activityLogRepository.findLatestRetestRequestTimesByProjectId(PROJECT_ID))
                .thenReturn(retestRequestRows);
    }

    private void stubScan(Long taskId, String startedAt) {
        when(auditTaskRepository.findCompletedFormalScans(
                PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN))
                .thenReturn(Collections.singletonList(task(taskId, startedAt, null)));
    }

    private void stubFinding(ProjectFinding... findings) {
        java.util.List<Long> ids = new java.util.ArrayList<Long>();
        for (ProjectFinding finding : findings) {
            ids.add(finding.getId());
        }
        when(projectFindingRepository.findAllById(anyCollection())).thenReturn(Arrays.asList(findings));
    }

    private static AuditTask task(Long id, String startedAt, String endedAt) {
        AuditTask task = new AuditTask();
        task.setId(id);
        Project project = new Project();
        project.setId(PROJECT_ID);
        task.setProject(project);
        task.setEngine("INTERNAL");
        task.setStatus(id != null && id.equals(601L) ? AuditTask.TaskStatus.running : AuditTask.TaskStatus.success);
        if (startedAt != null) {
            task.setStartTime(LocalDateTime.parse(startedAt));
        }
        if (endedAt != null) {
            task.setEndTime(LocalDateTime.parse(endedAt));
        }
        return task;
    }

    private static ProjectFinding finding(Long id, String status) {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setStatus(status);
        finding.setSeverity("HIGH");
        finding.setTitle("SQL 注入");
        finding.setVulnNo("AVUL-SAST-0000000" + id);
        return finding;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> items(Map<String, Object> body) {
        return (List<Map<String, Object>>) body.get("items");
    }

    private static Map<?, ?> item(Map<String, Object> body, int index) {
        return items(body).get(index);
    }
}
