package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMapping;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingRepository;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingStatus;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsApiClient;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.FindingCommentRepository;
import com.codeaudit.code_audit_backend.repository.FindingTaskPresenceRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.data.domain.PageImpl;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

/**
 * 「确认之后」的两站派生（TODO-240）：待通报 / 待复测 / 通报后待跟进的分组口径，
 * 与轻量行上的 retestRequestedAt / retestPending。
 * {@link FindingFollowUpFacts} 用真实现（只 mock 仓储与集成客户端），派生逻辑本身不被 mock 掉。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class FindingLedgerFollowUpFactsTest {

    private static final Long PROJECT_ID = 7L;
    private static final Long SYSTEM_ID = 20L;

    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private FindingTaskPresenceRepository presenceRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private UserRepository userRepository;
    @Mock
    private FindingCommentRepository findingCommentRepository;
    @Mock
    private FindingActivityLogRepository findingActivityLogRepository;
    @Mock
    private ProjectService projectService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private VulnOpsApiClient vulnOpsApiClient;
    @Mock
    private SystemMappingRepository systemMappingRepository;
    @Mock
    private ProjectRepository projectRepository;

    private FindingLedgerQueryService service;

    @BeforeEach
    void setUp() {
        FindingFollowUpFacts followUpFacts = new FindingFollowUpFacts(findingActivityLogRepository,
                auditTaskRepository, vulnOpsApiClient, systemMappingRepository, projectRepository,
                new ObjectMapper());
        service = new FindingLedgerQueryService(projectFindingRepository, presenceRepository,
                vulnerabilityRepository,
                new FindingQueryService(projectFindingRepository, findingCommentRepository,
                        findingActivityLogRepository, projectService, null),
                new FindingRowEnhancer(vulnerabilityRepository, vulnerabilityService, userRepository,
                        auditTaskRepository, projectConfigService),
                projectService, projectConfigService, userRepository, new ObjectMapper(), followUpFacts);
        lenient().when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        lenient().when(findingActivityLogRepository.findLatestRetestRequestTimesByProjectId(PROJECT_ID))
                .thenReturn(Collections.<Object[]>emptyList());
        lenient().when(auditTaskRepository.findCompletedFormalScans(
                        anyLong(), any(AuditTask.TaskStatus.class), any(AuditTask.TaskKind.class)))
                .thenReturn(Collections.<AuditTask>emptyList());
        lenient().when(vulnOpsApiClient.isConfigured()).thenReturn(false);
    }

    /* ═══════════════════ 待通报（可通报 + 未通报）═══════════════════ */

    @Test
    void confirmedAndNotifiableButNotSynced_goesToPendingNotify() {
        notifyApplicable(true);
        stubLightRows(light(1L, "confirmed", null));

        Map<String, Object> body = service.nextStepCounts(PROJECT_ID, null, "all");

        Map<?, ?> groups = (Map<?, ?>) body.get("groups");
        assertEquals(1, groups.get("pending_notify"), "能通报且未通报：待通报");
        assertEquals(0, groups.get("pending_retest"));
        assertEquals(0, groups.get("follow_up"));
        assertEquals(Boolean.TRUE, body.get("notifyApplicable"));
    }

    /* ═══════════════════ 不可通报不产生待通报 ═══════════════════ */

    @Test
    void notifiableProjectFlagOff_confirmedGoesToFollowUpInsteadOfPendingNotify() {
        notifyApplicable(false);
        stubLightRows(light(1L, "confirmed", null));

        Map<String, Object> body = service.nextStepCounts(PROJECT_ID, null, "all");

        Map<?, ?> groups = (Map<?, ?>) body.get("groups");
        assertEquals(0, groups.get("pending_notify"), "不能通报的项目没有「待通报」，否则这组永远清不掉");
        assertEquals(1, groups.get("follow_up"));
        assertEquals(Boolean.FALSE, body.get("notifyApplicable"));
    }

    /* ═══════════════════ 待复测（请求后无新扫描）═══════════════════ */

    @Test
    void retestRequestedWithNoCompletedScanAfterwards_isPendingRetest() {
        notifyApplicable(true);
        stubRetestRequest(1L, "2026-01-01T10:00:00");
        stubLightRows(light(1L, "confirmed", "synced"));

        Map<String, Object> body = service.nextStepCounts(PROJECT_ID, null, "all");

        Map<?, ?> groups = (Map<?, ?>) body.get("groups");
        assertEquals(1, groups.get("pending_retest"), "已确认、发起过复测、之后没有完成的正式扫描");
        assertEquals(0, groups.get("pending_notify"));
    }

    /* ═══════════════════ 请求后已有新扫描 → 通报后待跟进 ═══════════════════ */

    @Test
    void completedScanAfterTheRequest_clearsPendingRetest() {
        notifyApplicable(true);
        stubRetestRequest(1L, "2026-01-01T10:00:00");
        stubScan("2026-02-01T09:00:00");
        stubLightRows(light(1L, "confirmed", "synced"));

        Map<String, Object> body = service.nextStepCounts(PROJECT_ID, null, "all");

        assertEquals(1, ((Map<?, ?>) body.get("groups")).get("follow_up"),
                "复测已经扫过：进入「通报后待跟进」");
        assertEquals(0, ((Map<?, ?>) body.get("groups")).get("pending_retest"));
    }

    /* ═══════════════════ 通报在前（未通报且已发起复测 → 待通报）═══════════════════ */

    @Test
    void notifyComesBeforeRetest_notSyncedAndRequested_staysPendingNotify() {
        notifyApplicable(true);
        stubRetestRequest(1L, "2026-01-01T10:00:00");
        stubLightRows(light(1L, "confirmed", null));

        Map<String, Object> body = service.nextStepCounts(PROJECT_ID, null, "all");

        Map<?, ?> groups = (Map<?, ?>) body.get("groups");
        assertEquals(1, groups.get("pending_notify"), "没通报出去复测也无从谈起：先待通报");
        assertEquals(0, groups.get("pending_retest"));
    }

    /* ═══════════════════ 列表行带上两个派生字段 ═══════════════════ */

    @Test
    void listRowsCarryRetestRequestedAtAndPending() {
        notifyApplicable(true);
        stubRetestRequest(1L, "2026-01-01T10:00:00");
        stubScan("2026-02-01T09:00:00");
        stubLightRows(light(1L, "confirmed", "synced"), light(2L, "confirmed", "synced"));
        when(projectFindingRepository.findByLedgerFilters(
                any(), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), anyInt(), any(), any(org.springframework.data.domain.Pageable.class)))
                .thenReturn(new PageImpl<ProjectFinding>(Arrays.asList(finding(1L), finding(2L))));

        Map<String, Object> body = service.listFindings(com.codeaudit.code_audit_backend.finding.FindingListQuery.builder()
                .projectId(PROJECT_ID).build());
        @SuppressWarnings("unchecked")
        List<ProjectFindingDTO> items = (List<ProjectFindingDTO>) body.get("items");

        assertEquals(2, items.size());
        assertEquals(LocalDateTime.of(2026, 1, 1, 10, 0, 0), items.get(0).getRetestRequestedAt());
        assertEquals(Boolean.FALSE, items.get(0).getRetestPending(), "请求后已有新扫描：不算待复测");
        assertNull(items.get(1).getRetestRequestedAt(), "没发起过复测：时间与标记都为空");
        assertEquals(Boolean.FALSE, items.get(1).getRetestPending());
        assertEquals(Boolean.TRUE, body.get("notifyApplicable"));
    }

    /* ═══════════════════ 工具 ═══════════════════ */

    private void notifyApplicable(boolean applicable) {
        lenient().when(vulnOpsApiClient.isConfigured()).thenReturn(applicable);
        if (applicable) {
            Project project = new Project();
            project.setId(PROJECT_ID);
            project.setSystemId(SYSTEM_ID);
            lenient().when(projectRepository.findById(PROJECT_ID)).thenReturn(java.util.Optional.of(project));
            SystemMapping mapping = new SystemMapping();
            mapping.setSastSystemId(SYSTEM_ID);
            mapping.setStatus(SystemMappingStatus.CONFIRMED.getCode());
            lenient().when(systemMappingRepository.findBySastSystemId(SYSTEM_ID))
                    .thenReturn(java.util.Optional.of(mapping));
        }
    }

    private void stubRetestRequest(Long findingId, String time) {
        LocalDateTime requestedAt = LocalDateTime.parse(time);
        when(findingActivityLogRepository.findLatestRetestRequestTimesByProjectId(PROJECT_ID))
                .thenReturn(Collections.singletonList(new Object[]{findingId, Timestamp.valueOf(requestedAt)}));
    }

    private void stubScan(String startedAt) {
        AuditTask scan = new AuditTask();
        scan.setId(500L);
        Project project = new Project();
        project.setId(PROJECT_ID);
        scan.setProject(project);
        scan.setStartTime(LocalDateTime.parse(startedAt));
        scan.setStatus(AuditTask.TaskStatus.success);
        scan.setTaskKind(AuditTask.TaskKind.SCAN);
        when(auditTaskRepository.findCompletedFormalScans(
                PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN))
                .thenReturn(Collections.singletonList(scan));
    }

    /** 轻量投影行（列序同 ProjectFindingRepository#findLightRowsByProjectId，12 列）。 */
    private static Object[] light(Long id, String status, String syncStatus) {
        return new Object[]{id, status, null, null, null, "HIGH", "SQL 注入",
                "AVUL-SAST-" + id, null, null, null, syncStatus};
    }

    private void stubLightRows(Object[]... rows) {
        when(projectFindingRepository.findLightRowsByProjectId(PROJECT_ID)).thenReturn(Arrays.asList(rows));
        when(projectFindingRepository.findLightRowsByProjectIdIn(anyCollection()))
                .thenReturn(Arrays.asList(rows));
    }

    private static ProjectFinding finding(Long id) {
        Project project = new Project();
        project.setId(PROJECT_ID);
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setProject(project);
        finding.setStatus("confirmed");
        finding.setTitle("SQL 注入");
        return finding;
    }
}
