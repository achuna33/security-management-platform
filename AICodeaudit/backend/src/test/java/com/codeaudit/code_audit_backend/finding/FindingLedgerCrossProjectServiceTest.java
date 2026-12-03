package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.GovernanceQueryRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingRepository;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsApiClient;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.data.domain.PageImpl;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

/**
 * 跨项目台账（TODO-240 B8）：范围解析（projectIds 校验 / 业务线系统 / 全部）、多值筛选参数透传、
 * nextStep 过滤、行级跨项目字段（projectName / systemName / notifyApplicable / aiAuditEnabled /
 * 复测派生）、跨项目下一步计数（10 组零填充 + openBySeverity + overdue）。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class FindingLedgerCrossProjectServiceTest {

    private static final Long PROJECT_1 = 1L;
    private static final Long PROJECT_2 = 2L;
    private static final Long SYSTEM_ID = 20L;

    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private GovernanceQueryRepository governanceQueryRepository;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private SystemRepository systemRepository;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private FindingQueryService findingQueryService;
    @Mock
    private FindingRowEnhancer rowEnhancer;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private FindingActivityLogRepository activityLogRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private UserRepository userRepository;
    @Mock
    private ProjectService projectService;
    @Mock
    private VulnOpsApiClient vulnOpsApiClient;
    @Mock
    private SystemMappingRepository systemMappingRepository;

    private FindingLedgerCrossProjectService service;

    @BeforeEach
    void setUp() {
        FindingFollowUpFacts followUpFacts = new FindingFollowUpFacts(activityLogRepository,
                auditTaskRepository, vulnOpsApiClient, systemMappingRepository, projectRepository,
                new ObjectMapper());
        service = new FindingLedgerCrossProjectService(projectFindingRepository, governanceQueryRepository,
                projectRepository, systemRepository, projectConfigService, findingQueryService,
                rowEnhancer, followUpFacts, auditTaskRepository, new ObjectMapper());
        lenient().when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        lenient().when(rowEnhancer.snapshotFacts(anyCollection()))
                .thenReturn(new HashMap<Long, FindingSnapshotFacts>());
        lenient().when(activityLogRepository.findLatestRetestRequestTimesByProjectIds(anyCollection()))
                .thenReturn(Collections.<Object[]>emptyList());
        lenient().when(auditTaskRepository.findScanStartTimesByProjectIds(anyCollection(),
                        any(AuditTask.TaskStatus.class), any(AuditTask.TaskKind.class)))
                .thenReturn(Collections.<Object[]>emptyList());
        lenient().when(findingQueryService.toDto(any(ProjectFinding.class)))
                .thenAnswer(invocation -> toDto(invocation.getArgument(0)));
        lenient().when(vulnOpsApiClient.isConfigured()).thenReturn(false);
        stubProjects();
    }

    /* ═══════════════════ 范围与校验 ═══════════════════ */

    @Test
    void unknownProjectIdsAreRejectedWith400() {
        FindingLedgerCrossProjectService.CrossProjectQuery query = query();
        query.setProjectIds(Arrays.asList(PROJECT_1, 999L));

        FindingTriageService.FindingTriageException ex = assertThrows(
                FindingTriageService.FindingTriageException.class, () -> service.listFindings(query));
        assertEquals(400, ex.getStatus());
        assertTrue(ex.getMessage().contains("999"));
    }

    @Test
    void projectScopeResolvesRowsWithCrossProjectFields() {
        stubGlobalPage(Arrays.asList(entity(1L, PROJECT_1, "confirmed"), entity(2L, PROJECT_2, "open")));
        stubLightRows(light(1L, PROJECT_1, "confirmed", "synced"),
                light(2L, PROJECT_2, "open", null));

        FindingLedgerCrossProjectService.CrossProjectQuery query = query();
        query.setProjectIds(Arrays.asList(PROJECT_1, PROJECT_2));
        Map<String, Object> body = service.listFindings(query);

        assertEquals(2L, body.get("total"));
        @SuppressWarnings("unchecked")
        List<ProjectFindingDTO> items = (List<ProjectFindingDTO>) body.get("items");
        assertEquals(2, items.size());
        ProjectFindingDTO first = items.get(0);
        assertEquals("项目一", first.getProjectName());
        assertEquals("订单系统", first.getSystemName());
        assertEquals(Boolean.FALSE, first.getNotifyApplicable(), "集成未配置：不能通报");
        assertEquals(Boolean.TRUE, first.getAiAuditEnabled());
        assertEquals(Boolean.FALSE, first.getRetestPending());
    }

    @Test
    void systemScopeUsesTheGovernanceMapping() {
        lenient().when(governanceQueryRepository.findSystemsInScope(null, SYSTEM_ID))
                .thenReturn(Collections.singletonList(systemRow(SYSTEM_ID, "订单系统")));
        lenient().when(governanceQueryRepository.findProjectsInSystems(anyCollection()))
                .thenReturn(Arrays.asList(projectRow(PROJECT_1, SYSTEM_ID), projectRow(PROJECT_2, SYSTEM_ID)));
        stubGlobalPage(Arrays.asList(entity(1L, PROJECT_1, "open")));
        stubLightRows(light(1L, PROJECT_1, "open", null));

        FindingLedgerCrossProjectService.CrossProjectQuery query = query();
        query.setSystemId(SYSTEM_ID);
        Map<String, Object> body = service.listFindings(query);

        assertEquals(1L, body.get("total"));
    }

    /* ═══════════════════ 多值筛选与枚举校验 ═══════════════════ */

    @Test
    void multiValueStatusesAndSeveritiesReachTheQuery() {
        Captured captured = stubGlobalPage(Collections.<ProjectFinding>emptyList());
        stubLightRows();

        FindingLedgerCrossProjectService.CrossProjectQuery query = query();
        query.setProjectIds(Arrays.asList(PROJECT_1, PROJECT_2));
        query.setStatus("open");
        query.setStatuses("confirmed, risk_accepted");
        query.setSeverity("HIGH");
        query.setSeverities("moderate,高危");
        query.setOrderBy("lastSeen");
        service.listFindings(query);

        assertEquals(Long.valueOf(PROJECT_1), captured.projectIds.iterator().next());
        assertEquals(1, captured.statusesFlag);
        // status 单值与 statuses 多值合并去重
        assertEquals(Arrays.asList("open", "confirmed", "risk_accepted"), captured.statuses);
        assertEquals(1, captured.severitiesFlag);
        assertEquals(Arrays.asList("HIGH", "MEDIUM"), captured.severities,
                "别名归一（moderate→MEDIUM、高危→HIGH）后去重");
        assertEquals("plain", captured.method, "lastSeen 走 Pageable 排序");
    }

    @Test
    void illegalEnumValuesAreRejectedWith400() {
        stubLightRows();
        FindingLedgerCrossProjectService.CrossProjectQuery badStatus = query();
        badStatus.setStatuses("cancelled");
        assertThrows(FindingTriageService.FindingTriageException.class, () -> service.listFindings(badStatus));

        FindingLedgerCrossProjectService.CrossProjectQuery badSeverity = query();
        badSeverity.setSeverities("EXTREME");
        assertThrows(FindingTriageService.FindingTriageException.class, () -> service.listFindings(badSeverity));

        FindingLedgerCrossProjectService.CrossProjectQuery badNextStep = query();
        badNextStep.setNextStep("everything");
        assertThrows(FindingTriageService.FindingTriageException.class, () -> service.listFindings(badNextStep));
    }

    /* ═══════════════════ nextStep 过滤 ═══════════════════ */

    @Test
    void nextStepFilterUsesTheSameDerivationAcrossProjects() {
        // 项目 1：能通报（confirmed 未 synced → pending_notify）；项目 2：不能通报（confirmed → follow_up）
        lenient().when(vulnOpsApiClient.isConfigured()).thenReturn(true);
        stubMapping();
        stubLightRows(
                light(1L, PROJECT_1, "confirmed", null),
                light(2L, PROJECT_2, "confirmed", null));
        Captured captured = stubGlobalPage(Collections.singletonList(entity(1L, PROJECT_1, "confirmed")));

        FindingLedgerCrossProjectService.CrossProjectQuery query = query();
        query.setProjectIds(Arrays.asList(PROJECT_1, PROJECT_2));
        query.setNextStep("pending_notify");
        Map<String, Object> body = service.listFindings(query);

        assertEquals(1L, body.get("total"), "只有项目 1（能通报且未通报）落入待通报");
        assertEquals(1, captured.idsFlag);
        assertEquals(Collections.singletonList(1L), captured.ids);
    }

    /* ═══════════════════ 跨项目下一步计数 ═══════════════════ */

    @Test
    void nextStepCountsZeroFillTenGroupsAndOpenBySeverity() {
        lenient().when(vulnOpsApiClient.isConfigured()).thenReturn(false);
        stubLightRows(
                light(1L, PROJECT_1, "open", "HIGH", "存在漏洞！", null),      // AI 漏洞+PROVEN → priority_confirm
                light(2L, PROJECT_2, "fixed_candidate", "LOW", null, null)); // 未关闭 LOW → pending_reverify
        // 轻量行增强（快照事实）走真仓储时的行为，这里用 mock 等价：1 = PROVEN、2 = 无快照行
        Map<Long, FindingSnapshotFacts> facts = new HashMap<Long, FindingSnapshotFacts>();
        facts.put(1L, new FindingSnapshotFacts(1L, 1001L, "SQL_INJECTION", "PROVEN",
                Boolean.TRUE, 0.9, "added", 1, false));
        when(rowEnhancer.snapshotFacts(anyCollection())).thenReturn(facts);

        FindingLedgerCrossProjectService.CrossProjectQuery query = query();
        query.setProjectIds(Arrays.asList(PROJECT_1, PROJECT_2));
        Map<String, Object> body = service.nextStepCounts(query);

        Map<?, ?> groups = (Map<?, ?>) body.get("groups");
        assertEquals(NextStepResolver.ALL_STEPS, new java.util.ArrayList<Object>(groups.keySet()),
                "10 组键恒在、顺序固定");
        assertEquals(1, groups.get("priority_confirm"));
        assertEquals(1, groups.get("pending_reverify"));

        Map<?, ?> openBySeverity = (Map<?, ?>) body.get("openBySeverity");
        assertEquals(Arrays.asList("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"),
                new java.util.ArrayList<Object>(openBySeverity.keySet()));
        assertEquals(1, openBySeverity.get("HIGH"));
        assertEquals(1, openBySeverity.get("LOW"));
        assertEquals(0, openBySeverity.get("UNKNOWN"));
        assertEquals(2, body.get("scopeTotal"));
        assertEquals(0, body.get("overdue"));
    }

    /* ═══════════════════ 工具 ═══════════════════ */

    private void stubProjects() {
        Project p1 = new Project();
        p1.setId(PROJECT_1);
        p1.setName("项目一");
        p1.setSystemId(SYSTEM_ID);
        Project p2 = new Project();
        p2.setId(PROJECT_2);
        p2.setName("项目二");
        p2.setSystemId(SYSTEM_ID + 1); // 项目 2 属于另一个系统（没有 CONFIRMED 映射 → 不能通报）
        lenient().when(projectRepository.findAllById(anyCollection()))
                .thenAnswer(invocation -> {
                    Collection<Long> ids = invocation.getArgument(0);
                    return ids.contains(PROJECT_1) ? Arrays.asList(p1, p2) : java.util.Collections.singletonList(p2);
                });
        lenient().when(projectRepository.findAll()).thenReturn(Arrays.asList(p1, p2));
        lenient().when(systemRepository.findById(SYSTEM_ID)).thenReturn(java.util.Optional.of(system(SYSTEM_ID)));
        lenient().when(systemRepository.findAllById(anyCollection()))
                .thenReturn(java.util.Collections.singletonList(system(SYSTEM_ID)));
    }

    private static com.codeaudit.code_audit_backend.entity.System system(Long id) {
        com.codeaudit.code_audit_backend.entity.System system =
                new com.codeaudit.code_audit_backend.entity.System();
        system.setId(id);
        system.setSystemName("订单系统");
        return system;
    }

    private void stubMapping() {
        com.codeaudit.code_audit_backend.integration.vulnops.SystemMapping mapping =
                new com.codeaudit.code_audit_backend.integration.vulnops.SystemMapping();
        mapping.setSastSystemId(SYSTEM_ID);
        mapping.setStatus(com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingStatus
                .CONFIRMED.getCode());
        lenient().when(systemMappingRepository.findBySastSystemId(SYSTEM_ID))
                .thenReturn(java.util.Optional.of(mapping));
        lenient().when(systemMappingRepository.findAllById(anyCollection()))
                .thenReturn(java.util.Collections.singletonList(mapping));
    }

    private void stubLightRows(Object[]... rows) {
        lenient().when(projectFindingRepository.findLightRowsByProjectIdIn(anyCollection()))
                .thenReturn(Arrays.asList(rows));
    }

    private static Object[] light(Long id, Long projectId, String status, String syncStatus) {
        return light(id, projectId, status, "HIGH", null, syncStatus);
    }

    private static Object[] light(Long id, Long projectId, String status, String severity,
                                  String conclusion, String syncStatus) {
        // 列序同 findLightRowsByProjectIdIn（13 列，末列为 project.id）
        return new Object[]{id, status, null, conclusion, null, severity, "SQL 注入",
                "AVUL-SAST-" + id, null, null, null, syncStatus, projectId};
    }

    private static Object[] ledgerRow(Long findingId, String type, String proofStatus) {
        return new Object[]{findingId, 1000 + findingId, type, proofStatus, Boolean.TRUE, 0.9, "added", 500L};
    }

    private static ProjectFinding entity(Long id, Long projectId, String status) {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        Project project = new Project();
        project.setId(projectId);
        project.setName(projectId.equals(PROJECT_1) ? "项目一" : "项目二");
        project.setSystemId(SYSTEM_ID);
        finding.setProject(project);
        finding.setStatus(status);
        finding.setKind("sast");
        finding.setSeverity("HIGH");
        finding.setTitle("SQL 注入");
        return finding;
    }

    private static ProjectFindingDTO toDto(ProjectFinding finding) {
        ProjectFindingDTO dto = new ProjectFindingDTO();
        dto.setId(finding.getId());
        dto.setProjectId(finding.getProject() != null ? finding.getProject().getId() : null);
        dto.setStatus(finding.getStatus());
        dto.setKind(finding.getKind());
        dto.setSeverity(finding.getSeverity());
        dto.setTitle(finding.getTitle());
        return dto;
    }

    private static GovernanceQueryRepository.SystemRow systemRow(Long systemId, String systemName) {
        return new GovernanceQueryRepository.SystemRow() {
            @Override
            public Long getSystemId() {
                return systemId;
            }

            @Override
            public String getSystemName() {
                return systemName;
            }

            @Override
            public Long getBusinessLineId() {
                return null;
            }

            @Override
            public String getBusinessLineName() {
                return null;
            }
        };
    }

    private static GovernanceQueryRepository.ProjectRow projectRow(Long projectId, Long systemId) {
        return new GovernanceQueryRepository.ProjectRow() {
            @Override
            public Long getProjectId() {
                return projectId;
            }

            @Override
            public Long getSystemId() {
                return systemId;
            }
        };
    }

    private static FindingLedgerCrossProjectService.CrossProjectQuery query() {
        FindingLedgerCrossProjectService.CrossProjectQuery query =
                new FindingLedgerCrossProjectService.CrossProjectQuery();
        query.setPage(0);
        query.setSize(20);
        return query;
    }

    private Captured stubGlobalPage(List<ProjectFinding> content) {
        Captured captured = new Captured();
        when(projectFindingRepository.findByGlobalLedgerFilters(
                anyCollection(), any(), anyInt(), anyCollection(), anyInt(), anyCollection(),
                any(), anyInt(), any(), anyInt(), anyInt(), anyInt(), anyInt(), anyCollection(),
                any(org.springframework.data.domain.Pageable.class)))
                .thenAnswer(invocation -> {
                    captured.record("plain", invocation.getArguments());
                    return new PageImpl<ProjectFinding>(content);
                });
        when(projectFindingRepository.findByGlobalLedgerFiltersSeverityFirst(
                anyCollection(), any(), anyInt(), anyCollection(), anyInt(), anyCollection(),
                any(), anyInt(), any(), anyInt(), anyInt(), anyInt(), anyInt(), anyCollection(),
                any(org.springframework.data.domain.Pageable.class)))
                .thenAnswer(invocation -> {
                    captured.record("severity", invocation.getArguments());
                    return new PageImpl<ProjectFinding>(content);
                });
        when(projectFindingRepository.findByGlobalLedgerFiltersDueDateFirst(
                anyCollection(), any(), anyInt(), anyCollection(), anyInt(), anyCollection(),
                any(), anyInt(), any(), anyInt(), anyInt(), anyInt(), anyInt(), anyCollection(),
                any(org.springframework.data.domain.Pageable.class)))
                .thenAnswer(invocation -> {
                    captured.record("dueDate", invocation.getArguments());
                    return new PageImpl<ProjectFinding>(content);
                });
        return captured;
    }

    /** 记录仓储被调用的参数：列序同 findByGlobalLedgerFilters。 */
    private static final class Captured {
        private String method;
        private Collection<Long> projectIds;
        private int statusesFlag;
        private List<String> statuses;
        private int severitiesFlag;
        private List<String> severities;
        private int idsFlag;
        private Collection<Long> ids;

        @SuppressWarnings("unchecked")
        private void record(String method, Object[] args) {
            this.method = method;
            this.projectIds = (Collection<Long>) args[0];
            this.statusesFlag = (Integer) args[2];
            this.statuses = (List<String>) args[3];
            this.severitiesFlag = (Integer) args[4];
            this.severities = (List<String>) args[5];
            this.idsFlag = (Integer) args[12];
            this.ids = (Collection<Long>) args[13];
        }
    }
}
