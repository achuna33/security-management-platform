package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.FindingCommentRepository;
import com.codeaudit.code_audit_backend.repository.FindingTaskPresenceRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService.TaintPathStats;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 台账列表（结果体验重做）：范围口径（seenInTaskId 含历史任务回退）、增量参数到查询的映射、
 * 轻量行、服务端 nextStep 过滤、回查次数固定（无 N+1）。行增强用真 {@link FindingRowEnhancer}
 * （仓储 mock），「下一步」判定走真的 {@link NextStepResolver}。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class FindingLedgerQueryServiceListTest {

    private static final Long PROJECT_ID = 7L;
    private static final Long TASK_ID = 500L;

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
    private FindingQueryService findingQueryService;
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
    private com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts followUpFacts;

    private FindingLedgerQueryService service;

    @BeforeEach
    void setUp() {
        // toDto 用真实现：aiAuditedTaskId、复核码等实体透出字段要经由它
        findingQueryService = new FindingQueryService(projectFindingRepository, findingCommentRepository,
                findingActivityLogRepository, projectService, null);
        service = new FindingLedgerQueryService(projectFindingRepository, presenceRepository,
                vulnerabilityRepository, findingQueryService,
                new FindingRowEnhancer(vulnerabilityRepository, vulnerabilityService, userRepository,
                        auditTaskRepository, projectConfigService),
                projectService, projectConfigService, userRepository, new ObjectMapper(), followUpFacts);
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
    }

    /* ═══════════════════ 范围：seenInTaskId ═══════════════════ */

    @Test
    void seenInTaskId_usesPresenceRecordsFirst() {
        when(presenceRepository.findFindingIdsByTaskId(TASK_ID))
                .thenReturn(new HashSet<Long>(Arrays.asList(1L, 2L)));
        Captured captured = stubLedgerPage(Collections.singletonList(finding(1L, "open")));

        Map<String, Object> body = service.listFindings(list().seenInTaskId(TASK_ID).build());

        assertEquals(1, captured.seenMode);
        assertEquals(TASK_ID, captured.seenTaskId);
        assertEquals(1L, items(body).get(0).getId().longValue());
        assertEquals(1L, body.get("total"));
        // 有出现记录就不再回退查快照行
        verify(vulnerabilityRepository, never()).findFindingIdsByAuditTaskId(anyLong());
    }

    @Test
    void seenInTaskId_fallsBackToSnapshotRowsForTasksOlderThanPresenceRecords() {
        when(presenceRepository.findFindingIdsByTaskId(TASK_ID)).thenReturn(Collections.<Long>emptySet());
        when(vulnerabilityRepository.findFindingIdsByAuditTaskId(TASK_ID))
                .thenReturn(Collections.singletonList(2L));
        Captured captured = stubLedgerPage(Collections.singletonList(finding(2L, "open")));

        Map<String, Object> body = service.listFindings(list().seenInTaskId(TASK_ID).build());

        assertEquals(2, captured.seenMode);
        assertEquals(TASK_ID, captured.seenTaskId);
        assertEquals(2L, items(body).get(0).getId().longValue());
    }

    @Test
    void seenInTaskId_returnsAnEmptyPageWhenTheTaskHasNoFindingsAtAll() {
        when(presenceRepository.findFindingIdsByTaskId(999L)).thenReturn(Collections.<Long>emptySet());
        when(vulnerabilityRepository.findFindingIdsByAuditTaskId(999L)).thenReturn(Collections.<Long>emptyList());

        Map<String, Object> body = service.listFindings(list().seenInTaskId(999L).build());

        assertEquals(0L, body.get("total"));
        assertTrue(items(body).isEmpty());
        assertEquals(Boolean.TRUE, body.get("aiAuditEnabled"));
        verify(projectFindingRepository, never()).findByLedgerFilters(
                any(), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), anyInt(), any(), any(Pageable.class));
    }

    /* ═══════════════════ 参数映射 ═══════════════════ */

    @Test
    void listMapsEveryIncrementalFilterOntoTheQuery_andCapsSize() {
        Captured captured = stubLedgerPage(Collections.<ProjectFinding>emptyList());

        service.listFindings(list()
                .kind(" sast ").status("").page(-3).size(5000)
                .ids(Arrays.asList(3L, 3L, 5L)).aiConclusion("Vulnerable").assigneeUserId(9L)
                .overdue(Boolean.TRUE).keyword(" a%b ").orderBy("LASTSEEN")
                .build());

        assertEquals(PROJECT_ID, captured.projectId);
        assertEquals("sast", captured.kind);
        assertNull(captured.status, "空串等于不过滤");
        assertEquals(Long.valueOf(9L), captured.assigneeUserId);
        assertEquals(1, captured.overdueFlag);
        // LIKE 通配符被转义：用户搜 a%b 不会匹配任意字符串
        assertEquals("%a\\%b%", captured.keywordPattern);
        assertEquals(1, captured.aiVulnerableFlag);
        assertEquals(0, captured.aiNotVulnerableFlag);
        assertEquals(0, captured.aiUnauditedFlag);
        assertEquals(1, captured.idsFlag);
        assertEquals(Arrays.asList(3L, 5L), new ArrayList<Long>(captured.ids), "去重、去 null、保持顺序");
        assertEquals(0, captured.seenMode);
        assertEquals("plain", captured.method, "lastSeen 用 Pageable 携带排序");
        assertEquals(0, captured.pageable.getPageNumber(), "负页码归零；显式 ids 忽略分页语义");
        assertEquals(500, captured.pageable.getPageSize(), "size 上限 500");
        assertEquals(Sort.by(Sort.Direction.DESC, "lastSeenAt"), captured.pageable.getSort());
    }

    @Test
    void eachAiConclusionValueAndOverdueFalseMapsToItsOwnPredicate() {
        Captured captured = stubLedgerPage(Collections.<ProjectFinding>emptyList());

        service.listFindings(list().aiConclusion("not_vulnerable").overdue(Boolean.FALSE).build());
        assertEquals(0, captured.aiVulnerableFlag);
        assertEquals(1, captured.aiNotVulnerableFlag);
        assertEquals(0, captured.aiUnauditedFlag);
        assertEquals(0, captured.overdueFlag);
        assertNull(captured.keywordPattern);

        service.listFindings(list().aiConclusion("unaudited").keyword("   ").build());
        assertEquals(0, captured.aiNotVulnerableFlag);
        assertEquals(1, captured.aiUnauditedFlag);
        assertNull(captured.keywordPattern, "空白关键字等于不过滤");
    }

    @Test
    void orderBySelectsTheMatchingOrderedQuery() {
        Captured captured = stubLedgerPage(Collections.<ProjectFinding>emptyList());

        service.listFindings(list().orderBy("severity").build());
        assertEquals("severity", captured.method);
        assertFalse(captured.pageable.getSort().isSorted(), "严重程度排序写死在查询里");

        service.listFindings(list().orderBy("dueDate").build());
        assertEquals("dueDate", captured.method);

        service.listFindings(list().orderBy("firstSeen").build());
        assertEquals("plain", captured.method);
        assertEquals(Sort.by(Sort.Direction.DESC, "firstSeenAt"), captured.pageable.getSort());

        service.listFindings(list().build());
        assertEquals("plain", captured.method, "缺省排序保持 lastSeenAt DESC");
        assertEquals(Sort.by(Sort.Direction.DESC, "lastSeenAt"), captured.pageable.getSort());
    }

    @Test
    void unsupportedOptionValuesAreRejectedInsteadOfSilentlyIgnored() {
        assertBad(() -> service.listFindings(list().view("lite").build()));
        assertBad(() -> service.listFindings(list().aiConclusion("exempt").build()));
        assertBad(() -> service.listFindings(list().orderBy("severity DESC").build()));
        assertBad(() -> service.listFindings(list().nextStep("everything").build()));
        assertBad(() -> service.listFindings(list().projectId(null).build()));

        List<Long> ids = new ArrayList<Long>();
        for (long id = 1; id <= FindingLedgerQueryService.MAX_EXPLICIT_IDS + 1; id++) {
            ids.add(id);
        }
        assertBad(() -> service.listFindings(list().ids(ids).build()));
        verify(projectFindingRepository, never()).findByLedgerFilters(
                any(), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), anyInt(), any(), any(Pageable.class));
    }

    /* ═══════════════════ 轻量行 ═══════════════════ */

    @Test
    void lightViewDropsAiAuditResultAndKeepsEveryOtherField() {
        ProjectFinding finding = finding(1L, "open");
        finding.setAiAuditResult("{\"is_vulnerable\":true,\"pathResults\":[{\"auditTaskId\":488},{\"auditTaskId\":500}]}");
        finding.setAiAuditConclusion("存在漏洞！");
        finding.setAssigneeUserId(9L);
        stubLedgerPage(Collections.singletonList(finding));
        stubLedgerRows(row(1L, 11L, "SQL_INJECTION", "PROVEN", true, 0.92, "added", TASK_ID));
        stubTaintStats(11L, 5, 3, "WEB");
        when(userRepository.findAllById(anyCollection())).thenReturn(Collections.singletonList(user(9L, "bob")));

        Map<String, Object> body = service.listFindings(list().view("light").build());
        ProjectFindingDTO light = items(body).get(0);

        assertNull(light.getAiAuditResult(), "light 行不带 AI 审计全文");
        assertEquals("存在漏洞！", light.getAiAuditConclusion());
        assertEquals("SQL 注入", light.getTitle());
        assertEquals("open", light.getStatus());
        // 轻量行增强字段
        assertEquals(Long.valueOf(11L), light.getSnapshotId());
        assertEquals("SQL_INJECTION", light.getVulnType());
        assertEquals("PROVEN", light.getEngineVerdict());
        assertEquals(Double.valueOf(0.92), light.getConfidenceScore());
        assertEquals("added", light.getDiffStatus());
        assertEquals(Integer.valueOf(1), light.getChainCount());
        assertEquals(Integer.valueOf(5), light.getPathTotal());
        assertEquals(Integer.valueOf(3), light.getPathCompleted());
        assertEquals("WEB", light.getInputSourceMark());
        assertEquals("bob", light.getAssigneeName());
        assertEquals(Long.valueOf(500L), light.getAiAuditedTaskId(),
                "AI 结论所基于的任务 = pathResults[].auditTaskId 的最大值（解析已加载的全文，不多一次查询）");
        assertEquals(Boolean.FALSE, light.getRequiresLlmScreening());
        assertEquals(Boolean.TRUE, body.get("aiAuditEnabled"));
    }

    @Test
    void fullViewKeepsAiAuditResult() {
        ProjectFinding finding = finding(2L, "open");
        finding.setAiAuditResult("{\"is_vulnerable\":false}");
        stubLedgerPage(Collections.singletonList(finding));

        ProjectFindingDTO full = items(service.listFindings(list().build())).get(0);

        assertEquals("{\"is_vulnerable\":false}", full.getAiAuditResult());
    }

    @Test
    void aiAuditEnabledFollowsTheProjectSwitch_nullCountsAsEnabled() {
        stubLedgerPage(Collections.<ProjectFinding>emptyList());
        assertEquals(Boolean.TRUE, service.listFindings(list().build()).get("aiAuditEnabled"));

        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setAiAuditEnabled(Boolean.FALSE);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        assertEquals(Boolean.FALSE, service.listFindings(list().build()).get("aiAuditEnabled"));
    }

    @Test
    void enrichmentQueriesStayConstant_noMatterHowManyRows() {
        List<ProjectFinding> findings = new ArrayList<ProjectFinding>();
        List<Object[]> ledgerRows = new ArrayList<Object[]>();
        for (long id = 1; id <= 120; id++) {
            findings.add(finding(id, "open"));
            findings.get(findings.size() - 1).setAssigneeUserId(9L);
            ledgerRows.add(row(id, 1000 + id, "SQL_INJECTION", "PROVEN", true, 0.9, "added", TASK_ID));
        }
        stubLedgerPage(findings);
        stubLedgerRows(ledgerRows.toArray(new Object[0][]));
        when(userRepository.findAllById(anyCollection())).thenReturn(Collections.singletonList(user(9L, "bob")));

        service.listFindings(list().size(500).build());

        // 120 行只回查：快照行投影 1 次、甄别投影 1 次、路径统计 1 次、用户名 1 次
        verify(vulnerabilityRepository, times(1)).findLedgerRowsByFindingIds(any());
        verify(vulnerabilityRepository, times(1)).findScreeningRowsByFindingIds(any());
        verify(vulnerabilityService, times(1)).resolveTaintPathStats(any());
        verify(userRepository, times(1)).findAllById(anyCollection());
    }

    /* ═══════════════════ 服务端 nextStep 过滤 ═══════════════════ */

    @Test
    void nextStepFilterKeepsOnlyFindingsOfThatStep() {
        stubLedgerRows(
                row(1L, 11L, "SQL_INJECTION", "PROVEN", true, 0.9, "added", TASK_ID),
                row(2L, 12L, "SQL_INJECTION", "SANITIZED", false, 0.2, "unchanged", TASK_ID),
                row(3L, 13L, "SQL_INJECTION", "PROVEN", true, 0.9, "unchanged", TASK_ID));
        stubLightRows(
                light(1L, "open", null, "存在漏洞！", null, "HIGH"),
                light(2L, "open", null, "不是漏洞！", null, "HIGH"),
                light(3L, "confirmed", null, "存在漏洞！", null, "HIGH"));
        Captured captured = stubLedgerPage(Collections.singletonList(finding(1L, "open")));

        Map<String, Object> body = service.listFindings(list().nextStep("priority_confirm").build());

        assertEquals(1, captured.idsFlag);
        assertEquals(Collections.singletonList(1L), new ArrayList<Long>(captured.ids));
        assertEquals(1, items(body).size());
    }

    @Test
    void nextStepFilterCombinedWithExplicitIdsIntersects() {
        stubLedgerRows(
                row(1L, 11L, "SQL_INJECTION", "PROVEN", true, 0.9, "added", TASK_ID),
                row(2L, 12L, "SQL_INJECTION", "SANITIZED", false, 0.2, "unchanged", TASK_ID));
        stubLightRows(
                light(1L, "open", null, "存在漏洞！", null, "HIGH"),
                light(2L, "open", null, "不是漏洞！", null, "HIGH"));
        stubLedgerPage(Collections.<ProjectFinding>emptyList());

        Map<String, Object> body = service.listFindings(list().nextStep("priority_confirm")
                .ids(Arrays.asList(1L, 2L)).build());

        assertEquals(0L, body.get("total"), "2 是疑似误报，不在「优先确认」里");
        verify(projectFindingRepository).findByLedgerFilters(
                eq(PROJECT_ID), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), eq(1), eq(Collections.singletonList(1L)), any(Pageable.class));
    }

    @Test
    void nextStepFilterWithNoMatchSkipsThePageQuery() {
        stubLightRows(light(9L, "confirmed", null, "存在漏洞！", null, "HIGH"));

        Map<String, Object> body = service.listFindings(list().nextStep("pending_ai").build());

        assertEquals(0L, body.get("total"));
        verify(projectFindingRepository, never()).findByLedgerFilters(
                any(), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), anyInt(), any(), any(Pageable.class));
    }

    @Test
    void veryLargeStepSetsAreQueriedInChunksAndMergedInOrder() {
        // 超过 IN_CLAUSE_LIMIT 的 id 集：分片查询后在内存按同一排序规则归并，再切页
        FindingLedgerQueryService spy = org.mockito.Mockito.spy(service);
        List<Long> matched = new ArrayList<Long>();
        for (long id = 1; id <= FindingLedgerQueryService.IN_CLAUSE_LIMIT + 3; id++) {
            matched.add(id);
        }
        ProjectFinding late = finding(1L, "open");
        late.setLastSeenAt(java.time.LocalDateTime.of(2026, 1, 1, 0, 0));
        ProjectFinding recent = finding(10003L, "open");
        recent.setLastSeenAt(java.time.LocalDateTime.of(2026, 12, 1, 0, 0));
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        when(projectFindingRepository.findByLedgerFilters(
                any(), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), anyInt(), any(), any(Pageable.class)))
                .thenAnswer(invocation -> calls.getAndIncrement() == 0
                        ? new PageImpl<ProjectFinding>(Arrays.asList(late, recent))
                        : new PageImpl<ProjectFinding>(Collections.<ProjectFinding>emptyList()));
        org.mockito.Mockito.doReturn(new java.util.LinkedHashSet<Long>(matched))
                .when(spy).findingIdsByStep(eq(PROJECT_ID), eq("priority_confirm"), eq(true));

        Map<String, Object> body = spy.listFindings(list().nextStep("priority_confirm").build());

        // 两片：10000 + 3；归并后最近出现的排在前面
        verify(projectFindingRepository, times(2)).findByLedgerFilters(
                any(), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), eq(1), any(), any(Pageable.class));
        assertEquals(2L, body.get("total"));
        assertEquals(recent.getId(), items(body).get(0).getId());
    }

    /* ═══════════════════ 工具 ═══════════════════ */

    private static FindingListQuery.FindingListQueryBuilder list() {
        return FindingListQuery.builder().projectId(PROJECT_ID);
    }

    private static void assertBad(org.junit.jupiter.api.function.Executable executable) {
        FindingTriageService.FindingTriageException ex = assertThrows(
                FindingTriageService.FindingTriageException.class, executable);
        assertEquals(400, ex.getStatus());
    }

    @SuppressWarnings("unchecked")
    private static List<ProjectFindingDTO> items(Map<String, Object> body) {
        return (List<ProjectFindingDTO>) body.get("items");
    }

    private static ProjectFinding finding(Long id, String status) {
        Project project = new Project();
        project.setId(PROJECT_ID);
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setProject(project);
        finding.setStatus(status);
        finding.setTitle("SQL 注入");
        return finding;
    }

    private static User user(Long id, String username) {
        User user = new User();
        user.setId(id);
        user.setUsername(username);
        return user;
    }

    private static Object[] row(Long findingId, Long id, String type, String proofStatus, Boolean hit,
                                Double confidence, String diffStatus, Long auditTaskId) {
        return new Object[]{findingId, id, type, proofStatus, hit, confidence, diffStatus, auditTaskId};
    }

    /** 轻量投影行（列序同 ProjectFindingRepository#findLightRowsByProjectId）。 */
    private static Object[] light(Long id, String status, String resolutionType, String conclusion,
                                  String reason, String severity) {
        // 列序同 ProjectFindingRepository#findLightRowsByProjectId（TODO-240 起末列为通报状态）
        return new Object[]{id, status, resolutionType, conclusion, reason, severity, "SQL 注入",
                "AVUL-SAST-" + id, null, null, null, null};
    }

    private void stubLedgerRows(Object[]... rows) {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(rows));
    }

    private void stubLightRows(Object[]... rows) {
        when(projectFindingRepository.findLightRowsByProjectId(PROJECT_ID)).thenReturn(Arrays.asList(rows));
    }

    private void stubTaintStats(Long snapshotId, Integer total, Integer completed, String mark) {
        Map<Long, TaintPathStats> stats = new HashMap<Long, TaintPathStats>();
        stats.put(snapshotId, new TaintPathStats(total, completed, null, mark));
        when(vulnerabilityService.resolveTaintPathStats(any())).thenReturn(stats);
    }

    private Captured stubLedgerPage(List<ProjectFinding> content) {
        Captured captured = new Captured();
        when(projectFindingRepository.findByLedgerFilters(
                any(), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), anyInt(), any(), any(Pageable.class)))
                .thenAnswer(invocation -> {
                    captured.record("plain", invocation.getArguments());
                    return new PageImpl<ProjectFinding>(content);
                });
        when(projectFindingRepository.findByLedgerFiltersSeverityFirst(
                any(), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), anyInt(), any(), any(Pageable.class)))
                .thenAnswer(invocation -> {
                    captured.record("severity", invocation.getArguments());
                    return new PageImpl<ProjectFinding>(content);
                });
        when(projectFindingRepository.findByLedgerFiltersDueDateFirst(
                any(), any(), any(), any(), any(), anyInt(), any(), anyInt(), anyInt(), anyInt(),
                anyInt(), any(), anyInt(), any(), any(Pageable.class)))
                .thenAnswer(invocation -> {
                    captured.record("dueDate", invocation.getArguments());
                    return new PageImpl<ProjectFinding>(content);
                });
        return captured;
    }

    /** 记录仓储被调用的参数：列序同 ProjectFindingRepository#findByLedgerFilters。 */
    private static final class Captured {
        private String method;
        private Long projectId;
        private String kind;
        private String status;
        private Long assigneeUserId;
        private int overdueFlag;
        private String keywordPattern;
        private int aiVulnerableFlag;
        private int aiNotVulnerableFlag;
        private int aiUnauditedFlag;
        private int seenMode;
        private Long seenTaskId;
        private int idsFlag;
        private Collection<Long> ids;
        private Pageable pageable;

        @SuppressWarnings("unchecked")
        private void record(String method, Object[] args) {
            this.method = method;
            this.projectId = (Long) args[0];
            this.kind = (String) args[1];
            this.status = (String) args[2];
            this.assigneeUserId = (Long) args[4];
            this.overdueFlag = (Integer) args[5];
            this.keywordPattern = (String) args[6];
            this.aiVulnerableFlag = (Integer) args[7];
            this.aiNotVulnerableFlag = (Integer) args[8];
            this.aiUnauditedFlag = (Integer) args[9];
            this.seenMode = (Integer) args[10];
            this.seenTaskId = (Long) args[11];
            this.idsFlag = (Integer) args[12];
            this.ids = (Collection<Long>) args[13];
            this.pageable = (Pageable) args[14];
        }
    }
}
