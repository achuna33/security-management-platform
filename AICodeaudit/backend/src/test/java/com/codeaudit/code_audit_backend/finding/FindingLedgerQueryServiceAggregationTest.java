package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.AssignableUserDTO;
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
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * 台账聚合（结果体验重做）：下一步计数（task 范围 = 本次扫描检出 ∪ 待复核）、修复点聚类、
 * 待复核轻量列表、可指派用户。「下一步」判定走真的 {@link NextStepResolver}。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class FindingLedgerQueryServiceAggregationTest {

    private static final Long PROJECT_ID = 7L;
    private static final Long TASK_ID = 500L;
    private static final String PENDING = FindingResolutionTypes.PENDING_CODE_FIXED;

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
    private com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts followUpFacts;

    private FindingLedgerQueryService service;

    @BeforeEach
    void setUp() {
        service = new FindingLedgerQueryService(projectFindingRepository, presenceRepository,
                vulnerabilityRepository,
                new FindingQueryService(projectFindingRepository, findingCommentRepository,
                        findingActivityLogRepository, projectService, null),
                new FindingRowEnhancer(vulnerabilityRepository, vulnerabilityService, userRepository,
                        auditTaskRepository, projectConfigService),
                projectService, projectConfigService, userRepository, new ObjectMapper(), followUpFacts);
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
    }

    /* ═══════════════════ 下一步计数 ═══════════════════ */

    @Test
    void nextStepCounts_taskScopeIsDetectedUnionPendingReverify() {
        // 本次扫描检出 = {1, 5, 7}；项目内待复核 = {2, 4}（都不在本次检出里，也要计入任务范围）
        stubLightRows(
                row(1L).conclusion("存在漏洞！").severity("HIGH").dueDaysAgo(1),
                row(2L).status("fixed_candidate").resolution(PENDING).severity("CRITICAL").dueDaysAgo(1),
                row(3L).conclusion("不是漏洞！").severity("HIGH"),
                row(4L).status("fixed_candidate").resolution(PENDING).severity("LOW"),
                row(5L).severity("LOW"),
                row(6L).conclusion("需要人工复核").reason("PATH_AUDIT_FAILED[STREAM_ERROR]").severity("LOW"),
                row(7L).status("confirmed").conclusion("不是漏洞！").severity("HIGH").dueDaysAgo(1));
        stubLedgerRows(
                ledger(1L, "SQL_INJECTION", "PROVEN"),
                ledger(3L, "SQL_INJECTION", "SANITIZED"),
                ledger(5L, "WEAK_CRYPTO", "PROVEN"),
                ledger(6L, "WEAK_CRYPTO", "PROVEN"),
                ledger(7L, "SQL_INJECTION", "PROVEN"));
        when(presenceRepository.findFindingIdsByTaskId(TASK_ID))
                .thenReturn(new HashSet<Long>(Arrays.asList(1L, 5L, 7L)));

        Map<String, Object> body = service.nextStepCounts(PROJECT_ID, TASK_ID, "task");

        assertEquals(PROJECT_ID, body.get("projectId"));
        assertEquals(TASK_ID, body.get("taskId"));
        assertEquals(Boolean.TRUE, body.get("aiAuditEnabled"));
        assertEquals(5, body.get("scopeTotal"));

        Map<?, ?> groups = (Map<?, ?>) body.get("groups");
        assertEquals(1, groups.get("priority_confirm"));
        assertEquals(2, groups.get("pending_reverify"));
        assertEquals(1, groups.get("pending_ai"));
        // 已确认：测试里没有通报适用标记，落到「通报后待跟进」而不是「已结案」
        assertEquals(1, groups.get("follow_up"));
        assertEquals(0, groups.get("disposed"));
        assertEquals(0, groups.get("pending_notify"));
        assertEquals(0, groups.get("pending_retest"));
        assertEquals(0, groups.get("suspected_fp"));
        assertEquals(0, groups.get("divergent"));
        assertEquals(0, groups.get("needs_human"));
        // 10 个分组键恒在（值为 0 也不省略），顺序固定
        assertEquals(NextStepResolver.ALL_STEPS, new ArrayList<Object>(groups.keySet()));

        // 逾期只算待处理与已确认：待复核的 2 虽然截止日已过也不算
        assertEquals(2, body.get("overdue"));

        Map<?, ?> severityCounts = (Map<?, ?>) body.get("severityCounts");
        assertEquals(1, severityCounts.get("CRITICAL"));
        assertEquals(2, severityCounts.get("HIGH"));
        assertEquals(0, severityCounts.get("MEDIUM"));
        assertEquals(2, severityCounts.get("LOW"));

        Map<?, ?> matrix = (Map<?, ?>) body.get("matrix");
        assertEquals(1, matrix.get("vulnerable|PROVEN"));
        assertEquals(1, matrix.get("not_vulnerable|PROVEN"));
        assertEquals(1, matrix.get("unaudited|PROVEN"));
        // 没有快照行的待复核台账：引擎没有给出判定，不冒充候选
        assertEquals(2, matrix.get("unaudited|NONE"));
        assertNull(matrix.get("unaudited|CANDIDATE"));

        Map<?, ?> reasons = (Map<?, ?>) body.get("reasonBuckets");
        assertEquals(NextStepResolver.ALL_REASONS, new ArrayList<Object>(reasons.keySet()));
        assertEquals(0, reasons.get("evidence"));
        assertNull(reasons.get("none"), "没有不按复核原因细分的条目时不出现 none");
    }

    @Test
    void nextStepCounts_allScopeSplitsNeedsHumanByReviewReason() {
        stubLightRows(
                row(1L).conclusion("需要人工复核").reason("FINDING_EVIDENCE_MISSING"),
                row(2L).conclusion("需要人工复核").reason("MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_UNRESOLVED[x]"),
                row(3L).conclusion("需要人工复核"),
                row(4L).conclusion("无法识别的结论文本").reason("CONCLUSION_UNPARSEABLE"),
                row(5L).conclusion("需要人工复核").reason("PATH_AUDIT_SKIPPED[NON_EXEMPT]"),
                row(6L).conclusion("不是漏洞！"),
                row(7L).conclusion("不是漏洞！"));
        stubLedgerRows(
                ledger(1L, "SQL_INJECTION", "PROVEN"),
                ledger(2L, "SQL_INJECTION", "CANDIDATE"),
                ledger(3L, "SQL_INJECTION", "PROVEN"),
                ledger(4L, "SQL_INJECTION", "PROVEN"),
                ledger(5L, "SQL_INJECTION", "PROVEN"),
                ledger(6L, "SQL_INJECTION", "SANITIZED"),
                ledger(7L, "SQL_INJECTION", "PROVEN"));

        Map<String, Object> body = service.nextStepCounts(PROJECT_ID, null, "all");

        assertEquals(7, body.get("scopeTotal"));
        Map<?, ?> groups = (Map<?, ?>) body.get("groups");
        assertEquals(5, groups.get("needs_human"));
        assertEquals(1, groups.get("suspected_fp"));
        assertEquals(1, groups.get("divergent"), "AI 说不是漏洞而引擎已证明：有分歧");
        Map<?, ?> reasons = (Map<?, ?>) body.get("reasonBuckets");
        assertEquals(1, reasons.get("evidence"));
        assertEquals(1, reasons.get("supply"));
        assertEquals(1, reasons.get("uncertain"));
        assertEquals(1, reasons.get("parse"));
        assertEquals(1, reasons.get("infra"));
        assertEquals(0, body.get("overdue"));
    }

    @Test
    void nextStepCounts_defaultScopeFollowsTaskIdPresence() {
        stubLightRows(
                row(6L).conclusion("不是漏洞！"),
                row(7L).conclusion("存在漏洞！"));
        stubLedgerRows(
                ledger(6L, "SQL_INJECTION", "SANITIZED"),
                ledger(7L, "SQL_INJECTION", "PROVEN"));
        when(presenceRepository.findFindingIdsByTaskId(TASK_ID))
                .thenReturn(new HashSet<Long>(Arrays.asList(6L)));

        // scope 缺省：给了 taskId 按 task（检出 ∪ 待复核）；没给按 all
        Map<String, Object> byDefault = service.nextStepCounts(PROJECT_ID, TASK_ID, null);
        assertEquals(1, byDefault.get("scopeTotal"));
        assertEquals(1, ((Map<?, ?>) byDefault.get("groups")).get("suspected_fp"));
        assertEquals(2, service.nextStepCounts(PROJECT_ID, null, null).get("scopeTotal"));
        // scope=task 但没给 taskId：没有「本次扫描」可言，按 all
        assertEquals(2, service.nextStepCounts(PROJECT_ID, null, "task").get("scopeTotal"));
    }

    @Test
    void nextStepCounts_whenProjectAiAuditIsOff_unauditedNeedsScreeningGoesToNeedsHuman() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setAiAuditEnabled(Boolean.FALSE);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        stubLightRows(row(1L), row(2L));
        stubLedgerRows(
                ledger(1L, "SQL_INJECTION", "PROVEN"),
                ledger(2L, "IDOR", "CANDIDATE"));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any())).thenReturn(Collections.singletonList(
                new Object[]{2L, "IDOR — 越权访问漏洞", "SAST"}));

        Map<String, Object> body = service.nextStepCounts(PROJECT_ID, null, "all");

        Map<?, ?> groups = (Map<?, ?>) body.get("groups");
        assertEquals(Boolean.FALSE, body.get("aiAuditEnabled"));
        assertEquals(0, groups.get("pending_ai"), "项目没开 AI 审计就没有「待 AI 审计」这一组");
        assertEquals(1, groups.get("priority_confirm"), "未审计但引擎已证明：优先确认（附注未经 AI 审计）");
        assertEquals(1, groups.get("needs_human"), "需 AI 鉴别而项目关了 AI：需人工判断");
        Map<?, ?> reasons = (Map<?, ?>) body.get("reasonBuckets");
        assertEquals(0, reasons.get("evidence"));
        assertEquals(1, reasons.get("none"), "不按复核原因细分的记在 none 下，有才出现");
    }

    @Test
    void nextStepCounts_fallsBackToSnapshotRowsForHistoricalTasks_andRejectsUnknownScope() {
        stubLightRows(row(1L).conclusion("存在漏洞！"), row(2L).conclusion("存在漏洞！"));
        stubLedgerRows(ledger(2L, "SQL_INJECTION", "PROVEN"));
        when(presenceRepository.findFindingIdsByTaskId(TASK_ID)).thenReturn(Collections.<Long>emptySet());
        when(vulnerabilityRepository.findFindingIdsByAuditTaskId(TASK_ID))
                .thenReturn(Collections.singletonList(2L));

        Map<String, Object> body = service.nextStepCounts(PROJECT_ID, TASK_ID, "TASK");

        assertEquals(1, body.get("scopeTotal"), "历史任务：回退到任务快照行关联的台账");
        FindingTriageService.FindingTriageException ex = assertThrows(
                FindingTriageService.FindingTriageException.class,
                () -> service.nextStepCounts(PROJECT_ID, TASK_ID, "project"));
        assertEquals(400, ex.getStatus());
    }

    /* ═══════════════════ 修复点聚类 ═══════════════════ */

    @Test
    void fixClusters_groupByRuleAndFile_andSortByCountDescending() {
        stubLightRows(
                row(1L).severity("HIGH").file("src/A.java"),
                row(2L).severity("HIGH").file("src/A.java"),
                row(3L).severity("CRITICAL").file("src/A.java"),
                row(4L).severity("LOW").file("src/B.java"),
                // 没有类型码也没有标题：规则记 unknown；没有落点文件：文件键记 no-file
                row(5L).severity("LOW").title(""),
                row(6L).severity("MEDIUM").file("src/A.java"));
        // 5 没有快照行（vulnType 取不到）；2 是另一种类型码
        stubLedgerRows(
                ledger(1L, "SQL_INJECTION", "PROVEN"),
                ledger(2L, "XSS", "PROVEN"),
                ledger(3L, "SQL_INJECTION", "PROVEN"),
                ledger(4L, "SQL_INJECTION", "PROVEN"),
                ledger(6L, "SQL_INJECTION", "PROVEN"));

        List<Map<String, Object>> clusters = service.fixClusters(PROJECT_ID, null, "all");

        assertEquals(4, clusters.size());
        Map<String, Object> first = clusters.get(0);
        assertEquals("SQL_INJECTION|src/A.java", first.get("key"));
        assertEquals("SQL_INJECTION", first.get("rule"));
        assertEquals("src/A.java", first.get("file"));
        assertEquals(3, first.get("count"));
        assertEquals("CRITICAL", first.get("severity"), "组内最高严重程度");
        assertEquals(Arrays.asList(1L, 3L, 6L), first.get("findingIds"));
        assertEquals(1L, first.get("sampleFindingId"));
        // 条数相同的组按键名升序，保证每次返回顺序稳定
        assertEquals("SQL_INJECTION|src/B.java", clusters.get(1).get("key"));
        assertEquals("LOW", clusters.get(1).get("severity"));
        assertEquals("XSS|src/A.java", clusters.get(2).get("key"));
        assertEquals("unknown|no-file", clusters.get(3).get("key"));
        assertEquals("", clusters.get(3).get("file"), "file 字段保持原始落点（空），只有 key 里用 no-file");
    }

    @Test
    void fixClusters_ruleFallsBackToTheTitleExactlyLikeTheFrontend() {
        // 前端 ruleOfTitle：取第一个「:L」之前的类名，再去掉第一个「.」之后的部分
        assertEquals("OrderController",
                FindingLedgerQueryService.ruleOfTitle("OrderController.query:L12.SQL注入"));
        assertEquals("OrderController",
                FindingLedgerQueryService.ruleOfTitle("OrderController.query:L12"));
        assertEquals("标题没有行号标记", FindingLedgerQueryService.ruleOfTitle("标题没有行号标记"));
        assertEquals("", FindingLedgerQueryService.ruleOfTitle("   "));
        assertEquals("unknown", FindingLedgerQueryService.clusterRule(null, ""));
        assertEquals("SQL_INJECTION", FindingLedgerQueryService.clusterRule(" SQL_INJECTION ", "ignored"));
        assertEquals("XSS", FindingLedgerQueryService.clusterRule(null, "XSS.findAll:L7"));

        stubLightRows(row(1L).title("OrderController.query:L12.SQL注入").file("src/C.java"));
        List<Map<String, Object>> clusters = service.fixClusters(PROJECT_ID, null, "all");
        assertEquals("OrderController|src/C.java", clusters.get(0).get("key"));
    }

    @Test
    void fixClusters_taskScopeAndFindingIdsCap() {
        List<Object[]> rows = new ArrayList<Object[]>();
        List<Object[]> ledgerRows = new ArrayList<Object[]>();
        for (long id = 1; id <= 60; id++) {
            rows.add(row(id).conclusion("存在漏洞！").file("src/A.java").columns());
            ledgerRows.add(ledger(id, "SQL_INJECTION", "PROVEN"));
        }
        rows.add(row(61L).conclusion("存在漏洞！").file("src/Z.java").columns());
        ledgerRows.add(ledger(61L, "SQL_INJECTION", "PROVEN"));
        // 62 是待复核、本次扫描没有报出：没有快照行，规则只能从标题退回
        rows.add(row(62L).status("fixed_candidate").resolution(PENDING)
                .title("OrderController.query:L12.SQL注入").file("src/Z.java").columns());
        stubLightColumns(rows);
        stubLedgerRows(ledgerRows.toArray(new Object[0][]));
        when(presenceRepository.findFindingIdsByTaskId(TASK_ID)).thenReturn(new HashSet<Long>(Arrays.asList(61L)));

        List<Map<String, Object>> task = service.fixClusters(PROJECT_ID, TASK_ID, "task");
        // 任务范围 = 检出 {61} ∪ 待复核 {62}；条数相同的组按键名升序
        assertEquals(2, task.size());
        assertEquals("OrderController|src/Z.java", task.get(0).get("key"));
        assertEquals(Arrays.asList(62L), task.get(0).get("findingIds"));
        assertEquals("SQL_INJECTION|src/Z.java", task.get(1).get("key"));
        assertEquals(Arrays.asList(61L), task.get(1).get("findingIds"));

        List<Map<String, Object>> all = service.fixClusters(PROJECT_ID, null, null);
        assertEquals(3, all.size());
        Map<String, Object> big = all.get(0);
        assertEquals("SQL_INJECTION|src/A.java", big.get("key"));
        assertEquals(60, big.get("count"));
        assertEquals(50, ((List<?>) big.get("findingIds")).size(), "findingIds 最多 50 个，count 仍是真实条数");
    }

    /* ═══════════════════ 待复核列表 ═══════════════════ */

    @Test
    void pendingAutoClose_lightIsSortedBySeverityThenLastAbsentAndDropsAiAuditResult() {
        ProjectFinding low = pending(3L, "LOW", LocalDateTime.of(2026, 11, 20, 0, 0));
        ProjectFinding high = pending(1L, "HIGH", null);
        ProjectFinding criticalOlder = pending(2L, "CRITICAL", LocalDateTime.of(2026, 11, 1, 0, 0));
        ProjectFinding criticalNewer = pending(4L, "CRITICAL", LocalDateTime.of(2026, 11, 25, 0, 0));
        when(projectFindingRepository.findByProject_IdAndResolutionType(PROJECT_ID, PENDING))
                .thenReturn(Arrays.asList(low, high, criticalOlder, criticalNewer));
        stubLedgerRows(ledger(2L, "SQL_INJECTION", "PROVEN"));

        List<ProjectFindingDTO> rows = service.listPendingAutoClose(PROJECT_ID, "light");

        // 严重程度 CRITICAL→LOW 升序；同级按最近缺席时间降序，没有缺席时间的排后面
        assertEquals(Arrays.asList(4L, 2L, 1L, 3L), ids(rows));
        for (ProjectFindingDTO row : rows) {
            assertNull(row.getAiAuditResult());
            assertEquals("fixed_candidate", row.getStatus());
        }
        assertEquals(Long.valueOf(1002L), rows.get(1).getSnapshotId(), "轻量行增强字段同样补齐");
        assertNull(rows.get(0).getSnapshotId());

        assertEquals(400, assertThrows(FindingTriageService.FindingTriageException.class,
                () -> service.listPendingAutoClose(PROJECT_ID, "lite")).getStatus());
    }

    @Test
    void pendingAutoClose_withoutViewKeepsTheExistingBehavior() {
        when(projectFindingRepository.findByProject_IdAndResolutionType(PROJECT_ID, PENDING))
                .thenReturn(Arrays.asList(pending(1L, "HIGH", null), pending(2L, "CRITICAL", null)));

        List<ProjectFindingDTO> rows = service.listPendingAutoClose(PROJECT_ID, null);

        // 完整行照常带 AI 审计全文，顺序保持数据库返回顺序（既有消费方不受影响）
        assertEquals(Arrays.asList(1L, 2L), ids(rows));
        assertEquals("{\"is_vulnerable\":true}", rows.get(0).getAiAuditResult());
    }

    /* ═══════════════════ 可指派用户 ═══════════════════ */

    @Test
    void assignableUsers_areEnabledUsersOnly_withJustIdAndUsername() {
        User alice = new User();
        alice.setId(3L);
        alice.setUsername("alice");
        alice.setEmail("alice@example.com");
        User bob = new User();
        bob.setId(9L);
        bob.setUsername("bob");
        when(userRepository.findByStatusOrderByUsernameAsc(User.UserStatus.active))
                .thenReturn(Arrays.asList(alice, bob));

        List<AssignableUserDTO> users = service.listAssignableUsers();

        assertEquals(2, users.size());
        assertEquals(Long.valueOf(3L), users.get(0).getId());
        assertEquals("alice", users.get(0).getUsername());
        assertNull(users.get(0).getDisplayName(), "用户表没有显示名列：恒为 null，前端回退显示用户名");
        assertEquals("bob", users.get(1).getUsername());
    }

    /* ═══════════════════ 工具 ═══════════════════ */

    /** 轻量投影行（列序同 ProjectFindingRepository#findLightRowsByProjectId）；文件名写进位置快照 JSON。 */
    private static final class Light {
        private final Long id;
        private String status = "open";
        private String resolutionType;
        private String conclusion;
        private String reason;
        private String severity = "HIGH";
        private String title = "SQL 注入";
        private String file;
        private LocalDate dueDate;

        private Light(Long id) {
            this.id = id;
        }

        private Light status(String value) {
            this.status = value;
            return this;
        }

        private Light resolution(String value) {
            this.resolutionType = value;
            return this;
        }

        private Light conclusion(String value) {
            this.conclusion = value;
            return this;
        }

        private Light reason(String value) {
            this.reason = value;
            return this;
        }

        private Light severity(String value) {
            this.severity = value;
            return this;
        }

        private Light title(String value) {
            this.title = value;
            return this;
        }

        private Light file(String value) {
            this.file = value;
            return this;
        }

        private Light dueDaysAgo(int days) {
            this.dueDate = LocalDate.now().minusDays(days);
            return this;
        }

        private Object[] columns() {
            // 列序同 ProjectFindingRepository#findLightRowsByProjectId（TODO-240 起末列为通报状态）
            return new Object[]{id, status, resolutionType, conclusion, reason, severity, title,
                    "AVUL-SAST-" + id, file == null ? null : "{\"file\":\"" + file + "\"}", dueDate, null, null};
        }
    }

    private static Light row(Long id) {
        return new Light(id);
    }

    /** 快照行投影：id = 1000 + findingId（便于断言代表行），任务固定为 TASK_ID。 */
    private static Object[] ledger(Long findingId, String type, String proofStatus) {
        return new Object[]{findingId, 1000 + findingId, type, proofStatus, Boolean.TRUE, 0.9, "added", TASK_ID};
    }

    private static ProjectFinding pending(Long id, String severity, LocalDateTime lastAbsentAt) {
        Project project = new Project();
        project.setId(PROJECT_ID);
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setProject(project);
        finding.setStatus("fixed_candidate");
        finding.setSeverity(severity);
        finding.setLastAbsentAt(lastAbsentAt);
        finding.setAiAuditResult("{\"is_vulnerable\":true}");
        return finding;
    }

    private static List<Long> ids(List<ProjectFindingDTO> rows) {
        List<Long> ids = new ArrayList<Long>();
        for (ProjectFindingDTO row : rows) {
            ids.add(row.getId());
        }
        return ids;
    }

    private void stubLightRows(Light... rows) {
        List<Object[]> columns = new ArrayList<Object[]>();
        for (Light light : rows) {
            columns.add(light.columns());
        }
        stubLightColumns(columns);
    }

    private void stubLightColumns(List<Object[]> columns) {
        when(projectFindingRepository.findLightRowsByProjectId(PROJECT_ID)).thenReturn(columns);
    }

    private void stubLedgerRows(Object[]... rows) {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(rows));
    }
}
