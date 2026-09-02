package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FindingDiffServiceTest {

    private static final Long PROJECT_ID = 7L;

    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private SecurityAgentFindingRepository securityAgentFindingRepository;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private FindingActivityLogRepository findingActivityLogRepository;

    private FindingFingerprintService fingerprintService;
    private FindingDiffService findingDiffService;
    private FindingDiffResultCache diffResultCache;

    @BeforeEach
    void setUp() {
        fingerprintService = new FindingFingerprintService();
        diffResultCache = new FindingDiffResultCache(true, 60, 100);
        findingDiffService = new FindingDiffService(
                fingerprintService,
                vulnerabilityRepository,
                componentVulnerabilityRepository,
                securityAgentFindingRepository,
                projectFindingRepository,
                auditTaskRepository,
                findingActivityLogRepository,
                new ObjectMapper(),
                diffResultCache);
        org.mockito.Mockito.lenient()
                .when(securityAgentFindingRepository.findByAuditTaskIdOrderByIdAsc(any()))
                .thenReturn(Collections.emptyList());
    }

    @Test
    void diff_classifiesRegressionBeforeAddedWhenBaselineDoesNotContainFinding() {
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        Vulnerability regressed = vulnerability(300L);
        regressed.setFindingId(900L);
        regressed.setDiffStatus("regressed");

        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(10L)).thenReturn(Collections.emptyList());
        when(vulnerabilityRepository.findByAuditTaskId(30L))
                .thenReturn(Collections.singletonList(regressed));
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());

        ProjectFinding historical = new ProjectFinding();
        historical.setId(900L);
        historical.setStatus(FindingStatus.OPEN.getValue());
        when(projectFindingRepository.findAllById(any()))
                .thenReturn(Collections.singletonList(historical));
        FindingActivityLog regressionActivity = activity(historical, "scan_merge");
        regressionActivity.setBeforeJson("{\"status\":\"fixed\"}");
        when(findingActivityLogRepository.findByAuditTaskId(30L))
                .thenReturn(Collections.singletonList(regressionActivity));

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        Map<String, Object> summary = castMap(result.get("summary"));
        Map<String, Object> comparisonSummary = castMap(result.get("comparisonSummary"));
        Map<String, Object> lifecycleSummary = castMap(result.get("lifecycleSummary"));
        assertEquals(0, summary.get("added"));
        assertEquals(1, summary.get("regressed"));
        assertEquals(1, comparisonSummary.get("added"));
        assertEquals(0, comparisonSummary.get("unchanged"));
        assertEquals(1, lifecycleSummary.get("regressed"));
        assertTrue(((List<?>) result.get("added")).isEmpty());
        assertEquals(1, ((List<?>) result.get("regressed")).size());
        Map<String, Object> row = castMap(((List<?>) result.get("regressed")).get(0));
        assertEquals(FindingStatus.FIXED.getValue(), row.get("previousStatus"));
        assertEquals("added", row.get("comparisonStatus"));
        assertEquals("regressed", row.get("lifecycleStatus"));
    }

    @Test
    void diff_rejectsTasksFromDifferentEngines() {
        AuditTask base = successTask(10L);
        base.setEngine("INTERNAL");
        AuditTask target = successTask(30L);
        target.setEngine("JAVA_DEEP");
        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));

        FindingDiffService.FindingDiffException error = assertThrows(
                FindingDiffService.FindingDiffException.class,
                () -> findingDiffService.diff(PROJECT_ID, 10L, 30L));

        assertEquals(400, error.getStatus());
    }

    @Test
    void diff_keepsAddedAndUnchangedSemanticsForNormalRows() {
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        Vulnerability unchanged = vulnerability(301L);
        Vulnerability added = vulnerability(302L);
        added.setFile("src/Admin.java");
        added.setMethodName("save");
        added.setDiffStatus("added");

        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(10L))
                .thenReturn(Collections.singletonList(unchanged));
        when(vulnerabilityRepository.findByAuditTaskId(30L))
                .thenReturn(java.util.Arrays.asList(unchanged, added));
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        Map<String, Object> summary = castMap(result.get("summary"));
        Map<String, Object> comparisonSummary = castMap(result.get("comparisonSummary"));
        Map<String, Object> lifecycleSummary = castMap(result.get("lifecycleSummary"));
        assertEquals(1, summary.get("added"));
        assertEquals(0, summary.get("fixed"));
        assertEquals(1, summary.get("unchanged"));
        assertEquals(0, summary.get("regressed"));
        assertEquals(1, comparisonSummary.get("added"));
        assertEquals(1, comparisonSummary.get("unchanged"));
        assertEquals(1, lifecycleSummary.get("first_seen"));
        assertEquals(1, lifecycleSummary.get("active"));
    }

    @Test
    void diff_marksMissingClosedFindingAsComparisonFixedAndLifecycleResolved() {
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        Vulnerability fixed = vulnerability(303L);
        fixed.setFindingId(902L);

        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(10L))
                .thenReturn(Collections.singletonList(fixed));
        when(vulnerabilityRepository.findByAuditTaskId(30L)).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());

        ProjectFinding historical = new ProjectFinding();
        historical.setId(902L);
        historical.setStatus(FindingStatus.FIXED.getValue());
        when(projectFindingRepository.findAllById(any()))
                .thenReturn(Collections.singletonList(historical));
        when(findingActivityLogRepository.findByAuditTaskId(30L))
                .thenReturn(Collections.singletonList(activity(historical, "auto_close")));

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        Map<String, Object> comparisonSummary = castMap(result.get("comparisonSummary"));
        Map<String, Object> lifecycleSummary = castMap(result.get("lifecycleSummary"));
        assertEquals(1, comparisonSummary.get("fixed"));
        assertEquals(1, lifecycleSummary.get("resolved"));
        Map<String, Object> row = castMap(((List<?>) result.get("fixed")).get(0));
        assertEquals("fixed", row.get("comparisonStatus"));
        assertEquals("resolved", row.get("lifecycleStatus"));
    }

    @Test
    void diff_reusesCachedResultUntilProjectIsInvalidated() {
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        Vulnerability added = vulnerability(304L);
        added.setFile("src/Cached.java");
        added.setDiffStatus("added");

        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(10L)).thenReturn(Collections.emptyList());
        when(vulnerabilityRepository.findByAuditTaskId(30L))
                .thenReturn(Collections.singletonList(added));
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());

        findingDiffService.diff(PROJECT_ID, 10L, 30L);
        findingDiffService.diff(PROJECT_ID, 10L, 30L);

        org.mockito.Mockito.verify(vulnerabilityRepository, org.mockito.Mockito.times(1))
                .findByAuditTaskId(10L);
        org.mockito.Mockito.verify(vulnerabilityRepository, org.mockito.Mockito.times(1))
                .findByAuditTaskId(30L);

        diffResultCache.invalidateProject(PROJECT_ID);
        findingDiffService.diff(PROJECT_ID, 10L, 30L);

        org.mockito.Mockito.verify(vulnerabilityRepository, org.mockito.Mockito.times(2))
                .findByAuditTaskId(10L);
        org.mockito.Mockito.verify(vulnerabilityRepository, org.mockito.Mockito.times(2))
                .findByAuditTaskId(30L);
    }

    @Test
    void diff_includesSecurityAgentSnapshots() {
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        SecurityAgentFinding added = agentFinding(501L, "agent|config-fp");

        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(any())).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());
        when(securityAgentFindingRepository.findByAuditTaskIdOrderByIdAsc(10L))
                .thenReturn(Collections.emptyList());
        when(securityAgentFindingRepository.findByAuditTaskIdOrderByIdAsc(30L))
                .thenReturn(Collections.singletonList(added));

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        Map<String, Object> summary = castMap(result.get("summary"));
        assertEquals(1, summary.get("added"));
        Map<String, Object> row = castMap(((List<?>) result.get("added")).get(0));
        assertEquals("agent", row.get("kind"));
        assertEquals("CONFIG", row.get("module"));
        assertEquals("CONFIG_PLAINTEXT_SECRET", row.get("ruleKey"));
        assertEquals("application.yml", row.get("file"));
    }

    @Test
    void diffFromPreviousReturnsEmptyWhenPreviousLookupFails() {
        AuditTask target = successTask(30L);
        target.setEngine("JAVA_DEEP");
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "JAVA_DEEP", AuditTask.TaskStatus.success, 30L))
                .thenThrow(new RuntimeException("missing forced index"));

        Map<String, Object> result = findingDiffService.diffFromPrevious(PROJECT_ID, 30L);

        Map<String, Object> summary = castMap(result.get("summary"));
        assertEquals(0, summary.get("added"));
        assertEquals(0, summary.get("fixed"));
        assertTrue(String.valueOf(result.get("warning")).contains("上一同引擎扫描任务查询失败"));
    }

    private AuditTask successTask(Long id) {
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project());
        task.setStatus(AuditTask.TaskStatus.success);
        return task;
    }

    private Vulnerability vulnerability(Long id) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setId(id);
        vulnerability.setProject(project());
        vulnerability.setFile("src/Main.java");
        vulnerability.setLine("10");
        vulnerability.setType("INJECTION");
        vulnerability.setSlink("rule-sql");
        vulnerability.setMethodName("query");
        vulnerability.setStatus("open");
        vulnerability.setSeverity("HIGH");
        return vulnerability;
    }

    private SecurityAgentFinding agentFinding(Long id, String fingerprint) {
        SecurityAgentFinding finding = new SecurityAgentFinding();
        finding.setId(id);
        finding.setFindingId(905L);
        finding.setProjectId(PROJECT_ID);
        finding.setAuditTaskId(30L);
        finding.setRunId(40L);
        finding.setFingerprint(fingerprint);
        finding.setModule("CONFIG");
        finding.setRuleKey("CONFIG_PLAINTEXT_SECRET");
        finding.setTitle("配置中存在明文敏感凭据");
        finding.setSeverity("高危");
        finding.setFilePath("application.yml");
        finding.setLineNumber(3);
        finding.setConfidence(0.95D);
        finding.setVerificationStatus("STATIC_EVIDENCE");
        return finding;
    }

    private Project project() {
        Project project = new Project();
        project.setId(PROJECT_ID);
        project.setName("demo");
        return project;
    }

    private FindingActivityLog activity(ProjectFinding finding, String action) {
        FindingActivityLog activity = new FindingActivityLog();
        activity.setFinding(finding);
        activity.setAction(action);
        activity.setAuditTaskId(30L);
        return activity;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> castMap(Object value) {
        return (Map<String, Object>) value;
    }
}
