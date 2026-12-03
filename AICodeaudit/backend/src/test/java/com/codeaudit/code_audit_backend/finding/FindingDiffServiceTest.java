package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import com.codeaudit.code_audit_backend.model.FindingTaskPresence;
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
    @Mock
    private FindingTaskPresenceService presenceService;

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
                diffResultCache,
                presenceService);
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
    void diff_usesPresenceRecordsWhenBaselineRowsWerePurged() {
        // 默认的覆盖/全量扫描会删掉旧任务的发现行：基线只剩任务-台账出现记录（TODO-235）
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        Vulnerability fixedRow = vulnerability(303L);
        fixedRow.setMethodName("remove");
        Vulnerability unchangedRow = vulnerability(301L);
        Vulnerability addedRow = vulnerability(302L);
        addedRow.setFile("src/Admin.java");
        addedRow.setMethodName("save");
        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(10L)).thenReturn(Collections.emptyList());
        when(vulnerabilityRepository.findByAuditTaskId(30L))
                .thenReturn(java.util.Arrays.asList(unchangedRow, addedRow));
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());
        when(presenceService.hasRecords(10L)).thenReturn(true);
        when(presenceService.records(10L)).thenReturn(java.util.Arrays.asList(
                presence(301L), presence(303L)));
        ProjectFinding fixedFinding = ledger(303L, FindingStatus.FIXED.getValue(),
                fingerprintService.sastFingerprintV3(PROJECT_ID, fixedRow));
        ProjectFinding unchangedFinding = ledger(301L, FindingStatus.OPEN.getValue(),
                fingerprintService.sastFingerprintV3(PROJECT_ID, unchangedRow));
        when(projectFindingRepository.findAllById(any()))
                .thenReturn(java.util.Arrays.asList(fixedFinding, unchangedFinding));

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        assertEquals(true, result.get("baselineAvailable"));
        Map<String, Object> summary = castMap(result.get("summary"));
        assertEquals(1, summary.get("added"));
        assertEquals(1, summary.get("fixed"), "此前基线索引为空，已修复的漏洞完全看不出来");
        assertEquals(1, summary.get("unchanged"));
        assertEquals(1, castMap(result.get("lifecycleSummary")).get("resolved"));
        Map<String, Object> fixed = castMap(((List<?>) result.get("fixed")).get(0));
        assertEquals(303L, fixed.get("findingId"));
    }

    @Test
    void diff_withoutAnyBaselineDataFallsBackToLedgerFirstSeen() {
        // 基线任务的发现行已清理，且早于出现记录机制上线：按台账首次出现任务判定新增
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        Vulnerability old = vulnerability(301L);
        old.setFindingId(301L);
        Vulnerability recent = vulnerability(302L);
        recent.setFile("src/New.java");
        recent.setMethodName("save");
        recent.setFindingId(302L);
        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(10L)).thenReturn(Collections.emptyList());
        when(vulnerabilityRepository.findByAuditTaskId(30L)).thenReturn(java.util.Arrays.asList(old, recent));
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());
        ProjectFinding oldFinding = ledger(301L, FindingStatus.OPEN.getValue(),
                fingerprintService.sastFingerprintV3(PROJECT_ID, old));
        oldFinding.setFirstSeenTaskId(5L);
        ProjectFinding recentFinding = ledger(302L, FindingStatus.OPEN.getValue(),
                fingerprintService.sastFingerprintV3(PROJECT_ID, recent));
        recentFinding.setFirstSeenTaskId(20L);
        when(projectFindingRepository.findAllById(any()))
                .thenReturn(java.util.Arrays.asList(oldFinding, recentFinding));

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        assertEquals(false, result.get("baselineAvailable"), "已修复列表无法计算");
        Map<String, Object> comparisonSummary = castMap(result.get("comparisonSummary"));
        assertEquals(1, comparisonSummary.get("added"), "此前目标任务的全部发现都会被算成新增");
        assertEquals(1, comparisonSummary.get("unchanged"));
        assertEquals(0, comparisonSummary.get("fixed"));
    }

    @Test
    void diff_mergesPresenceRecordsWhenOnlyAgentRowsRemain() {
        // 覆盖扫描只删同引擎任务的发现行，Agent 行会留下：任务「还有行」不等于 SAST 基线还在
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(any())).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());
        when(securityAgentFindingRepository.findByAuditTaskIdOrderByIdAsc(30L))
                .thenReturn(Collections.singletonList(agentFinding(1L, "agent|demo|1")));
        when(presenceService.hasRecords(10L)).thenReturn(true);
        when(presenceService.hasRecords(30L)).thenReturn(true);
        when(presenceService.records(10L))
                .thenReturn(java.util.Arrays.asList(presence(301L), presence(302L)));
        FindingTaskPresence addedPresence = presence(303L);
        addedPresence.setTaskId(30L);
        when(presenceService.records(30L))
                .thenReturn(java.util.Arrays.asList(presence(301L), presence(302L), addedPresence));
        when(projectFindingRepository.findAllById(any())).thenReturn(java.util.Arrays.asList(
                ledger(301L, FindingStatus.OPEN.getValue(), "sast|v3|7|A.java|m1|INJECTION|r"),
                ledger(302L, FindingStatus.OPEN.getValue(), "sast|v3|7|A.java|m2|INJECTION|r"),
                ledger(303L, FindingStatus.OPEN.getValue(), "sast|v3|7|B.java|m3|INJECTION|r")));

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        assertEquals(true, result.get("baselineAvailable"));
        Map<String, Object> comparisonSummary = castMap(result.get("comparisonSummary"));
        assertEquals(2, comparisonSummary.get("unchanged"), "两条 SAST 发现仍在报出");
        assertEquals(2, comparisonSummary.get("added"), "一条新 SAST + 一条 Agent");
        assertEquals(0, comparisonSummary.get("fixed"), "此前两条 SAST 被算成已修复");
    }

    @Test
    void diff_keepsRegressionWhenTargetRowsWerePurged() {
        // 回归标记原本只写在发现行上；行被后续全量扫描清掉后，只能靠出现记录 + 重开活动还原
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(any())).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());
        when(presenceService.hasRecords(10L)).thenReturn(true);
        when(presenceService.hasRecords(30L)).thenReturn(true);
        when(presenceService.records(10L)).thenReturn(Collections.singletonList(presence(301L)));
        when(presenceService.records(30L))
                .thenReturn(java.util.Arrays.asList(presence(301L), presence(302L), presence(303L)));
        ProjectFinding constant = ledger(301L, FindingStatus.OPEN.getValue(), "sast|v3|7|C.java|md5C|WEAK|r");
        constant.setFirstSeenTaskId(5L);
        ProjectFinding regressed = ledger(302L, FindingStatus.OPEN.getValue(), "sast|v3|7|E.java|md5E|WEAK|r");
        regressed.setFirstSeenTaskId(5L);
        regressed.setRegressionCount(1);
        ProjectFinding withdrawn = ledger(303L, FindingStatus.OPEN.getValue(), "sast|v3|7|F.java|md5F|WEAK|r");
        withdrawn.setFirstSeenTaskId(5L);
        when(projectFindingRepository.findAllById(any()))
                .thenReturn(java.util.Arrays.asList(constant, regressed, withdrawn));
        FindingActivityLog reopen = activity(regressed, "scan_merge");
        reopen.setBeforeJson("{\"status\":\"fixed\"}");
        FindingActivityLog withdraw = activity(withdrawn, "candidate_withdrawn");
        withdraw.setBeforeJson("{\"status\":\"fixed_candidate\"}");
        when(findingActivityLogRepository.findByAuditTaskId(10L)).thenReturn(Collections.emptyList());
        when(findingActivityLogRepository.findByAuditTaskId(30L))
                .thenReturn(java.util.Arrays.asList(reopen, withdraw));

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        Map<String, Object> rowByFingerprint = new java.util.HashMap<String, Object>();
        for (Object change : (List<?>) result.get("changes")) {
            rowByFingerprint.put(String.valueOf(castMap(change).get("fingerprint")), change);
        }
        Map<String, Object> regressedRow = castMap(rowByFingerprint.get(regressed.getFingerprint()));
        assertEquals("added", regressedRow.get("comparisonStatus"));
        assertEquals("regressed", regressedRow.get("lifecycleStatus"));
        assertEquals(FindingStatus.FIXED.getValue(), regressedRow.get("previousStatus"));
        Map<String, Object> withdrawnRow = castMap(rowByFingerprint.get(withdrawn.getFingerprint()));
        assertEquals("added", withdrawnRow.get("comparisonStatus"));
        assertEquals("active", withdrawnRow.get("lifecycleStatus"), "撤回候选不是回归");
        assertEquals("unchanged", castMap(rowByFingerprint.get(constant.getFingerprint())).get("comparisonStatus"));
        assertEquals(1, castMap(result.get("summary")).get("regressed"));
        assertEquals(1, ((List<?>) result.get("regressed")).size());
        assertEquals(1, ((List<?>) result.get("added")).size());
        assertEquals(1, castMap(result.get("lifecycleSummary")).get("regressed"));
    }

    @Test
    void diff_withoutBaselineCountsReopenedFindingAsAdded() {
        // 基线不可得时新增按台账首次出现任务判定：更早出现、关闭后又重开的，同样算新增而不是未变
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(any())).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());
        when(presenceService.hasRecords(10L)).thenReturn(false);
        when(presenceService.hasRecords(30L)).thenReturn(true);
        when(presenceService.records(30L)).thenReturn(Collections.singletonList(presence(302L)));
        ProjectFinding regressed = ledger(302L, FindingStatus.OPEN.getValue(), "sast|v3|7|E.java|md5E|WEAK|r");
        regressed.setFirstSeenTaskId(5L);
        when(projectFindingRepository.findAllById(any()))
                .thenReturn(Collections.singletonList(regressed));
        FindingActivityLog reopen = activity(regressed, "scan_merge");
        reopen.setBeforeJson("{\"status\":\"fixed\"}");
        when(findingActivityLogRepository.findByAuditTaskId(30L))
                .thenReturn(Collections.singletonList(reopen));

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        assertEquals(false, result.get("baselineAvailable"));
        assertEquals(1, castMap(result.get("comparisonSummary")).get("added"));
        assertEquals(0, castMap(result.get("comparisonSummary")).get("unchanged"));
        assertEquals("regressed", castMap(((List<?>) result.get("changes")).get(0)).get("lifecycleStatus"));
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
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "JAVA_DEEP", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 30L))
                .thenThrow(new RuntimeException("missing forced index"));

        Map<String, Object> result = findingDiffService.diffFromPrevious(PROJECT_ID, 30L);

        Map<String, Object> summary = castMap(result.get("summary"));
        assertEquals(0, summary.get("added"));
        assertEquals(0, summary.get("fixed"));
        assertTrue(String.valueOf(result.get("warning")).contains("上一同引擎扫描任务查询失败"));
    }

    @Test
    void diffFromPreviousSkipsChatSnapshotTasksWhenResolvingBaseline() {
        AuditTask target = successTask(30L);
        target.setEngine("JAVA_DEEP");
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        // 对话 SCA 快照的 engine 就是项目引擎，同引擎校验拦不住——必须按正式扫描口径取基线
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "JAVA_DEEP", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 30L))
                .thenReturn(Optional.empty());

        Map<String, Object> result = findingDiffService.diffFromPrevious(PROJECT_ID, 30L);

        // 没有可比的正式扫描基线 → 空结果，而不是把目标任务的全部 SAST 行算成新增
        assertEquals(0, castMap(result.get("summary")).get("added"));
        org.mockito.Mockito.verify(vulnerabilityRepository, org.mockito.Mockito.never())
                .findByAuditTaskId(any());
        org.mockito.Mockito.verify(auditTaskRepository, org.mockito.Mockito.never())
                .findTopByProjectIdAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                        any(), any(), any(), any());
    }

    @Test
    void diff_rejectsChatSnapshotTask() {
        AuditTask snapshot = successTask(30L);
        snapshot.setTaskKind(AuditTask.TaskKind.CHAT_SNAPSHOT);
        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(successTask(10L)));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(snapshot));

        FindingDiffService.FindingDiffException error = assertThrows(
                FindingDiffService.FindingDiffException.class,
                () -> findingDiffService.diff(PROJECT_ID, 10L, 30L));

        assertEquals(400, error.getStatus());
    }

    @Test
    void diff_marksMissingUnverifiedFixAsAbsentUntilLedgerSaysFixed() {
        AuditTask base = successTask(10L);
        AuditTask target = successTask(30L);
        Vulnerability missing = vulnerability(305L);
        missing.setFindingId(903L);

        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(base));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(10L))
                .thenReturn(Collections.singletonList(missing));
        when(vulnerabilityRepository.findByAuditTaskId(30L)).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(any()))
                .thenReturn(Collections.emptyList());

        // 疑似已修复：尚未确认，不能当作已解决
        ProjectFinding candidate = new ProjectFinding();
        candidate.setId(903L);
        candidate.setStatus(FindingStatus.FIXED_CANDIDATE.getValue());
        when(projectFindingRepository.findAllById(any()))
                .thenReturn(Collections.singletonList(candidate));

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        assertEquals(1, castMap(result.get("comparisonSummary")).get("fixed"));
        assertEquals(1, castMap(result.get("lifecycleSummary")).get("absent"));
        assertEquals(0, castMap(result.get("lifecycleSummary")).get("resolved"));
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

    private FindingTaskPresence presence(Long findingId) {
        FindingTaskPresence presence = new FindingTaskPresence();
        presence.setId(findingId * 10);
        presence.setFindingId(findingId);
        presence.setTaskId(10L);
        presence.setLocationJson("{\"kind\":\"sast\",\"file\":\"src/Main.java\"}");
        return presence;
    }

    private ProjectFinding ledger(Long id, String status, String fingerprint) {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setStatus(status);
        finding.setKind("sast");
        finding.setFingerprint(fingerprint);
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
