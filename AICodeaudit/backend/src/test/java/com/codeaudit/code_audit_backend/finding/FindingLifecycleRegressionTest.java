package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.FindingTaskPresence;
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
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 台账生命周期回归（TODO-235）：状态流转只发生在扫描收尾，回填/重跑只关联、不改状态。
 * 每条用例对应一个曾实测复现的缺陷，台账仓储用内存版模拟 JPA「同事务保存后立即可查」。
 */
@ExtendWith(MockitoExtension.class)
class FindingLifecycleRegressionTest {

    private static final Long PROJECT_ID = 1L;
    private static final String ENGINE = "builtin";
    private static final String OPEN = FindingStatus.OPEN.getValue();
    private static final String CONFIRMED = FindingStatus.CONFIRMED.getValue();
    private static final String FIXED = FindingStatus.FIXED.getValue();
    private static final String CANDIDATE = FindingStatus.FIXED_CANDIDATE.getValue();
    private static final String FALSE_POSITIVE = FindingStatus.FALSE_POSITIVE.getValue();

    @Mock
    private FindingRegistryProperties properties;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private ProjectService projectService;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private FindingEventPublisher findingEventPublisher;
    @Mock
    private FindingActivityService findingActivityService;
    @Mock
    private FindingSnapshotSyncService findingSnapshotSyncService;
    @Mock
    private VulnNumberAssignService vulnNumberAssignService;
    @Mock
    private FindingDiffResultCache findingDiffResultCache;
    @Mock
    private CrossStreamMergeService crossStreamMergeService;
    @Mock
    private FindingTaskPresenceService presenceService;
    @Mock
    private FindingAbsenceEvidenceService evidenceService;

    private FindingFingerprintService fingerprintService;
    private FindingMergeService mergeService;
    private FindingBackfillService backfillService;
    private Project project;

    private final Map<Long, ProjectFinding> ledger = new LinkedHashMap<Long, ProjectFinding>();
    private final Map<Long, FindingTaskPresence> presence = new LinkedHashMap<Long, FindingTaskPresence>();
    private long idSeq = 500L;

    @BeforeEach
    void setUp() {
        fingerprintService = new FindingFingerprintService();
        mergeService = new FindingMergeService(
                properties, fingerprintService, projectFindingRepository, vulnerabilityRepository,
                componentVulnerabilityRepository, projectService, auditTaskRepository,
                findingEventPublisher, findingActivityService, findingSnapshotSyncService,
                vulnNumberAssignService, findingDiffResultCache, crossStreamMergeService, presenceService,
                new FindingLifecycleGuard(properties, auditTaskRepository), evidenceService);
        backfillService = new FindingBackfillService(mergeService, auditTaskRepository, vulnNumberAssignService);
        project = new Project();
        project.setId(PROJECT_ID);

        // 内存版出现记录：同一 (任务, 台账) 只保留一条，等价于唯一约束
        lenient().when(presenceService.findingIdsPresentIn(anyLong())).thenAnswer(inv -> {
            Long taskId = inv.getArgument(0);
            Set<Long> findingIds = new HashSet<Long>();
            for (FindingTaskPresence record : presence.values()) {
                if (taskId.equals(record.getTaskId())) {
                    findingIds.add(record.getFindingId());
                }
            }
            return findingIds;
        });
        lenient().doAnswer(inv -> {
            Long findingId = ((ProjectFinding) inv.getArgument(2)).getId();
            Long taskId = ((AuditTask) inv.getArgument(1)).getId();
            boolean duplicate = false;
            for (FindingTaskPresence record : presence.values()) {
                if (taskId.equals(record.getTaskId()) && findingId.equals(record.getFindingId())) {
                    duplicate = true;
                }
            }
            assertFalse(duplicate, "同一任务同一台账重复写入出现记录（线上会触发唯一约束）");
            FindingTaskPresence record = new FindingTaskPresence();
            record.setId(++idSeq);
            record.setFindingId(findingId);
            record.setTaskId(taskId);
            presence.put(record.getId(), record);
            return null;
        }).when(presenceService).record(any(), any(), any(), any());
        lenient().when(presenceService.toJson(any())).thenAnswer(inv -> "json");

        lenient().when(vulnNumberAssignService.ensureAssigned(any())).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(properties.isRegistryEnabled()).thenReturn(true);
        lenient().when(properties.isMergeOnPersist()).thenReturn(true);
        lenient().when(properties.isRegressionReopenOnFixed()).thenReturn(true);
        lenient().when(properties.isLifecycleGuardsEnabled()).thenReturn(true);
        lenient().when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);
        lenient().when(vulnerabilityRepository.save(any(Vulnerability.class)))
                .thenAnswer(inv -> inv.getArgument(0));
        lenient().when(componentVulnerabilityRepository.findByAuditTaskId(anyLong()))
                .thenReturn(Collections.<ComponentVulnerability>emptyList());

        lenient().when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(inv -> {
            ProjectFinding finding = inv.getArgument(0);
            if (finding.getId() == null) {
                finding.setId(++idSeq);
            }
            ledger.put(finding.getId(), finding);
            return finding;
        });
        lenient().when(projectFindingRepository.findByProject_IdAndFingerprint(eq(PROJECT_ID), anyString()))
                .thenAnswer(inv -> {
                    String fingerprint = inv.getArgument(1);
                    for (ProjectFinding finding : ledger.values()) {
                        if (fingerprint.equals(finding.getFingerprint())) {
                            return Optional.of(finding);
                        }
                    }
                    return Optional.<ProjectFinding>empty();
                });
        lenient().when(projectFindingRepository.findByProject_Id(PROJECT_ID))
                .thenAnswer(inv -> new ArrayList<ProjectFinding>(ledger.values()));
    }

    // ───────────────────────── 回填只关联 ─────────────────────────

    @Test
    void backfillOnHistoricalTask_doesNotChangeLedgerStatus() {
        ProjectFinding humanFixed = seed("A.java", "42", "query", FIXED);
        humanFixed.setResolutionType(FindingResolutionTypes.CODE_FIXED);
        humanFixed.setLastSeenTaskId(100L);
        // 只在更新的版本（任务 200）里存在
        ProjectFinding newerOnly = seed("C.java", "9", "pay", OPEN);
        newerOnly.setFirstSeenTaskId(200L);
        newerOnly.setLastSeenTaskId(200L);
        // 任务 100 是旧版本，快照里只有后来被人工确认修掉的那条
        scan(100L, 90L, Collections.singletonList(row("A.java", "42", "query")));
        unmergedRows(100L, 1L);

        // 任务列表 →「查看漏洞」(taskId=100) →「漏洞运营」页签挂载 → 静默回填
        backfillService.backfillProject(PROJECT_ID, 100L);

        assertEquals(OPEN, newerOnly.getStatus(), "新版本仍存在的漏洞不得被旧快照标成疑似已修复");
        assertNull(newerOnly.getLastAbsentTaskId());
        assertEquals(FIXED, humanFixed.getStatus(), "人工确认过的修复不得被旧快照重新打开");
        assertEquals(0, humanFixed.getRegressionCount());
        verify(findingEventPublisher, never()).regressed(any(), any(), any());
    }

    @Test
    void backfillOnTaskWithIncompleteScan_keepsAbsentFindingOpen() {
        seed("A.java", "42", "query", OPEN);
        // 所在文件本次解析失败，扫描器没有报出来
        ProjectFinding inUnparsedFile = seed("B.java", "7", "exec", OPEN);
        scan(200L, 190L, Collections.singletonList(row("A.java", "42", "query")));
        unmergedRows(200L, 1L);

        backfillService.backfillProject(PROJECT_ID, 200L);

        assertEquals(OPEN, inUnparsedFile.getStatus(), "回填不满足缺席推断的前提，未报出的漏洞保持 open");
        assertEquals(0, inUnparsedFile.getAbsentCount());
    }

    @Test
    void backfillOnTaskWhoseRowsWerePurged_isNoOp() {
        // 默认的覆盖/全量扫描会删掉同引擎族旧任务的发现行：历史任务回填时任务里没有任何行
        ProjectFinding stillOpen = seed("A.java", "42", "query", OPEN);
        ProjectFinding another = seed("B.java", "7", "exec", OPEN);
        scan(100L, 90L, Collections.<Vulnerability>emptyList());
        unmergedRows(100L, 0L);

        backfillService.backfillProject(PROJECT_ID, 100L);

        assertEquals(OPEN, stillOpen.getStatus(), "此前等于把全部 open/confirmed 台账判成缺席");
        assertEquals(OPEN, another.getStatus());
        verify(projectFindingRepository, never()).save(any(ProjectFinding.class));
    }

    @Test
    void backfillSkipsLinkingWhenAllRowsAlreadyMerged() {
        ProjectFinding linked = seed("A.java", "42", "query", CONFIRMED);
        linked.setOccurrenceCount(5);
        Vulnerability mergedRow = row("A.java", "42", "query");
        mergedRow.setFindingId(linked.getId());
        mergedRow.setDiffStatus("unchanged");
        scan(200L, null, Collections.singletonList(mergedRow));
        // 全部行已关联：回填短路，看板每次打开都不再写库
        when(auditTaskRepository.existsById(200L)).thenReturn(true);
        when(vulnerabilityRepository.countByAuditTaskIdAndDiffStatusIsNull(200L)).thenReturn(0L);
        when(componentVulnerabilityRepository.countByAuditTaskIdAndDiffStatusIsNull(200L)).thenReturn(0L);

        FindingMergeResult result = backfillService.backfillProject(PROJECT_ID, 200L);

        assertEquals(0, result.getCreated() + result.getLinked());
        assertEquals(5, linked.getOccurrenceCount());
        verify(vulnerabilityRepository, never()).save(any(Vulnerability.class));
    }

    // ───────────────────────── 合并幂等 ─────────────────────────

    @Test
    void relinkingSameTaskDoesNotCountAgainOrEmitRegressionEvents() {
        ProjectFinding confirmed = seed("A.java", "42", "query", CONFIRMED);
        ProjectFinding falsePositive = seed("B.java", "7", "exec", FALSE_POSITIVE);
        confirmed.setOccurrenceCount(5);
        falsePositive.setOccurrenceCount(5);
        Vulnerability confirmedRow = row("A.java", "42", "query");
        Vulnerability falsePositiveRow = row("B.java", "7", "exec");
        scan(200L, null, Arrays.asList(confirmedRow, falsePositiveRow));

        mergeService.mergeTask(PROJECT_ID, 200L);      // 扫描收尾：首次关联 + 流转
        mergeService.linkTaskSnapshot(PROJECT_ID, 200L); // 看板触发的回填：同一任务再关联一次

        assertEquals(6, confirmed.getOccurrenceCount(), "「发现次数」只随任务累计一次");
        assertEquals(6, falsePositive.getOccurrenceCount());
        assertEquals(FALSE_POSITIVE, falsePositive.getStatus());
        // 误报每次扫描都会被引擎重新报出：状态没变就不发回归事件、不记活动
        verify(findingEventPublisher, never()).regressed(any(), any(), any());
        verify(findingActivityService, never()).log(
                eq(falsePositive), eq("scan_merge"), any(), any(), any(), any());
        verify(vulnerabilityRepository, times(1)).save(confirmedRow);
        assertEquals("regressed", falsePositiveRow.getDiffStatus(), "误报再现仍标 regressed 供复核");
    }

    @Test
    void carriedForwardRowsAreLinkedOncePerTask() {
        // 增量扫描把基线结果结转到新任务：行带 findingId，但尚未针对本任务关联过
        ProjectFinding carried = seed("A.java", "42", "query", OPEN);
        carried.setOccurrenceCount(5);
        carried.setLastSeenTaskId(190L);
        Vulnerability clone = row("A.java", "42", "query");
        clone.setFindingId(carried.getId());
        scan(200L, null, Collections.singletonList(clone));

        mergeService.mergeTask(PROJECT_ID, 200L);
        mergeService.linkTaskSnapshot(PROJECT_ID, 200L);

        assertEquals(6, carried.getOccurrenceCount());
        assertEquals(200L, carried.getLastSeenTaskId());
    }

    @Test
    void linkingHistoricalTaskDoesNotMoveLastSeenBackwards() {
        ProjectFinding finding = seed("A.java", "42", "query", OPEN);
        finding.setLastSeenTaskId(200L);
        finding.setLastSeenAt(LocalDateTime.of(2026, 11, 20, 10, 0));
        LocalDateTime lastSeenAt = finding.getLastSeenAt();
        scan(100L, null, Collections.singletonList(row("A.java", "42", "query")));

        mergeService.linkTaskSnapshot(PROJECT_ID, 100L);

        assertEquals(200L, finding.getLastSeenTaskId(), "最近出现不能被历史任务拉回旧版本");
        assertEquals(lastSeenAt, finding.getLastSeenAt());
    }

    @Test
    void presenceIsRecordedOncePerTaskAndFinding() {
        // 同一方法内两个落点共用一条台账：两行都要关联，但出现次数与出现记录只算一次
        Vulnerability sink1 = row("A.java", "42", "query");
        Vulnerability sink2 = row("A.java", "77", "query");
        scan(200L, null, Arrays.asList(sink1, sink2));

        FindingMergeResult result = mergeService.mergeTask(PROJECT_ID, 200L);

        ProjectFinding finding = ledger.values().iterator().next();
        assertEquals(1, ledger.size(), "两个落点只建一条台账");
        assertEquals(1, finding.getOccurrenceCount(), "出现次数按「任务 × 台账」累计，不按行数");
        assertEquals(finding.getId(), sink1.getFindingId());
        assertEquals(finding.getId(), sink2.getFindingId(), "第二行同样要回写 findingId");
        assertEquals("unchanged", sink2.getDiffStatus());
        assertEquals(1, presence.size());
        assertEquals("json", finding.getLastSeenLocation());

        mergeService.linkTaskSnapshot(PROJECT_ID, 200L);

        assertEquals(1, finding.getOccurrenceCount());
        assertEquals(1, presence.size(), "重复关联不重复写出现记录");
    }

    @Test
    void presenceAccumulatesAcrossTasksButNotAcrossReruns() {
        ProjectFinding finding = seed("A.java", "42", "query", OPEN);
        finding.setOccurrenceCount(1);
        scan(200L, null, Collections.singletonList(row("A.java", "42", "query")));
        scan(300L, null, Collections.singletonList(row("A.java", "42", "query")));

        mergeService.mergeTask(PROJECT_ID, 200L);
        mergeService.mergeTask(PROJECT_ID, 300L);
        mergeService.linkTaskSnapshot(PROJECT_ID, 200L);

        assertEquals(3, finding.getOccurrenceCount(), "两个任务各算一次，重跑不再累计");
        assertEquals(2, presence.size());
    }

    // ───────────────────────── 再现流转 ─────────────────────────

    @Test
    void fixedCandidateReappearing_reopensToOpen() {
        ProjectFinding candidate = seed("A.java", "42", "query", CANDIDATE);
        candidate.setResolutionType(FindingResolutionTypes.PENDING_CODE_FIXED);
        candidate.setLastAbsentTaskId(190L);
        candidate.setAbsentCount(1);
        candidate.setFixedCandidateAt(LocalDateTime.now());
        Vulnerability reportedAgain = row("A.java", "42", "query");
        scan(200L, null, Collections.singletonList(reportedAgain));

        FindingMergeResult result = mergeService.mergeTask(PROJECT_ID, 200L);

        assertEquals(OPEN, candidate.getStatus(), "最新扫描仍报出：未经确认的修复不成立");
        assertNull(candidate.getResolutionType(), "离开待复核队列");
        assertNull(candidate.getLastAbsentTaskId());
        assertNull(candidate.getFixedCandidateAt());
        assertEquals(0, candidate.getRegressionCount(), "从未确认过修复，不计回归");
        assertEquals(0, result.getRegressed());
        assertEquals(OPEN, reportedAgain.getStatus());
        verify(findingActivityService).log(eq(candidate), eq("candidate_withdrawn"), any(), any(),
                eq("scan_merge"), eq(200L));
        verify(findingEventPublisher, never()).regressed(any(), any(), any());
    }

    @Test
    void engineRetiredCandidateReappearing_reopensToOpen() {
        ProjectFinding retired = seed("A.java", "42", "query", CANDIDATE);
        retired.setResolutionType(FindingResolutionTypes.ENGINE_SWITCH);
        retired.setLastSeenEngine("old-engine");
        scan(200L, null, Collections.singletonList(row("A.java", "42", "query")));

        mergeService.mergeTask(PROJECT_ID, 200L);

        assertEquals(OPEN, retired.getStatus(), "新引擎已经报出，仍是疑似已修复会被门禁排除");
        assertNull(retired.getResolutionType());
    }

    @Test
    void fixedFindingReappearing_isStillReopenedAsRegression() {
        // 对照组：人工确认过的修复再现，沿用既有回归重开
        ProjectFinding fixed = seed("A.java", "42", "query", FIXED);
        fixed.setResolutionType(FindingResolutionTypes.CODE_FIXED);
        Vulnerability reportedAgain = row("A.java", "42", "query");
        scan(200L, null, Collections.singletonList(reportedAgain));

        FindingMergeResult result = mergeService.mergeTask(PROJECT_ID, 200L);

        assertEquals(OPEN, fixed.getStatus());
        assertEquals(1, fixed.getRegressionCount());
        assertEquals(1, result.getRegressed());
        assertEquals("regressed", reportedAgain.getDiffStatus());
        verify(findingEventPublisher).regressed(eq(fixed), eq(200L), eq(FIXED));
        // 台账只落库一次
        verify(projectFindingRepository, times(1)).save(fixed);
    }

    @Test
    void linkingOnly_neverReopensFixedFinding() {
        ProjectFinding fixed = seed("A.java", "42", "query", FIXED);
        scan(200L, null, Collections.singletonList(row("A.java", "42", "query")));

        mergeService.linkTaskSnapshot(PROJECT_ID, 200L);

        assertEquals(FIXED, fixed.getStatus(), "只关联不流转");
        verify(findingEventPublisher, never()).regressed(any(), any(), any());
    }

    @Test
    void chatSnapshotTask_neverDrivesAbsenceLifecycle() {
        ProjectFinding sastFinding = seed("A.java", "42", "query", OPEN);
        // 对话 SCA 快照：引擎与正式扫描相同，但只有组件数据
        AuditTask snapshot = task(210L);
        snapshot.setTaskKind(AuditTask.TaskKind.CHAT_SNAPSHOT);
        lenient().when(auditTaskRepository.findById(210L)).thenReturn(Optional.of(snapshot));
        lenient().when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                eq(PROJECT_ID), anyString(), eq(AuditTask.TaskStatus.success), eq(210L)))
                .thenReturn(Optional.of(task(200L)));
        lenient().when(vulnerabilityRepository.findByAuditTaskId(210L))
                .thenReturn(Collections.<Vulnerability>emptyList());

        mergeService.mergeTask(PROJECT_ID, 210L, FindingMergeCompleteness.complete());

        assertEquals(OPEN, sastFinding.getStatus(), "快照任务没有 SAST 数据，不能据此判缺席");
        assertEquals(0, sastFinding.getAbsentCount());
    }

    // ───────────────────────── 缺席推断：可比性守卫 ─────────────────────────

    @Test
    void scopeChangedSincePreviousScan_skipsAbsenceInference() {
        enableAutoClose();
        ProjectFinding open = seed("B.java", "7", "exec", OPEN);
        scanWithBaseline(300L, "sha-c", "scope-2");

        FindingMergeResult result = mergeService.mergeTask(PROJECT_ID, 300L, FindingMergeCompleteness.complete());

        assertEquals(OPEN, open.getStatus(), "规则或黑名单变化后的第一轮，不报出不等于修复");
        assertFalse(result.isAbsenceInferenceApplied());
        assertEquals(Collections.singletonList(FindingLifecycleGuard.REASON_SCOPE_CHANGED),
                result.getGuardReasons());
    }

    @Test
    void identicalArtifact_skipsAbsenceInference() {
        enableAutoClose();
        ProjectFinding open = seed("B.java", "7", "exec", OPEN);
        scanWithBaseline(300L, "sha-b", "scope-1");

        FindingMergeResult result = mergeService.mergeTask(PROJECT_ID, 300L, FindingMergeCompleteness.complete());

        assertEquals(OPEN, open.getStatus(), "同一份制品前后不一致是检测不稳定，不是修复");
        assertEquals(Collections.singletonList(FindingLifecycleGuard.REASON_ARTIFACT_IDENTICAL),
                result.getGuardReasons());
    }

    @Test
    void newerSuccessfulScanAlreadyExists_skipsAbsenceInference() {
        enableAutoClose();
        ProjectFinding open = seed("B.java", "7", "exec", OPEN);
        scanWithBaseline(300L, "sha-c", "scope-1");
        when(auditTaskRepository.existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameAndEngineIn(
                eq(PROJECT_ID), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN), eq(300L),
                anyString(), any())).thenReturn(true);

        FindingMergeResult result = mergeService.mergeTask(PROJECT_ID, 300L, FindingMergeCompleteness.complete());

        assertEquals(OPEN, open.getStatus(), "迟到的旧任务不得覆盖新版本的结论");
        assertEquals(Collections.singletonList(FindingLifecycleGuard.REASON_NEWER_SCAN_EXISTS),
                result.getGuardReasons());
    }

    @Test
    void comparableScan_runsAbsenceInferenceAndPersistsRuntimeScope() {
        enableAutoClose();
        ProjectFinding open = seed("B.java", "7", "exec", OPEN);
        scanWithBaseline(300L, "sha-c", "scope-stale");
        Vulnerability present = row("A.java", "42", "query");
        when(vulnerabilityRepository.findByAuditTaskId(300L)).thenReturn(Collections.singletonList(present));

        // 任务入队后规则热更新：本次实际生效的范围指纹是 scope-1，与上一个任务一致
        FindingMergeResult result = mergeService.mergeTask(
                PROJECT_ID, 300L, FindingMergeCompleteness.complete(), "scope-1");

        assertTrue(result.isAbsenceInferenceApplied());
        assertEquals(CANDIDATE, open.getStatus());
        verify(auditTaskRepository).save(argThat(task -> "scope-1".equals(task.getScopeFingerprint())));
    }

    // ───────────────────────── 缺席推断：证据分级与状态机 ─────────────────────────

    @Test
    void strongEvidence_confirmsFixWithoutHumanReview() {
        enableAutoClose();
        when(properties.isAutoVerifyStrongEvidence()).thenReturn(true);
        ProjectFinding open = seed("B.java", "7", "exec", OPEN);
        absentInComparableScan(open, FindingAbsenceEvidenceService.Evidence.FILE_DELETED);

        mergeService.mergeTask(PROJECT_ID, 300L, FindingMergeCompleteness.complete());

        assertEquals(FIXED, open.getStatus(), "落点文件已删除：直接确认修复，不进人工复核");
        assertEquals(FindingResolutionTypes.CODE_FIXED, open.getResolutionType());
        assertNotNull(open.getVerifiedFixedAt());
        assertEquals(1, open.getAbsentCount());
        verify(findingActivityService).log(eq(open), eq("auto_close"), any(), any(), eq("scan_merge"), eq(300L));
    }

    @Test
    void strongEvidence_respectsOptOutAndFallsBackToCandidate() {
        enableAutoClose();
        ProjectFinding open = seed("B.java", "7", "exec", OPEN);
        absentInComparableScan(open, FindingAbsenceEvidenceService.Evidence.PACKAGE_REMOVED);

        mergeService.mergeTask(PROJECT_ID, 300L, FindingMergeCompleteness.complete());

        assertEquals(CANDIDATE, open.getStatus(), "开关关闭（单测 mock 默认 false）时仍只进待复核");
        assertEquals(FindingResolutionTypes.PENDING_CODE_FIXED, open.getResolutionType());
        verify(findingActivityService).log(eq(open), eq("scan_absent"), any(), any(), eq("scan_merge"), eq(300L));
        ArgumentCaptor<Map<String, Object>> evidence = ArgumentCaptor.forClass(Map.class);
        verify(presenceService).toJson(evidence.capture());
        assertEquals("PACKAGE_REMOVED", evidence.getValue().get("code"));
        assertEquals(300L, evidence.getValue().get("absentTaskId"));
    }

    @Test
    void candidateAbsentAgain_accumulatesCountAndVerifiesAfterThreshold() {
        enableAutoClose();
        when(properties.getAutoVerifyFixedAfterAbsentScans()).thenReturn(2);
        when(properties.isAutoCloseReviewRequired()).thenReturn(false);
        ProjectFinding candidate = seed("B.java", "7", "exec", CANDIDATE);
        candidate.setResolutionType(FindingResolutionTypes.PENDING_CODE_FIXED);
        candidate.setAbsentCount(1);
        candidate.setFixedCandidateAt(LocalDateTime.now());
        absentInComparableScan(candidate, FindingAbsenceEvidenceService.Evidence.FILE_UNCHANGED);

        mergeService.mergeTask(PROJECT_ID, 300L, FindingMergeCompleteness.complete());

        assertEquals(2, candidate.getAbsentCount(), "此前疑似已修复再次缺席时不累计，连续缺席次数永远停在 1");
        assertEquals(FIXED, candidate.getStatus(), "达到连续缺席阈值且不要求人工复核");
        assertEquals(FindingResolutionTypes.CODE_FIXED, candidate.getResolutionType());
    }

    @Test
    void dismissedAbsence_isNotRaisedAgainUntilEvidenceUpgrades() {
        enableAutoClose();
        ProjectFinding dismissed = seed("B.java", "7", "exec", OPEN);
        dismissed.setAbsenceDismissedAt(LocalDateTime.now());
        dismissed.setAbsenceDismissedBy("alice");
        dismissed.setAbsenceDismissedEvidence("FILE_MODIFIED");
        absentInComparableScan(dismissed, FindingAbsenceEvidenceService.Evidence.FILE_MODIFIED);

        mergeService.mergeTask(PROJECT_ID, 300L, FindingMergeCompleteness.complete());

        assertEquals(OPEN, dismissed.getStatus(), "人工驳回过，证据没有升级：不再重提");
        assertEquals(0, dismissed.getAbsentCount());
        verify(projectFindingRepository, never()).save(dismissed);

        // 证据升级：落点文件后来被删了 → 重提一次
        reset(evidenceService);
        when(evidenceService.grade(eq(dismissed), any()))
                .thenReturn(FindingAbsenceEvidenceService.Evidence.FILE_DELETED);
        scanWithBaseline(400L, "sha-d", "scope-1");
        mergeService.mergeTask(PROJECT_ID, 400L, FindingMergeCompleteness.complete());

        assertEquals(CANDIDATE, dismissed.getStatus(), "证据升级时重提一次");
    }

    private void enableAutoClose() {
        when(properties.isAutoCloseEnabled()).thenReturn(true);
    }

    /** 登记任务与它的上一个可比任务 200（范围一致、制品不同），该任务不含给定的漏洞。 */
    private AuditTask scanWithBaseline(Long taskId, String artifactSha256, String scopeFingerprint) {
        AuditTask current = taskWith(taskId, artifactSha256, scopeFingerprint);
        current.setStatus(AuditTask.TaskStatus.running);
        when(auditTaskRepository.findById(taskId)).thenReturn(Optional.of(current));
        // 任务带分支：resolvePreviousComparableTask 先走「分支 + 引擎」查询（引擎是归一化后的码）
        lenient().when(auditTaskRepository.findTopByProjectIdAndBranchNameAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                        eq(PROJECT_ID), eq("main"), anyString(), eq(AuditTask.TaskStatus.success), eq(taskId)))
                .thenAnswer(inv -> Optional.of(taskWith(200L, "sha-b", "scope-1")));
        lenient().when(vulnerabilityRepository.findByAuditTaskId(taskId))
                .thenReturn(Collections.<Vulnerability>emptyList());
        return current;
    }

    private void absentInComparableScan(ProjectFinding finding, FindingAbsenceEvidenceService.Evidence evidence) {
        finding.setLastSeenTaskId(200L);
        scanWithBaseline(300L, "sha-c", "scope-1");
        when(evidenceService.grade(eq(finding), any())).thenReturn(evidence);
    }

    private AuditTask taskWith(Long id, String artifactSha256, String scopeFingerprint) {
        AuditTask task = task(id);
        task.setBranchName("main");
        task.setArtifactSha256(artifactSha256);
        task.setScopeFingerprint(scopeFingerprint);
        return task;
    }

    // ───────────────────────── helpers ─────────────────────────

    private AuditTask task(Long id) {
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project);
        task.setEngine(ENGINE);
        task.setStatus(AuditTask.TaskStatus.success);
        return task;
    }

    /** 登记一次扫描任务的快照，并让「上一个可比任务」可解析。 */
    private void scan(Long taskId, Long previousTaskId, List<Vulnerability> rows) {
        lenient().when(auditTaskRepository.findById(taskId)).thenReturn(Optional.of(task(taskId)));
        if (previousTaskId != null) {
            lenient().when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                            eq(PROJECT_ID), anyString(), eq(AuditTask.TaskStatus.success), eq(taskId)))
                    .thenReturn(Optional.of(task(previousTaskId)));
        }
        lenient().when(vulnerabilityRepository.findByAuditTaskId(taskId)).thenReturn(rows);
    }

    /** 让回填判定该任务存在且还有（或没有）未关联的行。 */
    private void unmergedRows(Long taskId, long unmerged) {
        lenient().when(auditTaskRepository.existsById(taskId)).thenReturn(true);
        lenient().when(vulnerabilityRepository.countByAuditTaskIdAndDiffStatusIsNull(taskId))
                .thenReturn(unmerged);
        lenient().when(componentVulnerabilityRepository.countByAuditTaskIdAndDiffStatusIsNull(taskId))
                .thenReturn(0L);
    }

    private Vulnerability row(String file, String line, String method) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setProject(project);
        vulnerability.setFile(file);
        vulnerability.setLine(line);
        vulnerability.setMethodName(method);
        vulnerability.setType("INJECTION");
        vulnerability.setSlink("rule-sql");
        vulnerability.setSeverity("HIGH");
        vulnerability.setStatus(OPEN);
        return vulnerability;
    }

    /** 预置一条台账（等价于更早的扫描已经合并过）。 */
    private ProjectFinding seed(String file, String line, String method, String status) {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(++idSeq);
        finding.setProject(project);
        finding.setKind("sast");
        finding.setFingerprint(fingerprintService.sastFingerprintV3(
                PROJECT_ID, row(file, line, method)));
        finding.setStatus(status);
        finding.setSeverity("HIGH");
        finding.setTitle("seed");
        ledger.put(finding.getId(), finding);
        return finding;
    }
}
