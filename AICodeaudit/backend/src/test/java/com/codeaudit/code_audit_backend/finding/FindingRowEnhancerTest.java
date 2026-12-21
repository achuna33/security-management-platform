package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService.TaintPathStats;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.never;

/**
 * 台账轻量行增强（结果体验重做）：代表快照行取最新任务、chainCount 数全部快照行、
 * 路径统计与输入源标记取不到留 null、负责人用户名批量解析；查询次数固定，不随行数增长（无 N+1）。
 */
@ExtendWith(MockitoExtension.class)
class FindingRowEnhancerTest {

    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private UserRepository userRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ProjectConfigService projectConfigService;

    private FindingRowEnhancer enhancer;

    @BeforeEach
    void setUp() {
        enhancer = new FindingRowEnhancer(vulnerabilityRepository, vulnerabilityService, userRepository,
                auditTaskRepository, projectConfigService);
    }

    @Test
    void representativeIsTheRowOfTheLatestTask_lowestIdWithinThatTask() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(
                row(1L, 11L, "SQL_INJECTION", "CANDIDATE", true, 0.45, "unchanged", 300L),
                row(1L, 12L, "SQL_INJECTION", "PROVEN", true, 0.92, "added", 500L),
                // 同一任务两条：取 id 最小的一条做代表（与发现列表按 finding 折叠的约定一致）
                row(1L, 10L, "SQL_INJECTION", "SANITIZED", false, 0.30, "unchanged", 500L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());

        Map<Long, FindingSnapshotFacts> facts = enhancer.snapshotFacts(Collections.singletonList(1L));

        FindingSnapshotFacts factsOfOne = facts.get(1L);
        assertEquals(Long.valueOf(10L), factsOfOne.getSnapshotId());
        assertEquals("SANITIZED", factsOfOne.getEngineVerdict());
        assertEquals(Boolean.FALSE, factsOfOne.getHit());
        assertEquals(Double.valueOf(0.30), factsOfOne.getConfidenceScore());
        assertEquals("unchanged", factsOfOne.getDiffStatus());
        assertEquals(Integer.valueOf(3), factsOfOne.getChainCount());
        assertFalse(factsOfOne.isRequiresLlmScreening());
    }

    @Test
    void patrolRowsWithoutATaskRankAfterEveryTaskRow() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(
                row(2L, 21L, "IDOR", null, null, null, "added", null),
                row(2L, 22L, "IDOR", "CANDIDATE", true, 0.4, "unchanged", 77L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());

        FindingSnapshotFacts factsOfOne = enhancer.snapshotFacts(Collections.singletonList(2L)).get(2L);

        assertEquals(Long.valueOf(22L), factsOfOne.getSnapshotId(), "有任务的行先于无任务的巡检行");
        assertEquals("CANDIDATE", factsOfOne.getEngineVerdict());
    }

    @Test
    void anyChainRowRequiringLlmScreeningFlagsTheFinding() {
        // 与发现看板同口径：SAST 来源（存量行来源为空）的控制范式行命中；巡检来源的同类行与污点型不命中
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(
                row(3L, 31L, "IDOR", "CANDIDATE", null, null, null, 77L),
                row(4L, 41L, "IDOR", "CANDIDATE", null, null, null, 77L),
                row(5L, 51L, "SQL_INJECTION", "PROVEN", true, 0.9, null, 77L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any())).thenReturn(Arrays.asList(
                new Object[]{3L, "IDOR — 越权访问漏洞", null},
                new Object[]{4L, "IDOR", "LLM"},
                new Object[]{5L, "SQL_INJECTION", "SAST"}));

        Map<Long, FindingSnapshotFacts> facts = enhancer.snapshotFacts(Arrays.asList(3L, 4L, 5L));

        assertTrue(facts.get(3L).isRequiresLlmScreening());
        assertFalse(facts.get(4L).isRequiresLlmScreening());
        assertFalse(facts.get(5L).isRequiresLlmScreening());
    }

    @Test
    void findingsWithoutSnapshotRowsStayNullInsteadOfInventingDefaults() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        ProjectFindingDTO row = new ProjectFindingDTO();
        row.setId(9L);
        row.setStatus("fixed_candidate");

        enhancer.enrich(Collections.singletonList(row));

        assertNull(row.getSnapshotId());
        assertNull(row.getChainCount(), "没有快照行时不数成 0：前端据此隐藏路径数");
        assertNull(row.getEngineVerdict());
        assertNull(row.getVulnType());
        assertNull(row.getPathTotal());
        assertNull(row.getInputSourceMark());
        assertEquals(Boolean.FALSE, row.getRequiresLlmScreening());
        // 没有代表行就不去解析路径统计
        verify(vulnerabilityService, times(0)).resolveTaintPathStats(any());
        verify(userRepository, times(0)).findAllById(any());
    }

    @Test
    void enrichUsesAConstantNumberOfQueriesRegardlessOfRowCount() {
        List<Object[]> ledgerRows = new ArrayList<Object[]>();
        List<ProjectFindingDTO> rows = new ArrayList<ProjectFindingDTO>();
        for (long id = 1; id <= 120; id++) {
            ledgerRows.add(row(id, 1000 + id, "SQL_INJECTION", "PROVEN", true, 0.9, "added", 500L));
            ProjectFindingDTO dto = new ProjectFindingDTO();
            dto.setId(id);
            dto.setAssigneeUserId(id % 2 == 0 ? 77L : null);
            rows.add(dto);
        }
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(ledgerRows);
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        Map<Long, TaintPathStats> stats = new HashMap<Long, TaintPathStats>();
        stats.put(1003L, new TaintPathStats(5, 3, 3, "WEB"));
        when(vulnerabilityService.resolveTaintPathStats(any())).thenReturn(stats);
        User alice = new User();
        alice.setId(77L);
        alice.setUsername("alice");
        when(userRepository.findAllById(anyCollection())).thenReturn(Collections.singletonList(alice));

        enhancer.enrich(rows);

        // 120 行：快照行投影 1 次、甄别投影 1 次、路径统计 1 次、用户名 1 次——与行数无关
        verify(vulnerabilityRepository, times(1)).findLedgerRowsByFindingIds(any());
        verify(vulnerabilityRepository, times(1)).findScreeningRowsByFindingIds(any());
        verify(vulnerabilityService, times(1)).resolveTaintPathStats(any());
        verify(userRepository, times(1)).findAllById(anyCollection());

        ProjectFindingDTO third = rows.get(2);
        assertEquals(Long.valueOf(1003L), third.getSnapshotId());
        assertEquals("SQL_INJECTION", third.getVulnType());
        assertEquals("PROVEN", third.getEngineVerdict());
        assertEquals(Double.valueOf(0.9), third.getConfidenceScore());
        assertEquals("added", third.getDiffStatus());
        assertEquals(Integer.valueOf(1), third.getChainCount());
        assertEquals(Integer.valueOf(5), third.getPathTotal());
        assertEquals(Integer.valueOf(3), third.getPathCompleted());
        assertEquals("WEB", third.getInputSourceMark());
        assertNull(third.getAssigneeName(), "没有负责人就没有用户名");
        // 没有证据的行：路径统计与输入源标记保持 null（不伪造 UNKNOWN 或单路径）
        ProjectFindingDTO fourth = rows.get(3);
        assertNull(fourth.getPathTotal());
        assertNull(fourth.getInputSourceMark());
        assertEquals("alice", fourth.getAssigneeName());
        assertEquals(Long.valueOf(1004L), fourth.getSnapshotId());
    }

    @Test
    void largeIdSetsAreQueriedInChunks() {
        List<Long> ids = new ArrayList<Long>();
        for (long id = 1; id <= 1201; id++) {
            ids.add(id);
        }
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());

        Map<Long, FindingSnapshotFacts> facts = enhancer.snapshotFacts(ids);

        assertEquals(1201, facts.size());
        verify(vulnerabilityRepository, times(3)).findLedgerRowsByFindingIds(any());
        verify(vulnerabilityRepository, times(3)).findScreeningRowsByFindingIds(any());
    }

    @Test
    void emptyPageSkipsEveryLookup() {
        enhancer.enrich(new ArrayList<ProjectFindingDTO>());
        enhancer.enrich(null);

        verify(vulnerabilityRepository, times(0)).findLedgerRowsByFindingIds(any());
        verify(vulnerabilityRepository, times(0)).findScreeningRowsByFindingIds(any());
        verify(vulnerabilityService, times(0)).resolveTaintPathStats(any());
        verify(userRepository, times(0)).findAllById(anyCollection());
        verify(auditTaskRepository, times(0)).findIdAndArtifactSha256ByIdIn(any());
    }

    @Test
    void conclusionIsNotStaleWhenBothTasksScannedTheSameArtifact() {
        // PHP 任务 733 审的结论，Node 扇出任务 734 又报了一次：同一个包，不算过期
        ProjectFindingDTO row = auditedRow(23680L, 733L, 734L);
        when(auditTaskRepository.findIdAndArtifactSha256ByIdIn(any())).thenReturn(Arrays.asList(
                new Object[]{733L, "1163c106"}, new Object[]{734L, "1163c106"}));

        enhancer.enrich(Collections.singletonList(row));

        assertEquals(Boolean.FALSE, row.getConclusionStale());
        verify(auditTaskRepository, times(1)).findIdAndArtifactSha256ByIdIn(any());
    }

    @Test
    void conclusionIsStaleWhenTheArtifactChanged() {
        ProjectFindingDTO changed = auditedRow(1L, 488L, 500L);
        ProjectFindingDTO newerConclusion = auditedRow(3L, 500L, 488L);
        ProjectFindingDTO noAuditedTask = auditedRow(4L, null, 500L);
        when(auditTaskRepository.findIdAndArtifactSha256ByIdIn(any())).thenReturn(Arrays.asList(
                new Object[]{488L, "aaa"}, new Object[]{500L, "bbb"}));

        enhancer.enrich(Arrays.asList(changed, newerConclusion, noAuditedTask));

        assertEquals(Boolean.TRUE, changed.getConclusionStale(), "换了代码包才是真的过期");
        assertEquals(Boolean.FALSE, newerConclusion.getConclusionStale(), "结论基于的任务更新：不过期");
        assertNull(noAuditedTask.getConclusionStale(), "取不到结论所基于的任务：不判");
        // 当页的任务号只查一次，与行数无关
        verify(auditTaskRepository, times(1)).findIdAndArtifactSha256ByIdIn(any());
    }

    @Test
    void staleFallsBackToTaskIdsWhenAnArtifactHashIsMissing() {
        ProjectFindingDTO row = auditedRow(5L, 488L, 500L);
        when(auditTaskRepository.findIdAndArtifactSha256ByIdIn(any())).thenReturn(Collections.singletonList(
                new Object[]{488L, "aaa"}));

        enhancer.enrich(Collections.singletonList(row));

        assertEquals(Boolean.TRUE, row.getConclusionStale(), "取不到 500 的包哈希就不豁免，按任务号判");
    }

    @Test
    void rowsWithoutAnyTaskIdSkipTheHashLookup() {
        ProjectFindingDTO row = new ProjectFindingDTO();
        row.setId(6L);

        enhancer.enrich(Collections.singletonList(row));

        assertNull(row.getConclusionStale());
        verify(auditTaskRepository, times(0)).findIdAndArtifactSha256ByIdIn(any());
    }

    @Test
    void hashLookupFailureLeavesConclusionStaleNullInsteadOfFailingTheRequest() {
        ProjectFindingDTO row = auditedRow(7L, 488L, 500L);
        when(auditTaskRepository.findIdAndArtifactSha256ByIdIn(any()))
                .thenThrow(new IllegalStateException("db down"));

        enhancer.enrich(Collections.singletonList(row));

        assertNull(row.getConclusionStale());
    }

    @Test
    void representativePrefersTheRowOfTheLedgerTaskOfTheConfiguredEngine() {
        // 现网 #23680：PHP 任务 733 的 #162693 和 Node 扇出任务 734 的 #162698 是同一条台账；项目配置的是 PHP
        stubLedgerRows();
        ProjectFindingDTO row = auditedRow(23680L, null, null);
        row.setProjectId(64L);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setEngine("PHP_SAST");
        when(projectConfigService.getProjectConfigByProjectId(64L)).thenReturn(config);
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                eq(64L), eq("PHP_SAST"), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN)))
                .thenReturn(Optional.of(task(733L)));

        enhancer.enrich(Collections.singletonList(row));

        assertEquals(Long.valueOf(162693L), row.getSnapshotId(), "代表行取台账口径任务（PHP 733）里的那一行");
        assertEquals(Integer.valueOf(2), row.getChainCount(), "快照行数照旧数全部");
        // 不去查不限引擎的任务：配置引擎的任务已经取到
        verify(auditTaskRepository, never()).findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                any(), any(), any());
    }

    @Test
    void representativeFallsBackToTheLatestTaskWhenTheLedgerTaskHasNoRowForTheFinding() {
        // 台账口径任务 733 里没有这条台账的行（只在扇出任务 735 里有）：仍按最新任务取
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Collections.singletonList(
                row(7L, 162698L, "HARDCODED_SECRET", "CANDIDATE", true, 0.5, "added", 735L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        ProjectFindingDTO row = auditedRow(7L, null, null);
        row.setProjectId(64L);
        when(projectConfigService.getProjectConfigByProjectId(64L)).thenReturn(null);
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                eq(64L), eq("INTERNAL"), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN)))
                .thenReturn(Optional.of(task(733L)));

        enhancer.enrich(Collections.singletonList(row));

        assertEquals(Long.valueOf(162698L), row.getSnapshotId());
    }

    @Test
    void ledgerTaskFallsBackToAnyEngineWhenTheConfiguredEngineHasNoSuccessfulTask() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(
                row(8L, 81L, "IDOR", "CANDIDATE", true, 0.5, "unchanged", 700L),
                row(8L, 82L, "IDOR", "CANDIDATE", true, 0.6, "added", 735L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        ProjectFindingDTO row = auditedRow(8L, null, null);
        row.setProjectId(64L);
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                any(), any(), any(), any())).thenReturn(Optional.<AuditTask>empty());
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                eq(64L), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN)))
                .thenReturn(Optional.of(task(700L)));

        enhancer.enrich(Collections.singletonList(row));

        assertEquals(Long.valueOf(81L), row.getSnapshotId(), "不限引擎的最近成功任务是 700：取它的行");
    }

    @Test
    void ledgerTaskIsResolvedOncePerProjectNotPerRow() {
        stubLedgerRows();
        List<ProjectFindingDTO> rows = new ArrayList<ProjectFindingDTO>();
        for (long id = 1; id <= 30; id++) {
            ProjectFindingDTO row = auditedRow(id, null, null);
            row.setProjectId(64L);
            rows.add(row);
        }
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                any(), any(), any(), any())).thenReturn(Optional.of(task(733L)));

        enhancer.enrich(rows);

        verify(projectConfigService, times(1)).getProjectConfigByProjectId(64L);
        verify(auditTaskRepository, times(1)).findTopByProjectIdAndEngineAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                any(), any(), any(), any());
    }

    @Test
    void rowsWithoutAProjectKeepTheLatestTaskRuleAndSkipTheLedgerTaskLookup() {
        stubLedgerRows();
        ProjectFindingDTO row = auditedRow(23680L, null, null);

        enhancer.enrich(Collections.singletonList(row));

        assertEquals(Long.valueOf(162698L), row.getSnapshotId(), "不知道项目就没法定台账口径任务：按最新任务取");
        verify(projectConfigService, never()).getProjectConfigByProjectId(any());
        verify(auditTaskRepository, never()).findTopByProjectIdAndEngineAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                any(), any(), any(), any());
    }

    @Test
    void ledgerTaskLookupFailureKeepsTheLatestTaskRule() {
        stubLedgerRows();
        ProjectFindingDTO row = auditedRow(23680L, null, null);
        row.setProjectId(64L);
        when(projectConfigService.getProjectConfigByProjectId(64L)).thenThrow(new IllegalStateException("config down"));

        enhancer.enrich(Collections.singletonList(row));

        assertEquals(Long.valueOf(162698L), row.getSnapshotId());
    }

    @Test
    void snapshotFactsWithoutLedgerTasksKeepsTheLatestTaskRule() {
        stubLedgerRows();

        FindingSnapshotFacts facts = enhancer.snapshotFacts(Collections.singletonList(23680L)).get(23680L);

        assertEquals(Long.valueOf(162698L), facts.getSnapshotId());
    }

    @Test
    void representativeRowPrefersTheLedgerTaskThenRecency() {
        Object[] lowerIdInScope = row(1L, 11L, "A", "CANDIDATE", true, 0.5, "unchanged", 733L);
        Object[] higherIdInScope = row(1L, 12L, "A", "CANDIDATE", true, 0.6, "added", 733L);
        Object[] latestOutOfScope = row(1L, 13L, "A", "CANDIDATE", true, 0.7, "added", 734L);

        assertSame(higherIdInScope, FindingRowEnhancer.representativeRow(latestOutOfScope, higherIdInScope, 733L));
        assertSame(lowerIdInScope, FindingRowEnhancer.representativeRow(higherIdInScope, lowerIdInScope, 733L), "范围内仍按新旧：id 小者在前");
        assertSame(latestOutOfScope, FindingRowEnhancer.representativeRow(lowerIdInScope, latestOutOfScope, null), "没给口径任务：最新任务优先");
        assertSame(latestOutOfScope, FindingRowEnhancer.representativeRow(lowerIdInScope, latestOutOfScope, 700L), "口径任务里没有行：最新任务优先");
    }

    private void stubLedgerRows() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(
                row(23680L, 162693L, "HARDCODED_CREDENTIALS", "CANDIDATE", true, 0.5, "unchanged", 733L),
                row(23680L, 162698L, "HARDCODED_SECRET", "CANDIDATE", true, 0.5, "unchanged", 734L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
    }

    private static AuditTask task(Long id) {
        AuditTask task = new AuditTask();
        task.setId(id);
        return task;
    }

    private static ProjectFindingDTO auditedRow(Long id, Long auditedTaskId, Long lastSeenTaskId) {
        ProjectFindingDTO row = new ProjectFindingDTO();
        row.setId(id);
        row.setAiAuditedTaskId(auditedTaskId);
        row.setLastSeenTaskId(lastSeenTaskId);
        return row;
    }

    @Test
    void enrichmentFailureLeavesFieldsNullInsteadOfFailingTheRequest() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any()))
                .thenThrow(new IllegalStateException("db down"));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        ProjectFindingDTO row = new ProjectFindingDTO();
        row.setId(5L);

        enhancer.enrich(Collections.singletonList(row));

        assertNull(row.getSnapshotId());
        assertEquals(Boolean.FALSE, row.getRequiresLlmScreening());
    }

    private static Object[] row(Long findingId, Long id, String type, String proofStatus, Boolean hit,
                                Double confidence, String diffStatus, Long auditTaskId) {
        return new Object[]{findingId, id, type, proofStatus, hit, confidence, diffStatus, auditTaskId};
    }
}
