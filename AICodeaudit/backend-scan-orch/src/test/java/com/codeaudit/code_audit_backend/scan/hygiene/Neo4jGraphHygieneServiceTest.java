package com.codeaudit.code_audit_backend.scan.hygiene;

import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.neo4j.repository.CPGNeo4jNodeRepository;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.neo4j.repository.PhpSemanticGraphRepository;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import com.codeaudit.code_audit_backend.model.PhpGraphSnapshot;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.PhpGraphSnapshotRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphBuildStateService;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Neo4jGraphHygieneServiceTest {

    @Mock
    private MethodRepository methodRepository;
    @Mock
    private CPGNeo4jNodeRepository cpgNeo4jNodeRepository;
    @Mock
    private PhpSemanticGraphRepository phpSemanticGraphRepository;
    @Mock
    private PhpGraphSnapshotRepository phpGraphSnapshotRepository;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private ProjectConfigRepository projectConfigRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private MethodCallGraphService methodCallGraphService;
    @Mock
    private CallGraphBuildStateService callGraphBuildStateService;
    @Mock
    private CPGParserEngine cpgParserEngine;

    private Neo4jGraphHygieneService service;

    @BeforeEach
    void setUp() {
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        service = new Neo4jGraphHygieneService(
                methodRepository, cpgNeo4jNodeRepository, phpSemanticGraphRepository,
                phpGraphSnapshotRepository, projectRepository, projectConfigRepository,
                auditTaskRepository, guard, methodCallGraphService,
                callGraphBuildStateService, cpgParserEngine);
    }

    private Project project(Long id) {
        Project project = new Project();
        project.setId(id);
        return project;
    }

    private ProjectConfig config(String status, String buildId, LocalDateTime startedAt) {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphBuildStatus(status);
        config.setCallGraphBuildId(buildId);
        config.setCallGraphBuildStartedAt(startedAt);
        return config;
    }

    // ---------------------------------------------------------------- pending 清扫判定矩阵

    @Test
    void pendingSkippedWhenProjectHasActiveTask() {
        when(methodRepository.findProjectIdsWithPendingBuild()).thenReturn(Arrays.asList(7L));
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(7L), anyList()))
                .thenReturn(true);

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepPendingBuilds(60, result);

        assertEquals(1, result.getPendingProjectsConsidered());
        assertEquals(0, result.getPendingBuildsRolledBack());
        assertEquals(0, result.getPendingProjectsSwept());
        verify(methodCallGraphService, never()).rollbackProjectGraphBuild(anyLong(), any());
    }

    @Test
    void pendingSkippedWhenRunningBuildWithinStaleWindow() {
        when(methodRepository.findProjectIdsWithPendingBuild()).thenReturn(Arrays.asList(7L));
        when(methodRepository.findPendingGraphBuildIds(7L)).thenReturn(Arrays.asList("project-7-a"));
        when(methodRepository.findPendingGraphBuildIdsOnRelationships(7L))
                .thenReturn(Collections.emptyList());
        when(projectConfigRepository.findByProjectId(7L))
                .thenReturn(config("running", "project-7-a", LocalDateTime.now().minusMinutes(5)));

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepPendingBuilds(60, result);

        assertEquals(0, result.getPendingBuildsRolledBack());
        verify(callGraphBuildStateService, never()).markFailed(anyLong(), any(), any());
        verify(methodCallGraphService, never()).rollbackProjectGraphBuild(anyLong(), any());
    }

    @Test
    void staleRunningCrashIsMarkedFailedThenSwept() {
        when(methodRepository.findProjectIdsWithPendingBuild()).thenReturn(Arrays.asList(7L));
        when(methodRepository.findPendingGraphBuildIds(7L)).thenReturn(Arrays.asList("project-7-a"));
        when(methodRepository.findPendingGraphBuildIdsOnRelationships(7L))
                .thenReturn(Arrays.asList("project-7-b"));
        when(projectConfigRepository.findByProjectId(7L))
                .thenReturn(config("running", "project-7-a", LocalDateTime.now().minusHours(2)));

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepPendingBuilds(60, result);

        verify(callGraphBuildStateService).markFailed(eq(7L), eq("project-7-a"), any());
        verify(methodCallGraphService).rollbackProjectGraphBuild(7L, "project-7-a");
        verify(methodCallGraphService).rollbackProjectGraphBuild(7L, "project-7-b");
        assertEquals(2, result.getPendingBuildsRolledBack());
        assertEquals(1, result.getStaleRunningMarkedFailed());
        assertEquals(1, result.getPendingProjectsSwept());
    }

    @Test
    void failedBuildIsSweptWithoutMarkingFailedAgain() {
        when(methodRepository.findProjectIdsWithPendingBuild()).thenReturn(Arrays.asList(7L));
        when(methodRepository.findPendingGraphBuildIds(7L)).thenReturn(Arrays.asList("project-7-a"));
        when(methodRepository.findPendingGraphBuildIdsOnRelationships(7L))
                .thenReturn(Collections.emptyList());
        when(projectConfigRepository.findByProjectId(7L))
                .thenReturn(config("failed", "project-7-a", LocalDateTime.now().minusHours(1)));

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepPendingBuilds(60, result);

        verify(callGraphBuildStateService, never()).markFailed(anyLong(), any(), any());
        verify(methodCallGraphService).rollbackProjectGraphBuild(7L, "project-7-a");
        assertEquals(1, result.getPendingBuildsRolledBack());
    }

    @Test
    void lockConflictSkipsProjectWithoutFailingRound() throws Exception {
        when(methodRepository.findProjectIdsWithPendingBuild()).thenReturn(Arrays.asList(7L));
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        Neo4jGraphHygieneService lockedService = new Neo4jGraphHygieneService(
                methodRepository, cpgNeo4jNodeRepository, phpSemanticGraphRepository,
                phpGraphSnapshotRepository, projectRepository, projectConfigRepository,
                auditTaskRepository, guard, methodCallGraphService,
                callGraphBuildStateService, cpgParserEngine);
        // 同线程 ReentrantLock 可重入，锁冲突必须在另一线程持有项目锁来构造
        try (ProjectGraphMutationGuard.Lease ignored = guard.acquireProject(7L)) {
            ExecutorService executor = Executors.newSingleThreadExecutor();
            try {
                Future<HygieneSweepResult> future = executor.submit(() -> {
                    HygieneSweepResult result = new HygieneSweepResult();
                    lockedService.sweepPendingBuilds(60, result);
                    return result;
                });
                HygieneSweepResult result = future.get(5, TimeUnit.SECONDS);
                assertEquals(1, result.getPendingProjectsConsidered());
                assertEquals(0, result.getPendingBuildsRolledBack());
            } finally {
                executor.shutdownNow();
            }
        }
        verify(methodCallGraphService, never()).rollbackProjectGraphBuild(anyLong(), any());
    }

    // ---------------------------------------------------------------- 孤儿图回收

    @Test
    void orphanProjectGraphIsPurgedAcrossAllLabels() {
        when(methodRepository.findProjectIds()).thenReturn(Arrays.asList(1L, 99L));
        when(cpgNeo4jNodeRepository.findProjectIds()).thenReturn(Arrays.asList(2L));
        when(phpSemanticGraphRepository.findProjectIds()).thenReturn(Arrays.asList(2L, 99L));
        when(projectRepository.findAll()).thenReturn(Arrays.asList(project(1L), project(2L)));

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepOrphanGraphs(result);

        verify(cpgParserEngine).clearCPG(99L);
        verify(cpgParserEngine, never()).clearCPG(1L);
        verify(cpgParserEngine, never()).clearCPG(2L);
        assertEquals(1, result.getOrphanProjectsPurged());
    }

    @Test
    void orphanSweepSkippedWhenAnyScanIsActive() {
        when(methodRepository.findProjectIds()).thenReturn(Arrays.asList(99L));
        when(cpgNeo4jNodeRepository.findProjectIds()).thenReturn(Collections.emptyList());
        when(phpSemanticGraphRepository.findProjectIds()).thenReturn(Collections.emptyList());
        when(projectRepository.findAll()).thenReturn(Collections.emptyList());
        when(auditTaskRepository.existsByStatusIn(anyList())).thenReturn(true);

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepOrphanGraphs(result);

        assertNotNull(result.getOrphanSweepSkippedReason());
        verify(cpgParserEngine, never()).clearCPG(anyLong());
    }

    // ---------------------------------------------------------------- PHP 快照裁剪

    private PhpGraphSnapshot snapshot(Long id, LocalDateTime createdAt) {
        PhpGraphSnapshot snapshot = new PhpGraphSnapshot();
        snapshot.setId(id);
        snapshot.setProjectId(1L);
        snapshot.setBuildId("build-" + id);
        snapshot.setNodeCount(1);
        snapshot.setEdgeCount(1);
        snapshot.setSnapshotJson("{}");
        snapshot.setCreatedAt(createdAt);
        return snapshot;
    }

    @Test
    void snapshotPruneDeletesOnlyBeyondKeepAndRetention() {
        when(phpGraphSnapshotRepository.findDistinctProjectIds()).thenReturn(Arrays.asList(1L));
        when(projectRepository.findAll()).thenReturn(Arrays.asList(project(1L)));
        when(phpGraphSnapshotRepository.findByProjectIdOrderByCreatedAtDesc(1L))
                .thenReturn(Arrays.asList(
                        snapshot(1L, LocalDateTime.now().minusDays(1)),
                        snapshot(2L, LocalDateTime.now().minusDays(10)),
                        snapshot(3L, LocalDateTime.now().minusDays(40))));

        HygieneSweepResult result = new HygieneSweepResult();
        service.prunePhpGraphSnapshots(30, 2, result);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<Long>> captor = ArgumentCaptor.forClass((Class) List.class);
        verify(phpGraphSnapshotRepository).deleteAllById(captor.capture());
        assertEquals(Arrays.asList(3L), captor.getValue());
        assertEquals(1, result.getSnapshotsDeleted());
    }

    @Test
    void snapshotsOfDeletedProjectAreFullyCleared() {
        when(phpGraphSnapshotRepository.findDistinctProjectIds()).thenReturn(Arrays.asList(9L));
        when(projectRepository.findAll()).thenReturn(Collections.emptyList());
        when(phpGraphSnapshotRepository.findByProjectIdOrderByCreatedAtDesc(9L))
                .thenReturn(new ArrayList<>(Arrays.asList(
                        snapshot(11L, LocalDateTime.now().minusDays(1)),
                        snapshot(12L, LocalDateTime.now().minusDays(2)))));

        HygieneSweepResult result = new HygieneSweepResult();
        service.prunePhpGraphSnapshots(30, 2, result);

        verify(phpGraphSnapshotRepository).deleteAllById(Arrays.asList(11L, 12L));
        assertEquals(2, result.getSnapshotsDeleted());
    }

    @Test
    void snapshotPruneDisabledWhenKeepIsZero() {
        HygieneSweepResult result = new HygieneSweepResult();
        service.prunePhpGraphSnapshots(30, 0, result);
        verify(phpGraphSnapshotRepository, never()).findDistinctProjectIds();
        assertTrue(result.getSnapshotsDeleted() == 0);
    }

    // ---------------------------------------------------------------- 冷图驱逐

    private void stubGraphProjects(Long... projectIds) {
        when(methodRepository.findProjectIds()).thenReturn(Arrays.asList(projectIds));
        when(cpgNeo4jNodeRepository.findProjectIds()).thenReturn(Collections.emptyList());
        when(phpSemanticGraphRepository.findProjectIds()).thenReturn(Collections.emptyList());
    }

    @Test
    void coldEvictDisabledWhenDaysIsZero() {
        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepColdGraphs(0, result);
        verify(methodRepository, never()).findProjectIds();
        assertEquals(0, result.getEvictedProjects());
    }

    @Test
    void coldProjectIsEvictedWithGraphAndSnapshots() {
        stubGraphProjects(7L);
        Project live = project(7L);
        when(projectRepository.findAll()).thenReturn(Arrays.asList(live));
        when(auditTaskRepository.findLastEndTimeByProjectId(7L))
                .thenReturn(LocalDateTime.now().minusDays(100));
        when(auditTaskRepository.findLastStartTimeByProjectId(7L)).thenReturn(null);
        when(projectConfigRepository.findByProjectId(7L))
                .thenReturn(config("success", "project-7-a", null));

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepColdGraphs(90, result);

        verify(cpgParserEngine).clearCPG(7L);
        verify(phpGraphSnapshotRepository).deleteByProjectId(7L);
        verify(callGraphBuildStateService).markEvicted(eq(7L), any());
        assertEquals(1, result.getEvictedProjects());
    }

    @Test
    void recentlyActiveProjectIsNotEvicted() {
        stubGraphProjects(7L);
        when(projectRepository.findAll()).thenReturn(Arrays.asList(project(7L)));
        when(auditTaskRepository.findLastEndTimeByProjectId(7L))
                .thenReturn(LocalDateTime.now().minusDays(5));

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepColdGraphs(90, result);

        verify(cpgParserEngine, never()).clearCPG(anyLong());
        verify(callGraphBuildStateService, never()).markEvicted(anyLong(), any());
        assertEquals(0, result.getEvictedProjects());
    }

    @Test
    void neverScannedProjectFallsBackToCreateTime() {
        stubGraphProjects(7L);
        Project live = project(7L);
        live.setCreateTime(LocalDateTime.now().minusDays(200));
        when(projectRepository.findAll()).thenReturn(Arrays.asList(live));
        when(auditTaskRepository.findLastEndTimeByProjectId(7L)).thenReturn(null);
        when(auditTaskRepository.findLastStartTimeByProjectId(7L)).thenReturn(null);
        when(projectConfigRepository.findByProjectId(7L)).thenReturn(null);

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepColdGraphs(90, result);

        verify(cpgParserEngine).clearCPG(7L);
        assertEquals(1, result.getEvictedProjects());
    }

    @Test
    void orphanGraphIsLeftToOrphanSweepNotColdEvict() {
        stubGraphProjects(99L);
        when(projectRepository.findAll()).thenReturn(Collections.emptyList());

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepColdGraphs(90, result);

        verify(cpgParserEngine, never()).clearCPG(anyLong());
        assertEquals(0, result.getEvictedProjects());
    }

    @Test
    void runningBuildIsNotEvictedEvenWhenCold() {
        stubGraphProjects(7L);
        when(projectRepository.findAll()).thenReturn(Arrays.asList(project(7L)));
        when(auditTaskRepository.findLastEndTimeByProjectId(7L))
                .thenReturn(LocalDateTime.now().minusDays(100));
        when(auditTaskRepository.findLastStartTimeByProjectId(7L)).thenReturn(null);
        when(projectConfigRepository.findByProjectId(7L))
                .thenReturn(config("running", "project-7-a", LocalDateTime.now()));

        HygieneSweepResult result = new HygieneSweepResult();
        service.sweepColdGraphs(90, result);

        verify(cpgParserEngine, never()).clearCPG(anyLong());
        verify(callGraphBuildStateService, never()).markEvicted(anyLong(), any());
    }

    // ---------------------------------------------------------------- 图数据盘点

    @Test
    void graphInventoryAggregatesCountsAndMetadata() {
        Map<String, Object> methodCount = new HashMap<>();
        methodCount.put("projectId", 1L);
        methodCount.put("cnt", 10L);
        Map<String, Object> callsCount = new HashMap<>();
        callsCount.put("projectId", 1L);
        callsCount.put("cnt", 25L);
        Map<String, Object> phpCount = new HashMap<>();
        phpCount.put("projectId", 2L);
        phpCount.put("cnt", 4L);
        when(methodRepository.countMethodsGroupByProject()).thenReturn(Arrays.asList(methodCount));
        when(methodRepository.countCallsGroupByProject()).thenReturn(Arrays.asList(callsCount));
        when(phpSemanticGraphRepository.countSemanticNodesGroupByProject())
                .thenReturn(Arrays.asList(phpCount));
        when(cpgNeo4jNodeRepository.countNodesGroupByProject()).thenReturn(Collections.emptyList());

        Project live = project(1L);
        live.setName("demo");
        when(projectRepository.findAll()).thenReturn(Arrays.asList(live));
        ProjectConfig config = config("success", "project-1-a", null);
        when(projectConfigRepository.findAll()).thenReturn(Arrays.asList(config));
        // ProjectConfig.projectId 需要设置用于关联
        config.setProjectId(1L);
        when(auditTaskRepository.findLastEndTimeByProjectId(1L))
                .thenReturn(LocalDateTime.now().minusDays(3));
        when(auditTaskRepository.findLastStartTimeByProjectId(1L)).thenReturn(null);

        Map<String, Object> inventory = service.graphInventory();

        List<Map<String, Object>> rows = (List<Map<String, Object>>) inventory.get("projects");
        assertEquals(2, rows.size());
        Map<String, Object> row1 = rows.get(0);
        assertEquals(1L, row1.get("projectId"));
        assertEquals("demo", row1.get("projectName"));
        assertEquals(Boolean.FALSE, row1.get("orphan"));
        assertEquals(10L, row1.get("methodCount"));
        assertEquals(25L, row1.get("callsEdgeCount"));
        assertEquals("success", row1.get("callGraphBuildStatus"));
        Map<String, Object> row2 = rows.get(1);
        assertEquals(Boolean.TRUE, row2.get("orphan"));
        Map<String, Object> totals = (Map<String, Object>) inventory.get("totals");
        assertEquals(2, totals.get("projects"));
        assertEquals(10L, totals.get("methodCount"));
        assertEquals(25L, totals.get("callsEdgeCount"));
        assertEquals(4L, totals.get("phpSemanticNodeCount"));
    }
}
