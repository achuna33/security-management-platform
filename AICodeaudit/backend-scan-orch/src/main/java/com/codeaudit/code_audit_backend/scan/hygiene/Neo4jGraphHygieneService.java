package com.codeaudit.code_audit_backend.scan.hygiene;

import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.neo4j.repository.CPGNeo4jNodeRepository;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.neo4j.repository.PhpSemanticGraphRepository;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.model.PhpGraphSnapshot;
import com.codeaudit.code_audit_backend.repository.PhpGraphSnapshotRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphBuildStateService;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Neo4j 图数据治理：pending 半成品清扫、孤儿图回收、PHP 图快照裁剪。
 *
 * <p>三个子任务各自独立 try/catch，互不阻断：
 * <ul>
 *   <li><b>pending 清扫</b>——进程崩溃 / 批间取消遗留的 pendingGraphBuildId 半成品。
 *       判定"无构建在进行"后才清理：项目无活跃审计任务（DB 级跨实例检查）+
 *       ProjectConfig 构建状态非 running，或状态 running 但已超出 stale 窗口
 *       （崩溃残留，先补 markFailed 再清）。清理复用
 *       {@link MethodCallGraphService#rollbackProjectGraphBuild}（删 pendingNew=true
 *       节点/边 + 清存量节点 pending 标记）。</li>
 *   <li><b>孤儿图回收</b>——图中有 projectId 但 projects 表已无此行（删项目时
 *       Neo4j 清理 best-effort 失败、或历史遗留）。对账后逐个调
 *       {@link CPGParserEngine#clearCPG} 整图清除（含 Method/CPGNode/PHP 语义层）。</li>
 *   <li><b>PHP 快照裁剪</b>——php_graph_snapshot 每次构建追加一行且无上限：
 *       每项目保留最近 N 份且未超保留期的行，其余删除；项目已删的快照全清。</li>
 * </ul>
 *
 * <p>互斥保护：pending 清扫按项目走 {@link ProjectGraphMutationGuard#acquireProject}
 * 快速失败（锁冲突/活跃任务 → 本轮跳过）；孤儿回收走 {@link ProjectGraphMutationGuard#acquireAll}
 * （要求全库无活跃任务）。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class Neo4jGraphHygieneService {

    private final MethodRepository methodRepository;
    private final CPGNeo4jNodeRepository cpgNeo4jNodeRepository;
    private final PhpSemanticGraphRepository phpSemanticGraphRepository;
    private final PhpGraphSnapshotRepository phpGraphSnapshotRepository;
    private final ProjectRepository projectRepository;
    private final ProjectConfigRepository projectConfigRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final ProjectGraphMutationGuard projectGraphMutationGuard;
    private final MethodCallGraphService methodCallGraphService;
    private final CallGraphBuildStateService callGraphBuildStateService;
    private final CPGParserEngine cpgParserEngine;

    public HygieneSweepResult sweepAll(long pendingStaleMinutes,
                                       int snapshotRetentionDays,
                                       int snapshotKeepPerProject,
                                       int coldEvictDays) {
        HygieneSweepResult result = new HygieneSweepResult();
        try {
            sweepPendingBuilds(pendingStaleMinutes, result);
        } catch (Exception e) {
            log.warn("[GraphHygiene] pending 清扫异常中止: {}", e.getMessage());
        }
        try {
            sweepOrphanGraphs(result);
        } catch (Exception e) {
            log.warn("[GraphHygiene] 孤儿回收异常中止: {}", e.getMessage());
        }
        try {
            sweepColdGraphs(coldEvictDays, result);
        } catch (Exception e) {
            log.warn("[GraphHygiene] 冷图驱逐异常中止: {}", e.getMessage());
        }
        try {
            prunePhpGraphSnapshots(snapshotRetentionDays, snapshotKeepPerProject, result);
        } catch (Exception e) {
            log.warn("[GraphHygiene] 快照裁剪异常中止: {}", e.getMessage());
        }
        return result;
    }

    void sweepPendingBuilds(long staleMinutes, HygieneSweepResult result) {
        List<Long> projectIds = methodRepository.findProjectIdsWithPendingBuild();
        result.setPendingProjectsConsidered(projectIds.size());
        if (projectIds.isEmpty()) {
            return;
        }
        LocalDateTime staleThreshold = LocalDateTime.now().minusMinutes(Math.max(1, staleMinutes));
        for (Long projectId : projectIds) {
            try (ProjectGraphMutationGuard.Lease ignored =
                         projectGraphMutationGuard.acquireProject(projectId)) {
                projectGraphMutationGuard.assertProjectIdle(projectId);
                sweepPendingForProject(projectId, staleThreshold, staleMinutes, result);
            } catch (IllegalStateException busy) {
                log.info("[GraphHygiene] pending 清扫跳过 projectId={} reason={}",
                        projectId, busy.getMessage());
            } catch (Exception e) {
                log.warn("[GraphHygiene] pending 清扫失败 projectId={}: {}",
                        projectId, e.getMessage());
            }
        }
    }

    private void sweepPendingForProject(Long projectId,
                                        LocalDateTime staleThreshold,
                                        long staleMinutes,
                                        HygieneSweepResult result) {
        Set<String> buildIds = new LinkedHashSet<>();
        buildIds.addAll(methodRepository.findPendingGraphBuildIds(projectId));
        buildIds.addAll(methodRepository.findPendingGraphBuildIdsOnRelationships(projectId));
        buildIds.remove(null);
        if (buildIds.isEmpty()) {
            return;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        boolean running = config != null
                && CallGraphBuildStateService.STATUS_RUNNING.equals(config.getCallGraphBuildStatus());
        if (running) {
            LocalDateTime startedAt = config.getCallGraphBuildStartedAt();
            if (startedAt != null && startedAt.isAfter(staleThreshold)) {
                log.info("[GraphHygiene] pending 构建仍在 stale 窗口内，跳过 projectId={} startedAt={}",
                        projectId, startedAt);
                return;
            }
            String currentBuildId = StringUtils.hasText(config.getCallGraphBuildId())
                    ? config.getCallGraphBuildId()
                    : buildIds.iterator().next();
            callGraphBuildStateService.markFailed(projectId, currentBuildId,
                    new IllegalStateException("图治理清扫器判定调用图构建已中断"
                            + "（状态 running 但无活跃任务且超出 " + staleMinutes
                            + " 分钟窗口），pending 残留已回收"));
            result.incrementStaleRunningMarkedFailed();
        }
        for (String buildId : buildIds) {
            methodCallGraphService.rollbackProjectGraphBuild(projectId, buildId);
            result.incrementPendingBuildsRolledBack();
        }
        result.incrementPendingProjectsSwept();
        log.info("[GraphHygiene] pending 清扫完成 projectId={} buildIds={}", projectId, buildIds);
    }

    void sweepOrphanGraphs(HygieneSweepResult result) {
        Set<Long> graphProjectIds = new HashSet<>();
        graphProjectIds.addAll(methodRepository.findProjectIds());
        graphProjectIds.addAll(cpgNeo4jNodeRepository.findProjectIds());
        graphProjectIds.addAll(phpSemanticGraphRepository.findProjectIds());
        graphProjectIds.remove(null);
        Set<Long> liveProjectIds = loadLiveProjectIds();
        graphProjectIds.removeAll(liveProjectIds);
        if (graphProjectIds.isEmpty()) {
            return;
        }
        try (ProjectGraphMutationGuard.Lease ignored = projectGraphMutationGuard.acquireAll()) {
            for (Long projectId : new TreeSet<>(graphProjectIds)) {
                try {
                    cpgParserEngine.clearCPG(projectId);
                    result.incrementOrphanProjectsPurged();
                    log.warn("[GraphHygiene] 孤儿图已回收 projectId={}", projectId);
                } catch (Exception e) {
                    log.warn("[GraphHygiene] 孤儿图回收失败 projectId={}: {}",
                            projectId, e.getMessage());
                }
            }
        } catch (IllegalStateException busy) {
            result.setOrphanSweepSkippedReason(busy.getMessage());
            log.info("[GraphHygiene] 孤儿回收跳过本轮（图上存在 {} 个待回收孤儿）reason={}",
                    graphProjectIds.size(), busy.getMessage());
        }
    }

    /**
     * 冷图驱逐：项目长期无扫描活动（活跃信号 = 最近任务 endTime/startTime 最大值，
     * 从未扫描用项目创建时间兜底）→ 删除全图 + 快照并置 evicted 状态。
     * 图是派生数据：canReuseCallGraph 的图存在性校验保证下次扫描自动全量重建恢复。
     * coldEvictDays <= 0 视为关闭。
     */
    void sweepColdGraphs(int coldEvictDays, HygieneSweepResult result) {
        if (coldEvictDays <= 0) {
            return;
        }
        Set<Long> graphProjectIds = new HashSet<>();
        graphProjectIds.addAll(methodRepository.findProjectIds());
        graphProjectIds.addAll(cpgNeo4jNodeRepository.findProjectIds());
        graphProjectIds.addAll(phpSemanticGraphRepository.findProjectIds());
        graphProjectIds.remove(null);
        if (graphProjectIds.isEmpty()) {
            return;
        }
        Map<Long, Project> liveProjects = new HashMap<>();
        for (Project project : projectRepository.findAll()) {
            if (project.getId() != null) {
                liveProjects.put(project.getId(), project);
            }
        }
        LocalDateTime cutoff = LocalDateTime.now().minusDays(coldEvictDays);
        for (Long projectId : new TreeSet<>(graphProjectIds)) {
            if (!liveProjects.containsKey(projectId)) {
                continue;
            }
            LocalDateTime lastActivity = resolveLastActivity(projectId, liveProjects.get(projectId));
            if (lastActivity == null || !lastActivity.isBefore(cutoff)) {
                continue;
            }
            try (ProjectGraphMutationGuard.Lease ignored =
                         projectGraphMutationGuard.acquireProject(projectId)) {
                projectGraphMutationGuard.assertProjectIdle(projectId);
                ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
                if (config != null && CallGraphBuildStateService.STATUS_RUNNING
                        .equals(config.getCallGraphBuildStatus())) {
                    log.info("[GraphHygiene] 冷图驱逐跳过：构建状态 running projectId={}", projectId);
                    continue;
                }
                cpgParserEngine.clearCPG(projectId);
                phpGraphSnapshotRepository.deleteByProjectId(projectId);
                callGraphBuildStateService.markEvicted(projectId,
                        "项目超过 " + coldEvictDays + " 天无扫描活动（最后活跃 "
                                + lastActivity + "），图已驱逐归档，重新扫描可恢复");
                result.incrementEvictedProjects();
                log.warn("[GraphHygiene] 冷图驱逐完成 projectId={} lastActivity={}",
                        projectId, lastActivity);
            } catch (IllegalStateException busy) {
                log.info("[GraphHygiene] 冷图驱逐跳过 projectId={} reason={}",
                        projectId, busy.getMessage());
            } catch (Exception e) {
                log.warn("[GraphHygiene] 冷图驱逐失败 projectId={}: {}",
                        projectId, e.getMessage());
            }
        }
    }

    /**
     * 图数据盘点（只读）：各项目的图规模、构建状态、最后活跃时间与冷热归属，
     * 用于决定是否开启驱逐及阈值取值。图上有数但 projects 表无此行的项目标记 orphan。
     */
    public Map<String, Object> graphInventory() {
        Map<Long, Map<String, Object>> rows = new TreeMap<>();
        accumulateCounts(methodRepository.countMethodsGroupByProject(), "methodCount", rows);
        accumulateCounts(methodRepository.countCallsGroupByProject(), "callsEdgeCount", rows);
        accumulateCounts(phpSemanticGraphRepository.countSemanticNodesGroupByProject(),
                "phpSemanticNodeCount", rows);
        accumulateCounts(cpgNeo4jNodeRepository.countNodesGroupByProject(),
                "cpgNodeCount", rows);

        Map<Long, Project> projects = new HashMap<>();
        for (Project project : projectRepository.findAll()) {
            if (project.getId() != null) {
                projects.put(project.getId(), project);
            }
        }
        Map<Long, ProjectConfig> configs = new HashMap<>();
        for (ProjectConfig config : projectConfigRepository.findAll()) {
            if (config.getProjectId() != null) {
                configs.put(config.getProjectId(), config);
            }
        }
        long totalMethods = 0L;
        long totalCalls = 0L;
        long totalPhp = 0L;
        long totalCpg = 0L;
        for (Map.Entry<Long, Map<String, Object>> entry : rows.entrySet()) {
            Long projectId = entry.getKey();
            Map<String, Object> row = entry.getValue();
            Project project = projects.get(projectId);
            row.put("projectId", projectId);
            row.put("projectName", project != null ? project.getName() : null);
            row.put("orphan", project == null);
            ProjectConfig config = configs.get(projectId);
            row.put("callGraphBuildStatus", config != null ? config.getCallGraphBuildStatus() : null);
            row.put("lastScanAt", resolveLastActivity(projectId, project));
            totalMethods += asLong(row.get("methodCount"));
            totalCalls += asLong(row.get("callsEdgeCount"));
            totalPhp += asLong(row.get("phpSemanticNodeCount"));
            totalCpg += asLong(row.get("cpgNodeCount"));
        }
        Map<String, Object> totals = new LinkedHashMap<>();
        totals.put("projects", rows.size());
        totals.put("methodCount", totalMethods);
        totals.put("callsEdgeCount", totalCalls);
        totals.put("phpSemanticNodeCount", totalPhp);
        totals.put("cpgNodeCount", totalCpg);
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("projects", new ArrayList<Map<String, Object>>(rows.values()));
        response.put("totals", totals);
        response.put("generatedAt", LocalDateTime.now().toString());
        return response;
    }

    private LocalDateTime resolveLastActivity(Long projectId, Project project) {
        LocalDateTime activity = later(auditTaskRepository.findLastEndTimeByProjectId(projectId),
                auditTaskRepository.findLastStartTimeByProjectId(projectId));
        if (activity == null && project != null && project.getCreateTime() != null) {
            activity = project.getCreateTime();
        }
        return activity;
    }

    private static LocalDateTime later(LocalDateTime a, LocalDateTime b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return a.isAfter(b) ? a : b;
    }

    private static void accumulateCounts(List<Map<String, Object>> counts,
                                         String field,
                                         Map<Long, Map<String, Object>> rows) {
        for (Map<String, Object> count : counts) {
            Object projectIdValue = count.get("projectId");
            Object cntValue = count.get("cnt");
            if (!(projectIdValue instanceof Number) || !(cntValue instanceof Number)) {
                continue;
            }
            Long projectId = Long.valueOf(((Number) projectIdValue).longValue());
            Map<String, Object> row = rows.get(projectId);
            if (row == null) {
                row = new LinkedHashMap<>();
                rows.put(projectId, row);
            }
            row.put(field, Long.valueOf(((Number) cntValue).longValue()));
        }
    }

    private static long asLong(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : 0L;
    }

    void prunePhpGraphSnapshots(int retentionDays, int keepPerProject, HygieneSweepResult result) {
        if (retentionDays <= 0 || keepPerProject <= 0) {
            return;
        }
        List<Long> projectIds = phpGraphSnapshotRepository.findDistinctProjectIds();
        result.setSnapshotProjectsConsidered(projectIds.size());
        LocalDateTime cutoff = LocalDateTime.now().minusDays(retentionDays);
        Set<Long> liveProjectIds = loadLiveProjectIds();
        for (Long projectId : projectIds) {
            try {
                List<PhpGraphSnapshot> snapshots =
                        phpGraphSnapshotRepository.findByProjectIdOrderByCreatedAtDesc(projectId);
                if (snapshots.isEmpty()) {
                    continue;
                }
                List<Long> deleteIds = new ArrayList<>();
                if (!liveProjectIds.contains(projectId)) {
                    for (PhpGraphSnapshot snapshot : snapshots) {
                        if (snapshot.getId() != null) {
                            deleteIds.add(snapshot.getId());
                        }
                    }
                } else {
                    for (int i = 0; i < snapshots.size(); i++) {
                        PhpGraphSnapshot snapshot = snapshots.get(i);
                        boolean withinKeep = i < keepPerProject;
                        boolean withinRetention = snapshot.getCreatedAt() != null
                                && snapshot.getCreatedAt().isAfter(cutoff);
                        if (!withinKeep && !withinRetention && snapshot.getId() != null) {
                            deleteIds.add(snapshot.getId());
                        }
                    }
                }
                if (!deleteIds.isEmpty()) {
                    phpGraphSnapshotRepository.deleteAllById(deleteIds);
                    result.addSnapshotsDeleted(deleteIds.size());
                    log.info("[GraphHygiene] PHP 快照裁剪 projectId={} deleted={} total={}",
                            projectId, deleteIds.size(), snapshots.size());
                }
            } catch (Exception e) {
                log.warn("[GraphHygiene] PHP 快照裁剪失败 projectId={}: {}",
                        projectId, e.getMessage());
            }
        }
    }

    private Set<Long> loadLiveProjectIds() {
        Set<Long> liveProjectIds = new HashSet<>();
        for (Project project : projectRepository.findAll()) {
            if (project.getId() != null) {
                liveProjectIds.add(project.getId());
            }
        }
        return liveProjectIds;
    }
}
