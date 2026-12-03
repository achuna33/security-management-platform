package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import com.codeaudit.code_audit_backend.scan.hygiene.HygieneSweepResult;
import com.codeaudit.code_audit_backend.scan.hygiene.Neo4jGraphHygieneService;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 清空数据控制器，用于清空数据库中的数据。
 * TODO-241（运维验收 OPS-02）：四个清除接口都是不可恢复操作，统一写审计日志
 * （操作人取自登录态，与 SystemSettingController 的 SYSTEM_DATA_CLEAR 同一操作名，type 区分对象），
 * 事后能在系统日志里回答「谁在什么时候清了什么」。
 */
@RestController
@RequestMapping("/api/clear")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:system:data:clear')")
public class ClearDataController {

    private final AuditTaskService auditTaskService;
    private final CPGParserEngine cpgParserEngine;
    private final ProjectRepository projectRepository;
    private final ProjectService projectService;
    private final ProjectGraphMutationGuard projectGraphMutationGuard;
    private final Neo4jGraphHygieneService graphHygieneService;

    @Value("${scan.graph-hygiene.pending-stale-minutes:60}")
    private long pendingStaleMinutes;

    @Value("${scan.graph-hygiene.snapshot-retention-days:30}")
    private int snapshotRetentionDays;

    @Value("${scan.graph-hygiene.snapshot-keep-per-project:20}")
    private int snapshotKeepPerProject;

    @Value("${scan.graph-hygiene.cold-evict-days:0}")
    private int coldEvictDays;

    /**
     * 清空所有审计任务和关联的漏洞数据
     * @return 响应实体
     */
    @PostMapping("/audit-tasks")
    public ResponseEntity<Void> clearAllAuditTasks() {
        auditTaskService.deleteAllAuditTasks();
        LogUtils.logAudit("SYSTEM_DATA_CLEAR", "type=audit-tasks");
        return ResponseEntity.noContent().build();
    }

    /**
     * 清空 Neo4j 中指定项目的图数据（方法调用图、CPG、污点图），与删项目时的 Neo4j 清理一致。
     */
    @PostMapping("/neo4j/project")
    public ResponseEntity<Void> clearNeo4jProjectData(@RequestParam Long projectId) {
        projectGraphMutationGuard.assertProjectIdle(projectId);
        try (ProjectGraphMutationGuard.Lease ignored =
                     projectGraphMutationGuard.acquireProject(projectId)) {
            cpgParserEngine.clearCPG(projectId);
        }
        LogUtils.logAudit("SYSTEM_DATA_CLEAR", "type=neo4j-project projectId=" + projectId);
        return ResponseEntity.noContent().build();
    }

    /**
     * 清空 Neo4j 中所有现存项目对应的图数据（方法调用图、CPG、污点图）。
     */
    @PostMapping("/neo4j/all")
    public ResponseEntity<Void> clearAllNeo4jData() {
        try (ProjectGraphMutationGuard.Lease ignored = projectGraphMutationGuard.acquireAll()) {
            for (Project project : projectRepository.findAll()) {
                if (project.getId() != null) {
                    cpgParserEngine.clearCPG(project.getId());
                }
            }
        }
        LogUtils.logAudit("SYSTEM_DATA_CLEAR", "type=neo4j-all");
        return ResponseEntity.noContent().build();
    }

    /**
     * 手动触发一轮 Neo4j 图治理（pending 半成品清扫 + 孤儿图回收 + 冷图驱逐 +
     * PHP 快照裁剪），参数取值与定时任务一致，返回各子任务计数。验收与运维用。
     * 冷图驱逐阈值 cold-evict-days 默认 0（关闭），需开启时通过配置注入。
     */
    @PostMapping("/neo4j/hygiene")
    public ResponseEntity<Map<String, Object>> runGraphHygiene() {
        HygieneSweepResult result = graphHygieneService.sweepAll(
                pendingStaleMinutes, snapshotRetentionDays, snapshotKeepPerProject, coldEvictDays);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("pendingProjectsConsidered", result.getPendingProjectsConsidered());
        body.put("pendingProjectsSwept", result.getPendingProjectsSwept());
        body.put("pendingBuildsRolledBack", result.getPendingBuildsRolledBack());
        body.put("staleRunningMarkedFailed", result.getStaleRunningMarkedFailed());
        body.put("orphanProjectsPurged", result.getOrphanProjectsPurged());
        if (result.getOrphanSweepSkippedReason() != null) {
            body.put("orphanSweepSkippedReason", result.getOrphanSweepSkippedReason());
        }
        body.put("evictedProjects", result.getEvictedProjects());
        body.put("snapshotProjectsConsidered", result.getSnapshotProjectsConsidered());
        body.put("snapshotsDeleted", result.getSnapshotsDeleted());
        return ResponseEntity.ok(body);
    }

    /**
     * 清空审计任务与全部项目及其关联资源（上传文件、RAG、AI 对话、Neo4j 图、审计报告等）。
     * 不删除：systems、code_repositories、凭证、用户、系统级 Dify DSL。
     */
    @PostMapping("/all")
    public ResponseEntity<Void> clearAllData() {
        try (ProjectGraphMutationGuard.Lease ignored = projectGraphMutationGuard.acquireAll()) {
            auditTaskService.deleteAllAuditTasks();
            projectService.deleteAllProjects();
            LogUtils.logAudit("SYSTEM_DATA_CLEAR", "type=all");
            return ResponseEntity.noContent().build();
        }
    }
}
