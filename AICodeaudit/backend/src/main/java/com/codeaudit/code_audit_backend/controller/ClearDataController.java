package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 清空数据控制器，用于清空数据库中的数据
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

    /**
     * 清空所有审计任务和关联的漏洞数据
     * @return 响应实体
     */
    @PostMapping("/audit-tasks")
    public ResponseEntity<Void> clearAllAuditTasks() {
        auditTaskService.deleteAllAuditTasks();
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
        return ResponseEntity.noContent().build();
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
            return ResponseEntity.noContent().build();
        }
    }
}
