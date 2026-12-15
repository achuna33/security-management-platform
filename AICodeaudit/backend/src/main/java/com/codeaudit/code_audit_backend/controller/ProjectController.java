package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectDTO;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectDeletionCleanupService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/projects")
@RequiredArgsConstructor
public class ProjectController {

    private final ProjectService projectService;
    private final FileInfoService fileInfoService;
    private final ProjectDeletionCleanupService projectDeletionCleanupService;

    /**
     * 清掉「项目已删除、数据还在」的孤儿行。不带参数只预演（返回各表行数，不删），带 {@code dryRun=false} 才执行。
     * 项目删除的提交后清理在旧版本里不生效，升级后由管理员执行一次即可。
     */
    @PostMapping("/orphaned-data/purge")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> purgeOrphanedProjectData(
            @RequestParam(defaultValue = "true") boolean dryRun) {
        return ResponseEntity.ok(projectDeletionCleanupService.purgeOrphanedProjectData(dryRun));
    }

    @GetMapping
    public ResponseEntity<List<ProjectDTO>> getAllProjects(@RequestParam(required = false) Long systemId) {
        List<ProjectDTO> projects = systemId == null
                ? projectService.getAllProjects()
                : projectService.getProjectsBySystemId(systemId);
        return ResponseEntity.ok(projects);
    }

    @GetMapping("/system/{systemId}")
    public ResponseEntity<List<ProjectDTO>> getProjectsBySystemId(@PathVariable Long systemId) {
        List<ProjectDTO> projects = projectService.getProjectsBySystemId(systemId);
        return ResponseEntity.ok(projects);
    }

    @GetMapping("/{id}")
    public ResponseEntity<ProjectDTO> getProjectById(@PathVariable Long id) {
        ProjectDTO project = projectService.getProjectById(id);
        return ResponseEntity.ok(project);
    }

    @GetMapping("/{id}/files")
    public ResponseEntity<List<FileInfo>> getProjectFiles(@PathVariable Long id) {
        List<FileInfo> files = fileInfoService.getFileInfosByProjectId(id);
        return ResponseEntity.ok(files);
    }

    @PostMapping
    public ResponseEntity<ProjectDTO> createProject(@RequestBody ProjectDTO projectDTO) {
        ProjectDTO createdProject = projectService.createProject(projectDTO);
        return ResponseEntity.ok(createdProject);
    }

    @PutMapping("/{id}")
    public ResponseEntity<ProjectDTO> updateProject(@PathVariable Long id, @RequestBody ProjectDTO projectDTO) {
        ProjectDTO updatedProject = projectService.updateProject(id, projectDTO);
        return ResponseEntity.ok(updatedProject);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteProject(@PathVariable Long id) {
        projectService.deleteProject(id);
        return ResponseEntity.noContent().build();
    }
}