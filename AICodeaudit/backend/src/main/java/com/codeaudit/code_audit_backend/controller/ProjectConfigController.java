package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/project-configs")
@RequiredArgsConstructor
public class ProjectConfigController {

    private final ProjectConfigService projectConfigService;

    @GetMapping("/project/{projectId}")
    public ResponseEntity<ProjectConfigDTO> getProjectConfigByProjectId(@PathVariable Long projectId) {
        ProjectConfigDTO projectConfigDTO = projectConfigService.getProjectConfigByProjectId(projectId);
        return ResponseEntity.ok(projectConfigDTO);
    }

    @PostMapping
    public ResponseEntity<ProjectConfigDTO> createOrUpdateProjectConfig(@RequestBody ProjectConfigDTO projectConfigDTO) {
        ProjectConfigDTO savedConfigDTO = projectConfigService.createOrUpdateProjectConfig(projectConfigDTO);
        return ResponseEntity.ok(savedConfigDTO);
    }

    @DeleteMapping("/project/{projectId}")
    public ResponseEntity<Void> deleteProjectConfigByProjectId(@PathVariable Long projectId) {
        projectConfigService.deleteProjectConfigByProjectId(projectId);
        return ResponseEntity.noContent().build();
    }
}