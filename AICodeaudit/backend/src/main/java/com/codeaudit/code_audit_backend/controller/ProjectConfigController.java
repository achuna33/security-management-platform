package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.ArtifactClassIndexService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.UploadPathHealingService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.file.Path;

@Slf4j
@RestController
@RequestMapping("/api/project-configs")
@RequiredArgsConstructor
public class ProjectConfigController {

    private final ProjectConfigService projectConfigService;
    private final ArtifactClassIndexService artifactClassIndexService;
    private final UploadPathHealingService uploadPathHealingService;

    @GetMapping("/project/{projectId}")
    public ResponseEntity<ProjectConfigDTO> getProjectConfigByProjectId(@PathVariable Long projectId) {
        ProjectConfigDTO projectConfigDTO = projectConfigService.getProjectConfigByProjectId(projectId);
        // 缺陷审计页加载即调本接口：顺手后台预热制品类名索引，使首次「跳转查看源码」
        // 不再承担秒级全量索引重建（索引过期后的重建移到后台线程完成）。
        // 预热失败不影响主流程——首次查看时仍会同步兜底构建。
        warmupArtifactClassIndex(projectConfigDTO);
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

    private void warmupArtifactClassIndex(ProjectConfigDTO projectConfigDTO) {
        String fileUuid = projectConfigDTO != null ? projectConfigDTO.getFileUuid() : null;
        if (fileUuid == null || fileUuid.trim().isEmpty()) {
            return;
        }
        try {
            Path artifactPath = uploadPathHealingService.resolve(fileUuid.trim());
            artifactClassIndexService.warmupAsync(artifactPath);
        } catch (Exception e) {
            log.debug("制品类名索引预热跳过 fileUuid={}: {}", fileUuid, e.getMessage());
        }
    }
}
