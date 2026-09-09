package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.component.ComponentScanDiffService;
import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.component.ComponentVulnerabilityService;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.export.ComponentScanExportService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/projects")
@RequiredArgsConstructor
public class ComponentScanController {

    private final ComponentScanQueryService componentScanQueryService;
    private final ComponentScanExportService componentScanExportService;
    private final ComponentScanDiffService componentScanDiffService;
    private final ComponentVulnerabilityService componentVulnerabilityService;
    private final ProjectConfigService projectConfigService;

    @GetMapping("/{projectId}/components")
    public ResponseEntity<Map<String, Object>> getProjectComponents(
            @PathVariable Long projectId,
            @RequestParam(value = "taskId", required = false) Long taskId,
            @RequestParam(value = "engine", required = false) String engine) {
        String resolvedEngine = resolveEngine(projectId, engine);
        return ResponseEntity.ok(componentScanQueryService.getProjectComponentScanByEngine(
                projectId, taskId, resolvedEngine));
    }

    @GetMapping("/{projectId}/components/export")
    public ResponseEntity<byte[]> exportProjectComponents(
            @PathVariable Long projectId,
            @RequestParam(value = "taskId", required = false) Long taskId,
            @RequestParam(value = "format", defaultValue = "csv") String format,
            @RequestParam(value = "ecosystem", required = false) String ecosystem) {
        try {
            ComponentScanExportService.ExportPayload payload =
                    componentScanExportService.export(projectId, taskId, format, ecosystem);
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION,
                            "attachment; filename=\"" + payload.getFileName() + "\"")
                    .contentType(payload.getMediaType())
                    .body(payload.getBody());
        } catch (ComponentScanExportService.ComponentScanExportException ex) {
            return ResponseEntity.status(ex.getStatus()).body(ex.getMessage().getBytes());
        }
    }

    @GetMapping("/{projectId}/components/diff")
    public ResponseEntity<Map<String, Object>> diffProjectComponents(
            @PathVariable Long projectId,
            @RequestParam Long baseTaskId,
            @RequestParam Long targetTaskId) {
        try {
            return ResponseEntity.ok(componentScanDiffService.diff(projectId, baseTaskId, targetTaskId));
        } catch (ComponentScanDiffService.ComponentScanDiffException ex) {
            Map<String, Object> error = ErrorResponses.ofHttpStatus(ex.getStatus(), ex.getMessage());
            ErrorResponses.takeHttpStatus(error);
            return ResponseEntity.status(ex.getStatus()).body(error);
        }
    }

    @PatchMapping("/{projectId}/component-vulnerabilities/{id}/status")
    public ResponseEntity<Map<String, Object>> updateComponentVulnerabilityStatus(
            @PathVariable Long projectId,
            @PathVariable Long id,
            @RequestBody ComponentVulnerabilityStatusRequest request) {
        try {
            return ResponseEntity.ok(componentVulnerabilityService.updateStatus(projectId, id, request.getStatus()));
        } catch (ComponentVulnerabilityService.ComponentVulnerabilityException ex) {
            Map<String, Object> error = ErrorResponses.ofHttpStatus(ex.getStatus(), ex.getMessage());
            ErrorResponses.takeHttpStatus(error);
            return ResponseEntity.status(ex.getStatus()).body(error);
        }
    }

    @PutMapping("/{projectId}/component-vulnerabilities/{id}/status")
    public ResponseEntity<Map<String, Object>> updateComponentVulnerabilityStatusPut(
            @PathVariable Long projectId,
            @PathVariable Long id,
            @RequestBody ComponentVulnerabilityStatusRequest request) {
        return updateComponentVulnerabilityStatus(projectId, id, request);
    }

    private static class ComponentVulnerabilityStatusRequest {
        private String status;

        public String getStatus() {
            return status;
        }

        public void setStatus(String status) {
            this.status = status;
        }
    }

    private String resolveEngine(Long projectId, String engine) {
        if (engine != null && !engine.trim().isEmpty()) {
            return AnalysisEngineCodes.normalize(engine);
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        return config != null
                ? AnalysisEngineCodes.normalize(config.getEngine())
                : AnalysisEngineCodes.INTERNAL;
    }
}
