package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.dto.DefectAuditResponse;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.DefectAuditService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/defects/audit")
@RequiredArgsConstructor
public class DefectAuditController {

    private final DefectAuditService defectAuditService;
    private final ProjectConfigService projectConfigService;

    @GetMapping
    public DefectAuditResponse getDefectAuditData(@RequestParam Long projectId,
                                                  @RequestParam(required = false) Long taskId,
                                                  @RequestParam(required = false) String engine) {
        return defectAuditService.getDefectAuditData(projectId, taskId, resolveEngine(projectId, engine));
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
