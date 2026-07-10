package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.DefectAuditResponse;
import com.codeaudit.code_audit_backend.service.DefectAuditService;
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

    @GetMapping
    public DefectAuditResponse getDefectAuditData(@RequestParam Long projectId) {
        return defectAuditService.getDefectAuditData(projectId);
    }
}
