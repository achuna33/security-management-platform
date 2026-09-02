package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/finding-evidence")
@RequiredArgsConstructor
public class FindingEvidenceController {

    private final FindingEvidencePersistenceService findingEvidencePersistenceService;

    @GetMapping
    public ResponseEntity<List<FindingEvidence>> list(
            @RequestParam(required = false) String analysisRunId,
            @RequestParam(required = false) Long vulnerabilityId,
            @RequestParam(required = false) String proofStatus) {
        if (vulnerabilityId != null) {
            return ResponseEntity.ok(findingEvidencePersistenceService.listByVulnerabilityId(vulnerabilityId));
        }
        if (!StringUtils.hasText(analysisRunId)) {
            return ResponseEntity.badRequest().build();
        }
        return ResponseEntity.ok(findingEvidencePersistenceService.listByRun(analysisRunId, proofStatus));
    }
}
