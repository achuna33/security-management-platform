package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.dto.FindingEvidenceDTO;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.common.security.HttpRequestSanitizer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/finding-evidence")
@RequiredArgsConstructor
public class FindingEvidenceController {

    private final FindingEvidencePersistenceService findingEvidencePersistenceService;
    private final ObjectMapper objectMapper;

    @GetMapping
    @PreAuthorize("#projectId == null ? hasAuthority('ROLE_SUPER_ADMIN') : @securityAgentAuthorizationService.canViewEvidence(#projectId, authentication)")
    public ResponseEntity<List<FindingEvidenceDTO>> list(
            @RequestParam(required = false) String analysisRunId,
            @RequestParam(required = false) Long vulnerabilityId,
            @RequestParam(required = false) String proofStatus,
            @RequestParam(required = false) Long projectId) {
        List<FindingEvidence> rows;
        if (vulnerabilityId != null) {
            rows = projectId == null
                    ? findingEvidencePersistenceService.listByVulnerabilityId(vulnerabilityId)
                    : findingEvidencePersistenceService.listByVulnerabilityId(projectId, vulnerabilityId);
            return ResponseEntity.ok(toViews(rows));
        }
        if (!StringUtils.hasText(analysisRunId)) {
            return ResponseEntity.badRequest().build();
        }
        rows = projectId == null
                ? findingEvidencePersistenceService.listByRun(analysisRunId, proofStatus)
                : findingEvidencePersistenceService.listByRun(projectId, analysisRunId, proofStatus);
        return ResponseEntity.ok(toViews(rows));
    }

    private List<FindingEvidenceDTO> toViews(List<FindingEvidence> rows) {
        List<FindingEvidenceDTO> result = new ArrayList<FindingEvidenceDTO>();
        if (rows != null) {
            for (FindingEvidence row : rows) {
                result.add(toView(row));
            }
        }
        return result;
    }

    private FindingEvidenceDTO toView(FindingEvidence row) {
        FindingEvidenceDTO view = new FindingEvidenceDTO();
        view.setId(row.getId());
        view.setVulnNo(row.getVulnNo());
        view.setAnalysisRunId(row.getAnalysisRunId());
        view.setProjectId(row.getProjectId());
        view.setAuditTaskId(row.getAuditTaskId());
        view.setVulnerabilityId(row.getVulnerabilityId());
        view.setFindingFingerprint(row.getFindingFingerprint());
        view.setEngine(row.getEngine());
        view.setRuleCode(row.getRuleCode());
        view.setRuleVersion(row.getRuleVersion());
        view.setEngineVersion(row.getEngineVersion());
        view.setAlgorithmVersion(row.getAlgorithmVersion());
        view.setProofStatus(row.getProofStatus());
        view.setConfidenceScore(row.getConfidenceScore());
        view.setDegradationReason(row.getDegradationReason());
        view.setCreatedAt(row.getCreatedAt());
        view.setEvidence(safeEvidence(row.getEvidenceJson()));
        return view;
    }

    /** Return a bounded allow-list projection instead of serializing the JPA entity/evidence_json. */
    @SuppressWarnings("unchecked")
    private Map<String, Object> safeEvidence(String json) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        if (!StringUtils.hasText(json)) {
            return result;
        }
        try {
            JsonNode envelope = objectMapper.readTree(json);
            if (envelope.has("schemaVersion")) {
                result.put("schemaVersion", envelope.get("schemaVersion").asText());
            }
            if (envelope.has("coverage") && envelope.get("coverage").isObject()) {
                result.put("coverage", objectMapper.convertValue(envelope.get("coverage"), Map.class));
            }
            JsonNode finding = envelope.get("finding");
            if (finding != null && finding.isObject()) {
                Map<String, Object> safeFinding = new LinkedHashMap<String, Object>();
                String[] fields = {"title", "type", "severity", "file", "line", "methodName", "description",
                        "recommendation", "ruleCode", "rulePattern", "proofStatus", "confidenceScore", "degradationReason",
                        "evidence", "scoreBreakdown", "chains", "entryReach", "httpRequests",
                        "httpRequestsTruncated"};
                for (String field : fields) {
                    JsonNode value = finding.get(field);
                    if (value == null || value.isNull()) {
                        continue;
                    }
                    if ("httpRequests".equals(field)) {
                        HttpRequestSanitizer.Result packets = HttpRequestSanitizer.sanitizePackets(
                                objectMapper.convertValue(value, Object.class));
                        safeFinding.put(field, packets.getPackets());
                        if (packets.isTruncated()) {
                            safeFinding.put("httpRequestsTruncated", true);
                        }
                    } else {
                        safeFinding.put(field, objectMapper.convertValue(value, Object.class));
                    }
                }
                result.put("finding", safeFinding);
            }
        } catch (Exception ignored) {
            result.put("parseError", "evidence unavailable");
        }
        return result;
    }
}
