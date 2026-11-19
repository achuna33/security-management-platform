package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolV2Coordinator;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.security.SecurityAgentAuthorizationService;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;

@Service
@RequiredArgsConstructor
public class AuditPatrolJobV2ViewService {
    private final EntryPatrolJobRepository jobs;
    private final AuditPlanRepository plans;
    private final AuditAssessmentViewService views;
    private final SecurityAgentAuthorizationService authorization;
    private final ObjectMapper mapper;

    public Map<String, Object> legacyResults(Long jobId) {
        Map<String, Object> body = results(jobId, 0, 200);
        if (!Boolean.TRUE.equals(body.get("authoritative"))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "SHADOW_V1_RESULTS_REMAIN_AUTHORITATIVE");
        }
        Long planId = ((Number) body.get("planId")).longValue();
        long total = ((Number) body.get("total")).longValue();
        if (total < 0 || total > 5000) throw new ResponseStatusException(HttpStatus.CONFLICT, "PLAN_UNIT_LIMIT");
        List<Map<String, Object>> projected = new ArrayList<>();
        appendLegacyRows(projected, body, jobId, planId);
        for (int page = 1; projected.size() < total && page < 25; page++) {
            Map<String, Object> next = views.units(planId, page, 200);
            if (!body.get("total").equals(next.get("total")) || !body.get("runFingerprint").equals(next.get("runFingerprint"))) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "PLAN_VIEW_CHANGED");
            }
            appendLegacyRows(projected, next, jobId, planId);
        }
        if (projected.size() != total) throw new ResponseStatusException(HttpStatus.CONFLICT, "PLAN_VIEW_INCOMPLETE");
        Map<String, com.codeaudit.code_audit_backend.scan.inventory.EntryVariant> entries = new LinkedHashMap<>();
        for (com.codeaudit.code_audit_backend.scan.inventory.EntryVariant entry : views.entryVariants(planId)) {
            entries.put(entry.getEntryKey(), entry);
        }
        for (Map<String, Object> row : projected) {
            com.codeaudit.code_audit_backend.scan.inventory.EntryVariant entry = entries.get(row.get("logicalId"));
            if (entry == null && String.valueOf(row.get("logicalId")).startsWith("flow:")) {
                com.fasterxml.jackson.databind.JsonNode node = mapper.valueToTree(row.get("scope")).path("scopeDefinition");
                AuditScopeDefinition scope;
                try {
                    scope = mapper.treeToValue(node, AuditScopeDefinition.class);
                    scope.validate(((Number) body.get("snapshotId")).longValue());
                } catch (java.io.IOException | RuntimeException exception) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "PROJECTED_FLOW_INVALID");
                }
                if (!row.get("logicalId").equals(scope.unitKey()) || !entries.keySet().containsAll(scope.getEntryKeys())) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "PROJECTED_FLOW_NOT_IN_SNAPSHOT");
                }
                row.put("entryKind", scope.getKind()); row.put("resourceCandidate", scope.getResourceCandidate());
                row.put("affectedEntryKeys", scope.getEntryKeys()); row.put("flowDiscoveryDebts", scope.getDiscoveryDebts());
                row.put("route", null); row.put("httpMethod", null); row.put("filePath", null);
                continue;
            }
            if (entry == null) throw new ResponseStatusException(HttpStatus.CONFLICT, "PROJECTED_ENTRY_NOT_IN_SNAPSHOT");
            row.put("handlerRef", entry.getHandlerRef()); row.put("filePath", entry.getSourceFile());
            row.put("line", entry.getStartLine()); row.put("entryKind", entry.getEntryKind()); row.put("framework", entry.getFramework());
            row.put("route", entry.getTransportBinding().get("route")); row.put("httpMethod", entry.getTransportBinding().get("httpMethod"));
            if (entry.getLegacyEntry() != null) {
                row.put("methodName", entry.getLegacyEntry().getMethodName()); row.put("className", entry.getLegacyEntry().getClassName());
            }
        }
        body.remove("units"); body.remove("page"); body.remove("size");
        body.put("results", projected);
        body.put("patternGroups", Collections.emptyList());
        body.put("legacyProjectionLossy", true);
        body.put("unsuitableForMetricsOrScheduling", true);
        body.put("compatibilityWarning", "有损投影：confirmed 优先于 review，再到本范围 rejected；多发现和未闭合维度仍保留，不能作全项目安全或后续调度依据。");
        return body;
    }

    private void appendLegacyRows(List<Map<String, Object>> result, Map<String, Object> page, Long jobId, Long planId) {
        Object values = page.get("units");
        if (!(values instanceof List)) throw new ResponseStatusException(HttpStatus.CONFLICT, "PLAN_VIEW_INVALID");
        for (Object value : (List<?>) values) {
            com.fasterxml.jackson.databind.JsonNode unit = mapper.valueToTree(value);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", unit.path("id").asLong()); row.put("jobId", jobId); row.put("planId", planId);
            row.put("projectId", page.get("projectId")); row.put("snapshotId", page.get("snapshotId"));
            row.put("logicalId", unit.path("unitKey").asText()); row.put("scope", unit.path("scope"));
            row.put("executionState", unit.path("executionState").asText()); row.put("semanticCoverage", "OPEN");
            row.put("legacyProjectionLossy", true); row.put("unsuitableForMetricsOrScheduling", true);
            row.put("vulnerabilityId", null); row.put("category", null); row.put("tokens", null);
            String verdict = "review";
            if (!unit.path("currentAssessmentId").isNull() && unit.path("currentAssessmentId").asLong(0) > 0) {
                Long assessmentId = unit.path("currentAssessmentId").asLong();
                Map<String, Object> response = views.assessment(planId, assessmentId);
                com.fasterxml.jackson.databind.JsonNode assessment = mapper.valueToTree(response.get("assessment"));
                row.put("currentAssessmentId", assessmentId); row.put("claims", assessment.path("claims"));
                row.put("findings", assessment.path("findings")); row.put("debts", assessment.path("debts"));
                row.put("review", assessment.path("review")); row.put("publication", response.get("publication"));
                row.put("semanticCoverage", assessment.path("semanticCoverage").asText("OPEN"));
                row.put("hasUnclosedScope", !"CLOSED".equals(row.get("semanticCoverage")));
                if (assessment.path("findings").size() > 0) {
                    verdict = "confirmed";
                    row.put("category", assessment.path("findings").get(0).path("category").asText());
                    row.put("detail", "本范围存在已登记发现；此单结论不覆盖其他未知维度，发布状态另行显示。");
                } else if ("COMPLETED".equals(assessment.path("executionState").asText())
                        && "CLOSED".equals(assessment.path("semanticCoverage").asText()) && claimsClosed(assessment)) {
                    verdict = "rejected";
                    row.put("scopeConclusion", "NO_ISSUE_IN_SCOPE");
                    row.put("detail", "仅当前已声明范围未发现问题，不代表全项目安全。");
                } else {
                    row.put("semanticCoverage", "OPEN"); row.put("hasUnclosedScope", true);
                    row.put("detail", "证据或执行尚未闭合，请读取 v2 维度与证据债务。");
                }
            } else {
                row.put("findings", Collections.emptyList()); row.put("claims", Collections.emptyList());
                row.put("hasUnclosedScope", true); row.put("detail", "尚无当前有效评估，不能推定安全。");
            }
            row.put("verdict", verdict);
            result.add(row);
        }
    }

    private boolean claimsClosed(com.fasterxml.jackson.databind.JsonNode assessment) {
        if (!assessment.isObject()) return false;
        try {
            com.fasterxml.jackson.databind.node.ObjectNode stored = ((com.fasterxml.jackson.databind.node.ObjectNode) assessment).deepCopy();
            stored.remove(Arrays.asList("recordedSemanticCoverage", "coverageValidationVersion", "coverageValidationReason"));
            if (AssessmentSourceCoverage.closureGap(mapper.treeToValue(stored, AuditUnitAssessment.class)) != null) return false;
        } catch (java.io.IOException | IllegalArgumentException invalid) { return false; }
        Set<String> dimensions = new HashSet<>();
        for (com.fasterxml.jackson.databind.JsonNode claim : assessment.path("claims")) {
            if (!Arrays.asList("SATISFIED", "NOT_APPLICABLE").contains(claim.path("result").asText())) return false;
            dimensions.add(claim.path("dimension").asText());
        }
        for (AuditUnitAssessment.Dimension dimension : AuditUnitAssessment.Dimension.values()) {
            if (!dimensions.contains(dimension.name())) return false;
        }
        return assessment.path("debts").size() == 0;
    }

    public Map<String, Object> results(Long jobId, int page, int size) {
        EntryPatrolJob job = jobs.findById(jobId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "JOB_NOT_FOUND"));
        if (!authorization.canViewExistingProject(job.getProjectId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "PROJECT_ACCESS_DENIED");
        }
        EntryPatrolV2Coordinator.FrozenJob frozen;
        try {
            com.fasterxml.jackson.databind.JsonNode options = mapper.readTree(job.getOptionsJson());
            if (options == null || !"READY".equals(options.path("auditContractState").asText())
                    || !options.path("auditContract").isObject()) {
                throw new IllegalArgumentException("FROZEN_JOB_CONTRACT_REQUIRED");
            }
            frozen = mapper.treeToValue(options.path("auditContract"), EntryPatrolV2Coordinator.FrozenJob.class);
            if (frozen.getContractVersion() != 2 || AuditContractMode.parse(frozen.getMode()) == AuditContractMode.LEGACY
                    || frozen.getContext() == null || !job.getProjectId().equals(frozen.getContext().getProjectId())
                    || !jobId.equals(frozen.getContext().getOwnerId())
                    || !"ENTRY_PATROL".equals(frozen.getContext().getOwnerKind())
                    || !frozen.getMode().equals(frozen.getContext().getPublicationMode())) {
                throw new IllegalArgumentException("FROZEN_JOB_BINDING_INVALID");
            }
            if (frozen.getContext().getPlanId() == null) throw new IllegalArgumentException("PLAN_ID_REQUIRED");
            frozen.getContext().fingerprint();
        } catch (java.io.IOException | RuntimeException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "JOB_CONTRACT_NOT_READY_V2");
        }
        AuditRunContext context = frozen.getContext();
        AuditPlanEntity plan = plans.findById(context.getPlanId())
                .filter(candidate -> Integer.valueOf(2).equals(candidate.getContractVersion())
                        && job.getProjectId().equals(candidate.getProjectId())
                        && jobId.equals(candidate.getOwnerId()) && "ENTRY_PATROL".equals(candidate.getOwnerKind())
                        && context.getSnapshotId().equals(candidate.getSnapshotId())
                        && context.fingerprint().equals(candidate.getRunFingerprint()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "JOB_PLAN_BINDING_INVALID"));
        Map<String, Object> result = new LinkedHashMap<String, Object>(views.units(plan.getId(), page, size));
        result.put("jobId", jobId);
        result.put("jobStatus", job.getStatus().name());
        result.put("publicationMode", frozen.getMode());
        result.put("authoritative", "ENFORCE_V2".equals(frozen.getMode()));
        result.put("coverage", views.coverage(plan.getId()));
        result.put("legacyProjectionLossy", true);
        return result;
    }
}
