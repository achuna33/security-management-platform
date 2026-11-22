package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.security.SecurityAgentAuthorizationService;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;

@Service
@RequiredArgsConstructor
public class AuditAssessmentViewService {
    private final AuditPlanRepository plans;
    private final AuditPlanUnitRepository units;
    private final AuditUnitAssessmentRepository assessments;
    private final AuditEvidenceSnapshotRepository snapshots;
    private final SecurityAgentAuthorizationService authorization;
    private final ObjectMapper mapper;

    public Map<String, Object> units(Long planId, int page, int size) {
        AuditPlanEntity plan = requirePlan(planId);
        checkPage(page, size);
        Page<AuditPlanUnitEntity> result = units.findByPlanIdOrderByIdAsc(planId, PageRequest.of(page, size));
        Map<String, Object> body = header(plan);
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        for (AuditPlanUnitEntity unit : result.getContent()) {
            Map<String, Object> row = new LinkedHashMap<String, Object>();
            row.put("id", unit.getId());
            row.put("unitKey", unit.getUnitKey());
            row.put("scope", parse(unit.getScopeJson()));
            // §13：kind 归一化——未知 kind 显式标注，不冒充跨入口 FLOW。
            row.put("scopeKind", scopeKind(unit));
            row.put("executionState", unit.getV2ExecutionState());
            row.put("semanticCoverage", unit.getCurrentAssessmentId() == null ? "OPEN" : unit.getSemanticCoverage());
            row.put("recordedSemanticCoverage", unit.getSemanticCoverage());
            if (unit.getCurrentAssessmentId() != null && "CLOSED".equals(unit.getSemanticCoverage())) {
                AuditUnitAssessmentEntity current = assessments.findByIdAndProjectId(unit.getCurrentAssessmentId(), plan.getProjectId()).orElse(null);
                if (current != null && unit.getId().equals(current.getPlanUnitId()) && planId.equals(current.getPlanId())
                        && plan.getRunFingerprint().equals(current.getRunFingerprint())) {
                    com.fasterxml.jackson.databind.JsonNode projected = assessmentProjection(current.getAssessmentJson());
                    row.put("semanticCoverage", projected.path("semanticCoverage").asText("OPEN"));
                    row.put("coverageValidationReason", projected.path("coverageValidationReason"));
                } else {
                    row.put("semanticCoverage", "OPEN"); row.put("coverageValidationReason", "ASSESSMENT_BINDING_MISMATCH");
                }
            }
            row.put("attemptNo", unit.getAttemptNo());
            row.put("currentAssessmentId", unit.getCurrentAssessmentId());
            row.put("mandatory", unit.isMandatory());
            rows.add(row);
        }
        body.put("units", rows);
        body.put("page", page);
        body.put("size", size);
        body.put("total", result.getTotalElements());
        return body;
    }

    public Map<String, Object> assessment(Long planId, Long assessmentId) {
        AuditPlanEntity plan = requirePlan(planId);
        AuditUnitAssessmentEntity assessment = assessments.findByIdAndProjectId(assessmentId, plan.getProjectId())
                .filter(record -> planId.equals(record.getPlanId())
                        && plan.getRunFingerprint().equals(record.getRunFingerprint()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "ASSESSMENT_NOT_FOUND"));
        Map<String, Object> body = header(plan);
        body.put("assessmentId", assessment.getId());
        body.put("assessment", assessmentProjection(assessment.getAssessmentJson()));
        body.put("publication", parse(assessment.getPublicationJson()));
        return body;
    }

    public Map<String, Object> legacyUnits(Long planId, int page, int size) {
        Map<String, Object> body = units(planId, page, size);
        for (Object value : (List<?>) body.get("units")) {
            @SuppressWarnings("unchecked") Map<String, Object> row = (Map<String, Object>) value;
            row.put("status", "COMPLETED".equals(row.get("executionState"))
                    && "CLOSED".equals(row.get("semanticCoverage")) ? "AUDITED" : "PENDING");
        }
        markLegacyProjection(body);
        return body;
    }

    public Map<String, Object> legacyCoverage(Long planId) {
        Map<String, Object> body = coverage(planId);
        body.put("coverageRate", body.get("semanticClosureRate"));
        Map<String, Object> states = new LinkedHashMap<>();
        int closed = ((Number) body.get("closedUnits")).intValue();
        int total = ((Number) body.get("totalUnits")).intValue();
        states.put("AUDITED", closed); states.put("PENDING", total - closed);
        body.put("statusDist", states);
        body.put("cost", null);
        markLegacyProjection(body);
        return body;
    }

    /** §13 kind 归一化：已知 kind 原样返回，未知 kind 显式标注 UNKNOWN_UNIT_KIND，不冒充 FLOW。 */
    private String scopeKind(AuditPlanUnitEntity unit) {
        if (unit.getScopeJson() == null) return "ENTRY";
        com.fasterxml.jackson.databind.JsonNode definition = parse(unit.getScopeJson()).path("scopeDefinition");
        if (definition.isMissingNode() || definition.isNull()) return "ENTRY";
        String kind = definition.path("kind").asText();
        return Arrays.asList("FLOW", "FLOW_DISCOVERY", "AUTHORIZATION_OPERATION").contains(kind)
                ? kind : "UNKNOWN_UNIT_KIND";
    }

    private static void markLegacyProjection(Map<String, Object> body) {
        body.put("viewVersion", 1);
        body.put("sourceContractVersion", 2);
        body.put("legacyProjectionLossy", true);
        body.put("unsuitableForMetricsOrScheduling", true);
        body.put("compatibilityWarning", "v2 有损投影；仅当前快照已声明范围的语义闭合，不代表全项目安全；多发现与未知维度请使用 view=v2。");
    }

    public List<com.codeaudit.code_audit_backend.scan.inventory.EntryVariant> entryVariants(Long planId) {
        AuditPlanEntity plan = requirePlan(planId);
        AuditEvidenceSnapshot snapshot = snapshots.findByIdAndProjectIdAndState(plan.getSnapshotId(), plan.getProjectId(), "READY")
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "SNAPSHOT_UNAVAILABLE"));
        try {
            List<com.codeaudit.code_audit_backend.scan.inventory.EntryVariant> entries =
                    com.codeaudit.code_audit_backend.scan.inventory.FrozenEntryInventory.read(snapshot, plan.getProjectId(), plan.getSnapshotId(), mapper);
            AuditReviewSampling.select(plan.getSnapshotId(), entries);
            return entries;
        } catch (java.io.IOException | IllegalArgumentException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "SNAPSHOT_INVENTORY_INVALID");
        }
    }

    public Map<String, Object> coverage(Long planId) {
        AuditPlanEntity plan = requirePlan(planId);
        List<AuditPlanUnitEntity> rows = units.findByPlanIdOrderByIdAsc(planId);
        if (rows.size() > 5000) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "PLAN_UNIT_LIMIT");
        }
        Map<String, Object> body = header(plan);
        AuditEvidenceSnapshot snapshot = snapshots.findByIdAndProjectIdAndState(
                plan.getSnapshotId(), plan.getProjectId(), "READY")
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "SNAPSHOT_UNAVAILABLE"));
        Map<String, AuditUnitAssessment.Review> sampling;
        List<com.codeaudit.code_audit_backend.scan.inventory.EntryVariant> population;
        try {
            population = com.codeaudit.code_audit_backend.scan.inventory.FrozenEntryInventory.read(snapshot, plan.getProjectId(), plan.getSnapshotId(), mapper);
            sampling = AuditReviewSampling.select(plan.getSnapshotId(), population);
        } catch (java.io.IOException | IllegalArgumentException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "SNAPSHOT_INVENTORY_INVALID");
        }
        Map<String, Integer> execution = new TreeMap<String, Integer>();
        Map<String, Integer> scopeKinds = new TreeMap<String, Integer>();
        List<Object> authorizationInventories = new ArrayList<Object>();
        int disposed = 0;
        int closed = 0;
        int unassessed = 0;
        int confirmed = 0;
        int openDebts = 0;
        int pendingPublications = 0;
        int reviewRequired = 0;
        int reviewExecuted = 0;
        for (AuditPlanUnitEntity unit : rows) {
            if (unit.getScopeJson() != null) {
                com.fasterxml.jackson.databind.JsonNode definition = parse(unit.getScopeJson()).path("scopeDefinition");
                for (com.fasterxml.jackson.databind.JsonNode observation : definition.path("observations")) {
                    if ("AUTHORIZATION_OPERATION_INVENTORY".equals(observation.path("kind").asText())) {
                        authorizationInventories.add(mapper.convertValue(observation.path("inventory"), Object.class));
                    }
                }
            }
            // coverage 按 kind 分桶（§13）：入口 / FLOW / 授权操作 / 未知分开呈现。
            scopeKinds.put(scopeKind(unit), scopeKinds.getOrDefault(scopeKind(unit), 0) + 1);
            boolean sampled = sampling.containsKey(unit.getUnitKey()) && sampling.get(unit.getUnitKey()).isSelected();
            if (sampled) reviewRequired++;
            String state = unit.getV2ExecutionState() == null ? "UNKNOWN" : unit.getV2ExecutionState();
            execution.put(state, execution.getOrDefault(state, 0) + 1);
            if (Arrays.asList("COMPLETED", "FAILED", "CANCELLED", "BLOCKED").contains(state)) {
                disposed++;
            }
            AuditUnitAssessmentEntity current = unit.getCurrentAssessmentId() == null ? null
                    : assessments.findByIdAndProjectId(unit.getCurrentAssessmentId(), plan.getProjectId()).orElse(null);
            if (current == null || !unit.getId().equals(current.getPlanUnitId())
                    || !planId.equals(current.getPlanId()) || !plan.getRunFingerprint().equals(current.getRunFingerprint())) {
                unassessed++;
                continue;
            }
            com.fasterxml.jackson.databind.JsonNode semantic = assessmentProjection(current.getAssessmentJson());
            if ("COMPLETED".equals(semantic.path("executionState").asText())
                    && "CLOSED".equals(semantic.path("semanticCoverage").asText())) {
                closed++;
            }
            confirmed += semantic.path("findings").size();
            openDebts += semantic.path("debts").size();
            com.fasterxml.jackson.databind.JsonNode review = semantic.path("review");
            if (review.path("selected").asBoolean()) {
                if (!sampled) reviewRequired++;
                if (AuditReviewSampling.VERSION.equals(review.path("policyVersion").asText())
                        && Arrays.asList("AGREED", "CONFLICT", "EVIDENCE_GAP").contains(review.path("state").asText())) {
                    reviewExecuted++;
                }
            }
            Iterator<com.fasterxml.jackson.databind.JsonNode> publications = parse(current.getPublicationJson()).elements();
            while (publications.hasNext()) {
                if (!Arrays.asList("PUBLISHED", "SHADOW_ONLY").contains(publications.next().path("state").asText())) {
                    pendingPublications++;
                }
            }
        }
        body.put("totalUnits", rows.size());
        body.put("executionStates", execution);
        body.put("scopeKindDist", scopeKinds);
        if (!authorizationInventories.isEmpty()) body.put("authorizationInventories", authorizationInventories);
        body.put("executionDispositionRate", ratio(disposed, rows.size()));
        body.put("semanticClosureRate", ratio(closed, rows.size()));
        body.put("closedUnits", closed);
        body.put("unassessedUnits", unassessed);
        body.put("confirmedFindings", confirmed);
        body.put("openDebts", openDebts);
        body.put("pendingPublications", pendingPublications);
        body.put("reviewCompletionRate", ratio(reviewExecuted, reviewRequired));
        body.put("reviewRequired", reviewRequired);
        body.put("reviewExecuted", reviewExecuted);
        body.put("reviewCoverageState", reviewRequired == 0 ? "NOT_MEASURED"
                : reviewRequired == reviewExecuted ? "EXECUTED_NOT_NECESSARILY_AGREED" : "PARTIAL");
        body.put("budget", plan.getBudgetJson() == null ? null : parse(plan.getBudgetJson()));
        Map<String, Object> inventory = new LinkedHashMap<String, Object>();
        inventory.put("state", snapshot.getInventoryCompleteness());
        inventory.put("entryVariants", population.size());
        inventory.put("limitations", parse(snapshot.getDebtsJson()));
        inventory.put("extractorVersion", snapshot.getExtractorVersion());
        inventory.put("artifactSha256", snapshot.getArtifactSha256());
        body.put("inventory", inventory);
        return body;
    }

    private AuditPlanEntity requirePlan(Long planId) {
        AuditPlanEntity plan = plans.findById(planId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "PLAN_NOT_FOUND"));
        if (!authorization.canViewExistingProject(plan.getProjectId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "PROJECT_ACCESS_DENIED");
        }
        if (!Integer.valueOf(2).equals(plan.getContractVersion())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "PLAN_CONTRACT_NOT_V2");
        }
        return plan;
    }

    private Map<String, Object> header(AuditPlanEntity plan) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("contractVersion", 2);
        body.put("planId", plan.getId());
        body.put("projectId", plan.getProjectId());
        body.put("snapshotId", plan.getSnapshotId());
        body.put("runFingerprint", plan.getRunFingerprint());
        body.put("status", plan.getStatus());
        return body;
    }

    private com.fasterxml.jackson.databind.JsonNode parse(String json) {
        if (json == null || json.length() > 16 * 1024 * 1024) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "STORED_CONTRACT_INVALID");
        }
        try {
            com.fasterxml.jackson.databind.JsonNode value = mapper.readTree(json);
            if (value == null || value.isNull()) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "STORED_CONTRACT_INVALID");
            }
            return value;
        } catch (java.io.IOException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "STORED_CONTRACT_INVALID");
        }
    }

    private com.fasterxml.jackson.databind.JsonNode assessmentProjection(String json) {
        com.fasterxml.jackson.databind.JsonNode stored = parse(json);
        if (!stored.isObject()) throw new ResponseStatusException(HttpStatus.CONFLICT, "STORED_CONTRACT_INVALID");
        com.fasterxml.jackson.databind.node.ObjectNode projected = ((com.fasterxml.jackson.databind.node.ObjectNode) stored).deepCopy();
        projected.put("recordedSemanticCoverage", stored.path("semanticCoverage").asText("OPEN"));
        projected.put("coverageValidationVersion", SourceEvidenceRequirement.VERSION);
        if ("CLOSED".equals(stored.path("semanticCoverage").asText())) {
            try {
                String reason = AssessmentSourceCoverage.closureGap(mapper.treeToValue(stored, AuditUnitAssessment.class));
                if (reason != null) { projected.put("semanticCoverage", "OPEN"); projected.put("coverageValidationReason", reason); }
            } catch (java.io.IOException | IllegalArgumentException invalid) {
                projected.put("semanticCoverage", "OPEN"); projected.put("coverageValidationReason", "SOURCE_SCOPE_PROOF_INVALID");
            }
        }
        return projected;
    }

    private static Double ratio(int numerator, int denominator) {
        return denominator == 0 ? null : (double) numerator / denominator;
    }

    private static void checkPage(int page, int size) {
        if (page < 0 || page > 100000 || size < 1 || size > 200) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "INVALID_PAGE");
        }
    }
}
