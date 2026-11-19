package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;
import java.util.*;

@Service
@RequiredArgsConstructor
public class AssessmentPublicationJournal {
    public static final int MAX_ATTEMPTS = 3;
    private final ProjectRepository projects;
    private final AuditPlanRepository plans;
    private final AuditPlanUnitRepository units;
    private final AuditUnitAssessmentRepository assessments;
    private final ObjectMapper mapper;

    @Transactional(propagation = Propagation.REQUIRES_NEW, rollbackFor = Exception.class)
    public Map<String, Object> recordFailure(Long projectId, Long planId, Long assessmentId) throws java.io.IOException {
        projects.lockForAuditPublication(projectId).orElseThrow(() -> new IllegalArgumentException("PROJECT_NOT_FOUND"));
        AuditPlanEntity plan = plans.lockById(planId).orElseThrow(() -> new IllegalArgumentException("PLAN_NOT_FOUND"));
        AuditRunContext context = mapper.treeToValue(mapper.readTree(plan.getManifestJson()).path("runContext"), AuditRunContext.class);
        if (!projectId.equals(plan.getProjectId()) || !projectId.equals(context.getProjectId())
                || !Integer.valueOf(2).equals(plan.getContractVersion()) || !"ENFORCE_V2".equals(context.getPublicationMode())
                || !context.fingerprint().equals(plan.getRunFingerprint())
                || !Objects.equals(context.getSnapshotId(), plan.getSnapshotId())
                || !Objects.equals(context.getOwnerKind(), plan.getOwnerKind())
                || !Objects.equals(context.getOwnerId(), plan.getOwnerId())) {
            throw new IllegalArgumentException("PUBLICATION_CONTEXT_MISMATCH");
        }
        AuditUnitAssessmentEntity record = assessments.lockForPublication(assessmentId, projectId)
                .orElseThrow(() -> new IllegalArgumentException("ASSESSMENT_NOT_FOUND"));
        AuditPlanUnitEntity unit = units.lockUnit(planId, record.getPlanUnitId())
                .orElseThrow(() -> new IllegalArgumentException("UNIT_NOT_FOUND"));
        if (!planId.equals(record.getPlanId()) || !assessmentId.equals(unit.getCurrentAssessmentId())
                || !plan.getRunFingerprint().equals(record.getRunFingerprint()) || "CANCELLED".equals(plan.getStatus())) {
            return Collections.singletonMap("state", "NOT_CURRENT_OR_CANCELLED");
        }
        Map<String, Object> publication = mapper.readValue(record.getPublicationJson(), LinkedHashMap.class);
        for (Map.Entry<String, Object> entry : publication.entrySet()) {
            if (!(entry.getValue() instanceof Map)) throw new IllegalStateException("PUBLICATION_LEDGER_INVALID");
            Map<String, Object> previous = (Map<String, Object>) entry.getValue();
            if (Arrays.asList("PUBLISHED", "SHADOW_ONLY", "BLOCKED_REVIEW", "RETRY_EXHAUSTED").contains(previous.get("state"))) continue;
            int attempts = previous.get("attempts") instanceof Number ? ((Number) previous.get("attempts")).intValue() + 1 : 1;
            Map<String, Object> failure = new LinkedHashMap<String, Object>();
            failure.put("state", attempts >= MAX_ATTEMPTS ? "RETRY_EXHAUSTED" : "RETRY");
            failure.put("attempts", attempts);
            failure.put("reasonCode", "PUBLICATION_TRANSACTION_FAILED");
            failure.put("lastFailureAt", java.time.Instant.now().toString());
            publication.put(entry.getKey(), failure);
        }
        record.setPublicationJson(mapper.writeValueAsString(publication));
        assessments.saveAndFlush(record);
        return publication;
    }
}
