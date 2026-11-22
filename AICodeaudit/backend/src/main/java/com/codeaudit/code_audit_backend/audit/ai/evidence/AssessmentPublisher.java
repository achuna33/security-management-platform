package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.*;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.scan.inventory.EvidenceSnapshotBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.util.*;

@Service
@RequiredArgsConstructor
public class AssessmentPublisher {
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private AuthorizationPolicyPackService policyPacks;
    private final AuditPlanRepository plans;
    private final AuditPlanUnitRepository units;
    private final AuditUnitAssessmentRepository assessments;
    private final ProjectRepository projects;
    private final VulnerabilityRepository vulnerabilities;
    private final FindingEvidencePersistenceService writer;
    private final EvidenceSnapshotBuilder snapshots;
    private final ObjectMapper mapper;

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> publish(Long projectId, Long planId, Long assessmentId) throws java.io.IOException {
        projects.lockForAuditPublication(projectId).orElseThrow(() -> new IllegalArgumentException("PROJECT_NOT_FOUND"));
        AuditPlanEntity plan = plans.lockById(planId).orElseThrow(() -> new IllegalArgumentException("PLAN_NOT_FOUND"));
        if ("CANCELLED".equals(plan.getStatus())) throw new IllegalStateException("CANCELLED_PLAN_PUBLICATION_FORBIDDEN");
        if (!projectId.equals(plan.getProjectId()) || !Integer.valueOf(2).equals(plan.getContractVersion())
                || "CANCELLED".equals(plan.getStatus())) {
            throw new IllegalArgumentException("PUBLICATION_PLAN_MISMATCH");
        }
        AuditRunContext context = mapper.treeToValue(mapper.readTree(plan.getManifestJson()).path("runContext"), AuditRunContext.class);
        if (!"ENFORCE_V2".equals(context.getPublicationMode())) {
            throw new IllegalStateException("SHADOW_PUBLICATION_FORBIDDEN");
        }
        if (!context.fingerprint().equals(plan.getRunFingerprint()) || !projectId.equals(context.getProjectId())
                || !projectId.equals(plan.getProjectId()) || !Integer.valueOf(2).equals(plan.getContractVersion())
                || !Objects.equals(context.getSnapshotId(), plan.getSnapshotId())
                || !Objects.equals(context.getOwnerKind(), plan.getOwnerKind())
                || !Objects.equals(context.getOwnerId(), plan.getOwnerId())) {
            throw new IllegalArgumentException("PUBLICATION_CONTEXT_MISMATCH");
        }
        if (policyPacks != null) {
            policyPacks.requireCurrent(context);
        } else if (context.getAuthorizationContextDigest() != null) {
            throw new IllegalArgumentException("AUTHORIZATION_POLICY_VERIFIER_UNAVAILABLE");
        }
        AuditUnitAssessmentEntity record = assessments.lockForPublication(assessmentId, projectId)
                .orElseThrow(() -> new IllegalArgumentException("ASSESSMENT_NOT_FOUND"));
        AuditPlanUnitEntity unit = units.lockUnit(planId, record.getPlanUnitId())
                .orElseThrow(() -> new IllegalArgumentException("UNIT_NOT_FOUND"));
        if (!planId.equals(record.getPlanId()) || !planId.equals(unit.getPlanId())
                || !assessmentId.equals(unit.getCurrentAssessmentId())
                || !plan.getRunFingerprint().equals(record.getRunFingerprint())) {
            throw new IllegalArgumentException("ASSESSMENT_NOT_CURRENT");
        }
        AuditUnitAssessment assessment = mapper.readValue(record.getAssessmentJson(), AuditUnitAssessment.class);
        if (!AssessmentValidator.VERSION.equals(assessment.getValidatorVersion())) {
            throw new IllegalArgumentException("ASSESSMENT_VALIDATOR_UNSUPPORTED");
        }
        snapshots.requireReady(projectId, context.getSnapshotId());
        Map<String, Object> publication = mapper.readValue(record.getPublicationJson(), LinkedHashMap.class);
        for (AuditUnitAssessment.Finding finding : assessment.getFindings()) {
            Object previous = publication.get(finding.getFindingKey());
            if (previous instanceof Map && "PUBLISHED".equals(((Map<?, ?>) previous).get("state"))) {
                continue;
            }
            if (previous instanceof Map && "RETRY_EXHAUSTED".equals(((Map<?, ?>) previous).get("state"))) continue;
            if (unit.getUnitKey() != null && unit.getUnitKey().startsWith("authz:") && !authorizationFindingVerified(assessment, finding, unit, context)) {
                publication.put(finding.getFindingKey(), Collections.singletonMap("state", "BLOCKED_AUTHORIZATION_EVIDENCE"));
                continue;
            }
            if (assessment.getReview() == null || !AuditReviewPolicy.VERSION.equals(assessment.getReview().getPolicyVersion())
                    || !assessment.getReview().getPublishableFindingKeys().contains(finding.getFindingKey())) {
                publication.put(finding.getFindingKey(), Collections.singletonMap("state", "BLOCKED_REVIEW"));
                continue;
            }
            UnifiedFinding projection = projection(projectId, assessmentId, context, assessment, finding);
            Optional<Vulnerability> existing = vulnerabilities.findFirstByProjectIdAndFindingFingerprintOrderByIdAsc(
                    projectId, UnifiedFindingFingerprint.foldToStorageLimit(finding.getFindingKey()));
            if (existing.isPresent()) {
                projection.setVulnerabilityId(existing.get().getId());
            }
            Long vulnerabilityId = writer.persist("audit-assessment:" + assessmentId, projection, null, !existing.isPresent());
            if (vulnerabilityId == null || vulnerabilityId <= 0) {
                throw new IllegalStateException("PUBLICATION_FAILED");
            }
            Map<String, Object> published = new LinkedHashMap<String, Object>();
            published.put("state", "PUBLISHED");
            published.put("vulnerabilityId", vulnerabilityId);
            published.put("attempts", previous instanceof Map && ((Map<?, ?>) previous).get("attempts") instanceof Number
                    ? ((Number) ((Map<?, ?>) previous).get("attempts")).intValue() + 1 : 1);
            publication.put(finding.getFindingKey(), published);
        }
        record.setPublicationJson(mapper.writeValueAsString(publication));
        assessments.saveAndFlush(record);
        return publication;
    }

    private boolean authorizationFindingVerified(AuditUnitAssessment assessment, AuditUnitAssessment.Finding finding,
            AuditPlanUnitEntity unit, AuditRunContext context) throws java.io.IOException {
        if (assessment.getAuthorizationAnalysis() == null || finding.getViolatedClaims().isEmpty()
                || assessment.getReview() == null || assessment.getReview().getIndependentAssessment() == null) return false;
        AuditScopeDefinition scope = mapper.treeToValue(mapper.readTree(unit.getScopeJson()).path("scopeDefinition"), AuditScopeDefinition.class);
        scope.validate(context.getSnapshotId());
        if (!unit.getUnitKey().equals(scope.unitKey())) return false;
        for (AuditUnitAssessment reviewed : Arrays.asList(assessment, assessment.getReview().getIndependentAssessment())) {
            AuditAuthorizationAnalysis analysis = reviewed.getAuthorizationAnalysis();
            if (analysis == null || !AuditRunContext.digest(scope).equals(analysis.getInputDigest())
                    || !Objects.equals(context.getAuthorizationContextDigest(), analysis.getPolicyContextDigest())) return false;
            for (String claimId : finding.getViolatedClaims()) {
                AuditUnitAssessment.Claim claim = reviewed.getClaims().stream()
                        .filter(candidate -> claimId.equals(candidate.getClaimId())).findFirst().orElse(null);
                if (claim == null || claim.getResult() != AuditUnitAssessment.ClaimResult.VIOLATED
                        || !"VIOLATED".equals(analysis.verifiedResult(claim.getDimension()))) return false;
            }
        }
        return true;
    }

    private UnifiedFinding projection(Long projectId, Long assessmentId, AuditRunContext context,
            AuditUnitAssessment assessment, AuditUnitAssessment.Finding finding) {
        if (finding.getFindingKey() == null || !finding.getFindingKey().startsWith("audit-v2|")
                || finding.getEvidenceRefs().isEmpty()) {
            throw new IllegalArgumentException("INVALID_PUBLISHABLE_FINDING");
        }
        SourceEvidenceBundle source = assessment.getEvidenceMetadata().get(finding.getEvidenceRefs().get(0));
        if (source == null || !context.getSnapshotId().equals(source.getSnapshotId())
                || source.getDeliveredRange() == null) {
            throw new IllegalArgumentException("PERSISTED_RECEIPT_MISSING");
        }
        UnifiedFinding projection = new UnifiedFinding();
        projection.setProjectId(projectId);
        projection.setFindingKey(finding.getFindingKey());
        projection.setEngine(AnalysisEngineCodes.AI_PATROL);
        projection.setAlgorithmVersion("audit-assessment/2");
        projection.setRuleCode("entry-patrol-" + finding.getCategory().toLowerCase(Locale.ROOT));
        projection.setType(finding.getCategory());
        projection.setSeverity("medium");
        projection.setTitle("代码约束审计: " + finding.getCategory());
        projection.setDescription(finding.getConclusion());
        projection.setFile(source.getFile());
        projection.setLine(source.getDeliveredRange().getStartLine());
        projection.setMethodName(finding.getOperationAnchor());
        projection.setProofStatus(FindingVerdict.CANDIDATE);
        Map<String, Object> evidence = new LinkedHashMap<String, Object>();
        evidence.put("contractVersion", 2);
        evidence.put("assessmentId", assessmentId);
        evidence.put("snapshotId", context.getSnapshotId());
        evidence.put("runFingerprint", context.fingerprint());
        evidence.put("finding", finding);
        evidence.put("claims", assessment.getClaims());
        evidence.put("sourceReceipts", assessment.getEvidenceMetadata());
        projection.setPatrolEvidence(evidence);
        return projection;
    }
}
