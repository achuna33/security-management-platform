package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import org.springframework.stereotype.Component;
import java.util.*;

@Component
public class AuditReviewPolicy {
    public static final String VERSION = AuditReviewSampling.VERSION;
    public static final String SEED = AuditReviewSampling.SEED;

    public Map<String, AuditUnitAssessment.Review> select(Long snapshotId, List<EntryVariant> entries) {
        return AuditReviewSampling.select(snapshotId, entries);
    }

    public AuditUnitAssessment compare(AuditUnitAssessment primary, AuditUnitAssessment independent,
            AuditUnitAssessment.Review selection) {
        if (primary == null || selection == null || !VERSION.equals(selection.getPolicyVersion())) {
            throw new IllegalArgumentException("REVIEW_CONTEXT_REQUIRED");
        }
        primary.setReview(selection);
        selection.getPublishableFindingKeys().clear();
        selection.getConflictingClaimIds().clear();
        selection.getInheritedFindingReviews().clear();
        selection.setIndependentAssessment(null);
        if (!primary.getFindings().isEmpty()) {
            selection.setSelected(true);
            selection.setSelectionReason("FINDING_REVIEW");
            selection.setInclusionProbability(1.0);
        }
        if (!selection.isSelected()) return primary;
        if (primary.getExecutionState() != AuditUnitAssessment.ExecutionState.COMPLETED
                || !AssessmentValidator.VERSION.equals(primary.getValidatorVersion())
                || independent == null || independent.getExecutionState() != AuditUnitAssessment.ExecutionState.COMPLETED
                || !AssessmentValidator.VERSION.equals(independent.getValidatorVersion())
                || !Objects.equals(primary.getRunFingerprint(), independent.getRunFingerprint())
                || !Objects.equals(primary.getPlanUnitId(), independent.getPlanUnitId())
                || primary.getAttemptNo() != independent.getAttemptNo()
                || !Objects.equals(primary.getScope(), independent.getScope())) {
            selection.setState("NOT_EXECUTED");
            selection.setIndependentAssessment(independent);
            debt(primary, "INDEPENDENT_REVIEW_NOT_EXECUTED", null);
            return primary;
        }
        selection.setIndependentAssessment(independent);
        Map<String, AuditUnitAssessment.ClaimResult> results = new HashMap<String, AuditUnitAssessment.ClaimResult>();
        for (AuditUnitAssessment.Debt debt : primary.getDebts()) {
            if ("CONTINUATION_CLAIM_CONFLICT".equals(debt.getKind()) && debt.getClaimId() != null) {
                selection.getConflictingClaimIds().add(debt.getClaimId());
            }
        }
        for (AuditUnitAssessment.Debt debt : independent.getDebts()) {
            if ("CONTINUATION_CLAIM_CONFLICT".equals(debt.getKind()) && debt.getClaimId() != null
                    && !selection.getConflictingClaimIds().contains(debt.getClaimId())) {
                selection.getConflictingClaimIds().add(debt.getClaimId());
            }
        }
        for (AuditUnitAssessment.Claim claim : independent.getClaims()) results.put(claim.getClaimId(), claim.getResult());
        for (AuditUnitAssessment.Claim claim : primary.getClaims()) {
            if (claim.getResult() != results.remove(claim.getClaimId())) {
                selection.getConflictingClaimIds().add(claim.getClaimId());
                debt(primary, "INDEPENDENT_REVIEW_CONFLICT", claim.getClaimId());
            }
        }
        for (String extra : results.keySet()) {
            selection.getConflictingClaimIds().add(extra);
            debt(primary, "INDEPENDENT_REVIEW_CONFLICT", extra);
        }
        Map<String, AuditUnitAssessment.Finding> secondary = new LinkedHashMap<String, AuditUnitAssessment.Finding>();
        for (AuditUnitAssessment.Finding finding : independent.getFindings()) secondary.put(finding.getFindingKey(), finding);
        boolean findingConflict = false;
        for (AuditUnitAssessment.Finding finding : primary.getFindings()) {
            if (secondary.remove(finding.getFindingKey()) != null
                    && Collections.disjoint(finding.getViolatedClaims(), selection.getConflictingClaimIds())) {
                selection.getPublishableFindingKeys().add(finding.getFindingKey());
            } else findingConflict = true;
        }
        if (!secondary.isEmpty()) {
            primary.getFindings().addAll(secondary.values());
            primary.getEvidenceMetadata().putAll(independent.getEvidenceMetadata());
            Set<String> receipts = new LinkedHashSet<String>(primary.getReceipts());
            receipts.addAll(independent.getReceipts());
            primary.setReceipts(new ArrayList<String>(receipts));
            findingConflict = true;
        }
        if (findingConflict) debt(primary, "INDEPENDENT_FINDING_CONFLICT", null);
        boolean unresolved = !independent.getDebts().isEmpty();
        if (unresolved) debt(primary, "INDEPENDENT_REVIEW_EVIDENCE_GAP", null);
        selection.setState(findingConflict || !selection.getConflictingClaimIds().isEmpty() ? "CONFLICT"
                : unresolved ? "EVIDENCE_GAP" : "AGREED");
        return primary;
    }

    private static void debt(AuditUnitAssessment assessment, String kind, String claimId) {
        AuditUnitAssessment.Debt debt = new AuditUnitAssessment.Debt();
        debt.setDebtId(AuditRunContext.digest(Arrays.asList(assessment.getScope(), kind, claimId)));
        debt.setKind(kind);
        debt.setClaimId(claimId);
        debt.setTargetRef(assessment.getScope());
        assessment.getDebts().add(debt);
        assessment.setSemanticCoverage(AuditUnitAssessment.SemanticCoverage.OPEN);
    }
}
