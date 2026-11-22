package com.codeaudit.code_audit_backend.audit.ai.evidence;

import java.util.*;

final class AssessmentSourceCoverage {
    private AssessmentSourceCoverage() { }

    static String closureGap(AuditUnitAssessment assessment) {
        if (assessment == null || !AssessmentValidator.VERSION.equals(assessment.getValidatorVersion()))
            return "HISTORICAL_VALIDATOR_REASSESSMENT_REQUIRED";
        if (assessment.getExecutionState() != AuditUnitAssessment.ExecutionState.COMPLETED
                || assessment.getDebts() == null || !assessment.getDebts().isEmpty()) return "ASSESSMENT_SCOPE_NOT_CLOSED";
        if (assessment.getClaims() == null || assessment.getClaims().isEmpty() || assessment.getClaims().size() > 500
                || assessment.getSourceRequirements() == null || assessment.getSourceRequirements().size() > 128
                || assessment.getClaimSourceRequirements() == null || assessment.getEvidenceMetadata() == null)
            return "SOURCE_SCOPE_PROOF_MISSING";
        for (AuditUnitAssessment.Claim claim : assessment.getClaims()) {
            if (claim == null || claim.getResult() == null || claim.getResult() == AuditUnitAssessment.ClaimResult.UNKNOWN)
                return "CLAIM_UNRESOLVED";
            if (assessment.getScope() != null && assessment.getScope().startsWith("authz:")) {
                if (assessment.getAuthorizationAnalysis() == null
                        || !claim.getResult().name().equals(assessment.getAuthorizationAnalysis().verifiedResult(claim.getDimension()))) {
                    return "AUTHORIZATION_SEMANTIC_EVIDENCE_GAP";
                }
            }
            if (claim.getResult() == AuditUnitAssessment.ClaimResult.VIOLATED) continue;
            List<String> targetIds = assessment.getClaimSourceRequirements().get(claim.getClaimId());
            if (targetIds == null || targetIds.isEmpty() || targetIds.size() > 128
                    || claim.getEvidenceRefs() == null || claim.getEvidenceRefs().isEmpty() || claim.getEvidenceRefs().size() > 100)
                return "SOURCE_SCOPE_PROOF_MISSING";
            for (String targetId : targetIds) {
                if (targetId == null || targetId.isEmpty()) return "SOURCE_SCOPE_PROOF_MISSING";
                SourceEvidenceRequirement target = assessment.getSourceRequirements().get(targetId);
                if (target == null || !targetId.equals(target.getTargetId())) return "SOURCE_SCOPE_PROOF_MISSING";
                boolean covered = false;
                for (String ref : claim.getEvidenceRefs()) {
                    SourceEvidenceBundle evidence = assessment.getEvidenceMetadata().get(ref);
                    if (evidence != null && Objects.equals(ref, evidence.getDeliveryReceiptId()) && target.coveredBy(evidence)) {
                        covered = true; break;
                    }
                }
                if (!covered) return "SOURCE_SCOPE_PROOF_MISSING";
            }
        }
        return null;
    }
}
