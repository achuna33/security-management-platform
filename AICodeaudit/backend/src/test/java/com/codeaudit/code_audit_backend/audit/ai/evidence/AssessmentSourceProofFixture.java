package com.codeaudit.code_audit_backend.audit.ai.evidence;

import java.nio.charset.StandardCharsets;
import java.util.Collections;

final class AssessmentSourceProofFixture {
    private AssessmentSourceProofFixture() { }

    static AuditUnitAssessment closed() {
        AuditUnitAssessment assessment = new AuditUnitAssessment(); assessment.setValidatorVersion(AssessmentValidator.VERSION);
        assessment.setExecutionState(AuditUnitAssessment.ExecutionState.COMPLETED);
        assessment.setSemanticCoverage(AuditUnitAssessment.SemanticCoverage.CLOSED);
        SourceEvidenceBundle source = SourceEvidenceBundle.fromSource("artifact", "Orders.java",
                "class Orders { void load() {} }".getBytes(StandardCharsets.UTF_8), 1, 1, Integer.MAX_VALUE, 1000);
        source.setSnapshotId(3L); source.setContent(null);
        assessment.getEvidenceMetadata().put(source.getDeliveryReceiptId(), source); assessment.getReceipts().add(source.getDeliveryReceiptId());
        SourceEvidenceRequirement target = new SourceEvidenceRequirement(); target.setTargetId("orders-load");
        target.setFile(source.getFile()); target.setSourceSha256(source.getSourceSha256());
        target.setRequiredRange(source.getDeliveredRange()); target.setResolution("RESOLVED");
        assessment.getSourceRequirements().put(target.getTargetId(), target);
        for (AuditUnitAssessment.Dimension dimension : AuditUnitAssessment.Dimension.values()) {
            AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId(dimension.name()); claim.setDimension(dimension);
            claim.setResult(AuditUnitAssessment.ClaimResult.SATISFIED); claim.getEvidenceRefs().add(source.getDeliveryReceiptId());
            assessment.getClaims().add(claim);
            assessment.getClaimSourceRequirements().put(claim.getClaimId(), Collections.singletonList(target.getTargetId()));
        }
        return assessment;
    }
}
