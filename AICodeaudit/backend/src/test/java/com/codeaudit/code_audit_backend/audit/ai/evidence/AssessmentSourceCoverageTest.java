package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AssessmentSourceCoverageTest {
    @Test
    void persistedServerProofWorksWithoutCopyingSourceContentIntoAssessment() {
        AuditUnitAssessment assessment = AssessmentSourceProofFixture.closed();
        assertNull(AssessmentSourceCoverage.closureGap(assessment));
        assertTrue(assessment.getEvidenceMetadata().values().stream().allMatch(source -> source.getContent() == null));
    }

    @Test
    void historicalOrMissingProofIsNotPromotedByStoredClosedLabel() {
        AuditUnitAssessment assessment = AssessmentSourceProofFixture.closed();
        assessment.setValidatorVersion("assessment-validator/2.0");
        assertEquals("HISTORICAL_VALIDATOR_REASSESSMENT_REQUIRED", AssessmentSourceCoverage.closureGap(assessment));
        assessment.setValidatorVersion(AssessmentValidator.VERSION); assessment.getSourceRequirements().clear();
        assertEquals("SOURCE_SCOPE_PROOF_MISSING", AssessmentSourceCoverage.closureGap(assessment));
    }

    @Test
    void changedScopeHashOrReceiptRangeFailsReadSideClosure() {
        AuditUnitAssessment assessment = AssessmentSourceProofFixture.closed();
        assessment.getSourceRequirements().get("orders-load").setSourceSha256("other");
        assertNotNull(AssessmentSourceCoverage.closureGap(assessment));
        assessment = AssessmentSourceProofFixture.closed();
        assessment.getEvidenceMetadata().values().iterator().next().setDeliveredRange(new SourceEvidenceBundle.Range(1, 1, 1, 4));
        assertNotNull(AssessmentSourceCoverage.closureGap(assessment));
        assessment = AssessmentSourceProofFixture.closed(); assessment.getClaimSourceRequirements().clear();
        assertNotNull(AssessmentSourceCoverage.closureGap(assessment));
    }

    @Test
    void unresolvedExecutionOrDebtsCannotBeHiddenBehindClosedLabel() {
        AuditUnitAssessment assessment = AssessmentSourceProofFixture.closed();
        assessment.setExecutionState(AuditUnitAssessment.ExecutionState.FAILED);
        assertEquals("ASSESSMENT_SCOPE_NOT_CLOSED", AssessmentSourceCoverage.closureGap(assessment));
        assessment = AssessmentSourceProofFixture.closed(); assessment.getDebts().add(new AuditUnitAssessment.Debt());
        assertEquals("ASSESSMENT_SCOPE_NOT_CLOSED", AssessmentSourceCoverage.closureGap(assessment));
        assessment = AssessmentSourceProofFixture.closed(); assessment.getClaims().get(0).setResult(AuditUnitAssessment.ClaimResult.UNKNOWN);
        assertEquals("CLAIM_UNRESOLVED", AssessmentSourceCoverage.closureGap(assessment));
    }
}
