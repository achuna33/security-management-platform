package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditReviewPolicyTest {
    private final AuditReviewPolicy policy = new AuditReviewPolicy();

    @Test
    void samplingIsReproducibleAndKeepsEveryNonemptyLanguageFrameworkStratum() {
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        for (int index = 0; index < 25; index++) entries.add(entry("java-" + index, "java"));
        entries.add(entry("python-1", "python"));
        Map<String, AuditUnitAssessment.Review> original = policy.select(3L, entries);
        Collections.reverse(entries);
        assertEquals(original, policy.select(3L, entries));
        assertEquals(4L, original.values().stream().filter(AuditUnitAssessment.Review::isSelected).count());
        assertTrue(original.get("python-1").isSelected());
        assertEquals(1.0, original.get("python-1").getInclusionProbability());
        assertEquals(3.0 / 25, original.get("java-0").getInclusionProbability());
        assertTrue(original.values().stream().allMatch(review -> review.getIndependentAssessment() == null));
    }

    @Test
    void anyPrimaryFindingForcesReviewEvenWhenNotSampled() {
        AuditUnitAssessment primary = assessment(AuditUnitAssessment.ClaimResult.VIOLATED, "finding-one");
        AuditUnitAssessment.Review review = selection(false);
        policy.compare(primary, null, review);
        assertTrue(review.isSelected());
        assertEquals("FINDING_REVIEW", review.getSelectionReason());
        assertEquals("NOT_EXECUTED", review.getState());
        assertEquals(1, primary.getFindings().size());
        assertTrue(review.getPublishableFindingKeys().isEmpty());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, primary.getSemanticCoverage());
    }

    @Test
    void matchingFindingsCanPublishWhileAnotherDimensionRemainsUnknown() {
        AuditUnitAssessment primary = assessment(AuditUnitAssessment.ClaimResult.VIOLATED, "same-root");
        AuditUnitAssessment independent = assessment(AuditUnitAssessment.ClaimResult.VIOLATED, "same-root");
        independent.getDebts().add(new AuditUnitAssessment.Debt());
        AuditUnitAssessment.Review review = selection(true);
        policy.compare(primary, independent, review);
        assertEquals(Collections.singletonList("same-root"), review.getPublishableFindingKeys());
        assertEquals("EVIDENCE_GAP", review.getState());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, primary.getSemanticCoverage());
    }

    @Test
    void disagreementNeverClosesByVoteOrErasesEitherWitness() {
        AuditUnitAssessment primary = assessment(AuditUnitAssessment.ClaimResult.VIOLATED, "first-root");
        AuditUnitAssessment independent = assessment(AuditUnitAssessment.ClaimResult.SATISFIED, "second-root");
        AuditUnitAssessment.Review review = selection(true);
        policy.compare(primary, independent, review);
        assertEquals("CONFLICT", review.getState());
        assertEquals(2, primary.getFindings().size());
        assertEquals(Collections.singletonList("object-claim"), review.getConflictingClaimIds());
        assertTrue(review.getPublishableFindingKeys().isEmpty());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, primary.getSemanticCoverage());
        assertSame(independent, review.getIndependentAssessment());
    }

    @Test
    void failedOrDifferentContextReviewCannotAuthorizePublication() {
        AuditUnitAssessment primary = assessment(AuditUnitAssessment.ClaimResult.VIOLATED, "same-root");
        AuditUnitAssessment independent = assessment(AuditUnitAssessment.ClaimResult.VIOLATED, "same-root");
        independent.setRunFingerprint("other-model-context");
        AuditUnitAssessment.Review review = selection(true);
        review.getPublishableFindingKeys().add("forged-key");
        policy.compare(primary, independent, review);
        assertEquals("NOT_EXECUTED", review.getState());
        assertTrue(review.getPublishableFindingKeys().isEmpty());
    }

    private EntryVariant entry(String key, String language) {
        EntryVariant entry = new EntryVariant();
        entry.setSnapshotId(3L);
        entry.setEntryKey(key);
        entry.setLanguage(language);
        entry.setFramework("framework");
        entry.setEntryKind("HTTP");
        entry.setResolution("RESOLVED_LOCATION");
        return entry;
    }

    private AuditUnitAssessment.Review selection(boolean selected) {
        AuditUnitAssessment.Review review = new AuditUnitAssessment.Review();
        review.setPolicyVersion(AuditReviewPolicy.VERSION);
        review.setSelected(selected);
        review.setState(selected ? "NOT_EXECUTED" : "NOT_SELECTED");
        return review;
    }

    private AuditUnitAssessment assessment(AuditUnitAssessment.ClaimResult result, String findingKey) {
        AuditUnitAssessment assessment = new AuditUnitAssessment();
        assessment.setRunFingerprint("same-context");
        assessment.setPlanUnitId(1L);
        assessment.setAttemptNo(1);
        assessment.setScope("same-scope");
        assessment.setValidatorVersion(AssessmentValidator.VERSION);
        assessment.setExecutionState(AuditUnitAssessment.ExecutionState.COMPLETED);
        assessment.setSemanticCoverage(AuditUnitAssessment.SemanticCoverage.CLOSED);
        AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim();
        claim.setClaimId("object-claim");
        claim.setResult(result);
        assessment.getClaims().add(claim);
        AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
        finding.setFindingKey(findingKey);
        finding.getViolatedClaims().add("object-claim");
        assessment.getFindings().add(finding);
        return assessment;
    }
}
