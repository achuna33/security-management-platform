package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditAssessmentContinuationPolicyTest {
    @Test
    void authorizationProofCannotDisappearOrChangeAcrossContinuation() {
        AuditUnitAssessment previous = assessment();
        previous.setScope("authz:operation");
        AuditAuthorizationAnalysis analysis = new AuditAuthorizationAnalysis();
        analysis.setInputDigest("frozen-input");
        analysis.setPolicyContextDigest("frozen-policy");
        previous.setAuthorizationAnalysis(analysis);
        AuditUnitAssessment delta = mapper.convertValue(previous, AuditUnitAssessment.class);
        delta.setAttemptNo(2);
        delta.setAuthorizationAnalysis(null);
        assertThrows(IllegalArgumentException.class, () -> policy.merge(previous, delta, Collections.emptyList()));
        AuditAuthorizationAnalysis changed = new AuditAuthorizationAnalysis();
        changed.setInputDigest("frozen-input"); changed.setPolicyContextDigest("other-policy");
        delta.setAuthorizationAnalysis(changed);
        assertThrows(IllegalArgumentException.class, () -> policy.merge(previous, delta, Collections.emptyList()));
    }

    @Test
    void unsupportedOldAuthorizationClaimIsInvalidatedByFreshServerAnalysis() {
        AuditUnitAssessment previous = assessment(); previous.setScope("authz:operation");
        Claim old = claim("object", Dimension.OBJECT, ClaimResult.SATISFIED);
        old.setApplicableScope(previous.getScope()); previous.getClaims().add(old);
        AuditAuthorizationAnalysis analysis = new AuditAuthorizationAnalysis();
        analysis.setInputDigest("frozen-input"); previous.setAuthorizationAnalysis(analysis);
        AuditUnitAssessment delta = mapper.convertValue(previous, AuditUnitAssessment.class);
        delta.setAttemptNo(2);
        AuditUnitAssessment merged = policy.merge(previous, delta, delta.getClaims());
        assertEquals(ClaimResult.UNKNOWN, merged.getClaims().get(0).getResult());
        assertEquals(SemanticCoverage.OPEN, merged.getSemanticCoverage());
        assertTrue(merged.getDebts().stream().anyMatch(value -> "AUTHORIZATION_SEMANTIC_EVIDENCE_GAP".equals(value.getKind())));
    }
    private final ObjectMapper mapper = new ObjectMapper();
    private final AuditAssessmentContinuationPolicy policy = new AuditAssessmentContinuationPolicy(mapper);

    @Test
    void resolvedSourceDebtMergesProofWithoutDroppingOtherScopeRequirements() {
        AuditUnitAssessment previous = assessment(); previous.getClaims().add(claim("object", Dimension.OBJECT, ClaimResult.UNKNOWN));
        previous.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.UNKNOWN));
        previous.getDebts().add(debt("CLAIM_SOURCE_SCOPE_GAP", "object"));
        previous.getDebts().add(debt("CLAIM_SOURCE_TARGET_UNRESOLVED", "field"));
        SourceEvidenceRequirement first = new SourceEvidenceRequirement(); first.setTargetId("entry-a");
        first.setFile("Orders.java"); previous.getSourceRequirements().put("entry-a", first);
        previous.getClaimSourceRequirements().put("object", Collections.singletonList("entry-a"));
        previous.getClaimSourceRequirements().put("field", Collections.singletonList("entry-a"));
        AuditUnitAssessment delta = assessment(); delta.setAttemptNo(2);
        delta.getClaims().add(claim("object", Dimension.OBJECT, ClaimResult.SATISFIED));
        delta.getSourceRequirements().put("entry-a", mapper.convertValue(first, SourceEvidenceRequirement.class));
        delta.getClaimSourceRequirements().put("object", Collections.singletonList("entry-a"));
        AuditUnitAssessment merged = policy.merge(previous, delta, delta.getClaims());
        assertEquals(1, merged.getDebts().size()); assertEquals("field", merged.getDebts().get(0).getClaimId());
        assertEquals(2, merged.getClaimSourceRequirements().size()); assertEquals(SemanticCoverage.OPEN, merged.getSemanticCoverage());
        assertEquals(2, previous.getDebts().size());
        delta.getSourceRequirements().get("entry-a").setFile("Other.java");
        assertThrows(IllegalArgumentException.class, () -> policy.merge(previous, delta, delta.getClaims()));
        delta.getSourceRequirements().get("entry-a").setFile("Orders.java");
        delta.getClaimSourceRequirements().put("object", Arrays.asList("entry-a", "new-target"));
        assertThrows(IllegalArgumentException.class, () -> policy.merge(previous, delta, delta.getClaims()));
    }

    @Test
    void targetsOnlyMissingOrConflictingClaimsWithoutLeakingPriorDecisions() {
        AuditUnitAssessment previous = assessment();
        Claim object = claim("object", Dimension.OBJECT, ClaimResult.VIOLATED);
        object.setReason("PRIVATE_VERDICT"); object.getEvidenceRefs().add("receipt-before");
        previous.getClaims().add(object);
        previous.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.UNKNOWN));
        List<Claim> targets = policy.targets(previous, previous.getClaims());
        assertEquals(1, targets.size()); assertEquals("field", targets.get(0).getClaimId());
        assertNull(targets.get(0).getReason()); assertNull(targets.get(0).getReasonCode());
        assertTrue(targets.get(0).getEvidenceRefs().isEmpty());
        Review review = new Review(); review.getConflictingClaimIds().add("object"); previous.setReview(review);
        targets = policy.targets(previous, previous.getClaims());
        assertEquals(2, targets.size()); assertFalse(mapper.valueToTree(targets).toString().contains("PRIVATE_VERDICT"));
        assertEquals(ClaimResult.VIOLATED, object.getResult());
    }

    @Test
    void modelGeneratedReferenceTextIsNotReintroducedAsAServerInvestigationTarget() {
        AuditUnitAssessment previous = assessment();
        Claim required = claim("field", Dimension.FIELD, ClaimResult.UNKNOWN);
        Claim untrusted = claim("model-extra", Dimension.OBJECT, ClaimResult.UNKNOWN);
        untrusted.setResourceRef("PRIVATE_PREVIOUS_CONCLUSION"); previous.getClaims().add(untrusted);
        List<Claim> targets = policy.targets(previous, Collections.singletonList(required));
        assertEquals(Collections.singletonList(required), targets);
        assertFalse(mapper.valueToTree(targets).toString().contains("PRIVATE_PREVIOUS_CONCLUSION"));
    }

    @Test
    void fillingOneDimensionPreservesExistingWitnessReceiptsAndImmutableInput() {
        AuditUnitAssessment previous = withFinding();
        previous.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.UNKNOWN));
        previous.getDebts().add(debt("CLAIM_EVIDENCE_GAP", "field"));
        AuditUnitAssessment delta = assessment(); delta.setAttemptNo(2);
        delta.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.SATISFIED));
        delta.getClaims().add(claim("object", Dimension.OBJECT, ClaimResult.SATISFIED));
        delta.getReceipts().add("receipt-after");
        AuditUnitAssessment merged = policy.merge(previous, delta, Collections.singletonList(delta.getClaims().get(0)));
        assertEquals(1, merged.getFindings().size());
        assertEquals(ClaimResult.VIOLATED, merged.getClaims().get(0).getResult());
        assertEquals(ClaimResult.SATISFIED, merged.getClaims().get(1).getResult());
        assertEquals(Arrays.asList("receipt-before", "receipt-after"), merged.getReceipts());
        assertTrue(merged.getDebts().isEmpty()); assertEquals(SemanticCoverage.CLOSED, merged.getSemanticCoverage());
        assertEquals(ClaimResult.UNKNOWN, previous.getClaims().get(1).getResult());
        assertEquals(1, previous.getAttemptNo()); assertEquals(2, merged.getAttemptNo());
    }

    @Test
    void failedContinuationNeverErasesPriorFindingsOrBecomesClosed() {
        AuditUnitAssessment previous = withFinding();
        AuditUnitAssessment failure = assessment(); failure.setExecutionState(ExecutionState.FAILED);
        failure.getDebts().add(debt("EXECUTION_ERROR", null));
        AuditUnitAssessment merged = policy.merge(previous, failure, Collections.emptyList());
        assertEquals(1, merged.getFindings().size()); assertEquals(ExecutionState.FAILED, merged.getExecutionState());
        assertEquals(SemanticCoverage.OPEN, merged.getSemanticCoverage());
        assertEquals(Collections.singletonList("receipt-before"), merged.getReceipts());
    }

    @Test
    void contraryEvidenceIsRetainedButCannotSilentlyRetractOrRepublishTheWitness() {
        AuditUnitAssessment previous = withFinding();
        AuditUnitAssessment fresh = assessment();
        fresh.getClaims().add(claim("object", Dimension.OBJECT, ClaimResult.SATISFIED));
        fresh.getClaims().get(0).getEvidenceRefs().add("receipt-after");
        AuditUnitAssessment merged = policy.merge(previous, fresh, fresh.getClaims());
        assertEquals(1, merged.getFindings().size());
        assertTrue(merged.getDebts().stream().anyMatch(item -> "CONTINUATION_CLAIM_CONFLICT".equals(item.getKind())));
        Review selection = new Review(); selection.setPolicyVersion(AuditReviewPolicy.VERSION); selection.setSelected(true);
        AuditUnitAssessment secondary = mapper.convertValue(merged, AuditUnitAssessment.class);
        new AuditReviewPolicy().compare(merged, secondary, selection);
        assertEquals("CONFLICT", selection.getState()); assertTrue(selection.getPublishableFindingKeys().isEmpty());
        assertEquals(Collections.singletonList("object"), selection.getConflictingClaimIds());
    }

    @Test
    void failedFieldRoundRetainsIndependentObjectEvidenceButNotAGlobalAgreement() {
        AuditUnitAssessment before = withFinding();
        AuditUnitAssessment independent = mapper.convertValue(before, AuditUnitAssessment.class);
        Review priorReview = new Review(); priorReview.setPolicyVersion(AuditReviewPolicy.VERSION);
        priorReview.setState("AGREED"); priorReview.getPublishableFindingKeys().add("root-finding");
        priorReview.setIndependentAssessment(independent); before.setReview(priorReview);
        AuditUnitAssessment after = mapper.convertValue(before, AuditUnitAssessment.class);
        after.setExecutionState(ExecutionState.FAILED); after.setSemanticCoverage(SemanticCoverage.OPEN);
        Review newReview = new Review(); newReview.setPolicyVersion(AuditReviewPolicy.VERSION); newReview.setState("NOT_EXECUTED");
        after.setReview(newReview);
        policy.retainIndependentFindings(before, after, Collections.singletonList(claim("field", Dimension.FIELD, ClaimResult.UNKNOWN)));
        assertEquals("NOT_EXECUTED", after.getReview().getState());
        assertEquals(Collections.singletonList("root-finding"), after.getReview().getPublishableFindingKeys());
        assertEquals("root-finding", after.getReview().getInheritedFindingReviews().get("root-finding").getFinding().getFindingKey());
        assertEquals(1, after.getReview().getInheritedFindingReviews().get("root-finding").getClaims().size());
        newReview.getPublishableFindingKeys().clear(); newReview.getInheritedFindingReviews().clear();
        policy.retainIndependentFindings(before, after, Collections.singletonList(claim("object", Dimension.OBJECT, ClaimResult.UNKNOWN)));
        assertTrue(newReview.getPublishableFindingKeys().isEmpty());
        assertEquals(SemanticCoverage.OPEN, after.getSemanticCoverage());
    }

    @Test
    void nonClaimPolicyDebtCannotBeRemovedByAnOtherwiseCompleteResponse() {
        AuditUnitAssessment previous = assessment();
        previous.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.UNKNOWN));
        previous.getDebts().add(debt("EXTERNAL_POLICY_UNAVAILABLE", null));
        AuditUnitAssessment fresh = assessment(); fresh.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.SATISFIED));
        AuditUnitAssessment merged = policy.merge(previous, fresh, fresh.getClaims());
        assertEquals("EXTERNAL_POLICY_UNAVAILABLE", merged.getDebts().get(0).getKind());
        assertEquals(SemanticCoverage.OPEN, merged.getSemanticCoverage());
    }

    @Test
    void receiptChurnIsNotNewEvidenceAndUnknownClaimsAreNotProgress() {
        AuditUnitAssessment before = assessment(); before.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.UNKNOWN));
        SourceEvidenceBundle receipt = receipt("first", "same-content");
        before.getEvidenceMetadata().put("first", receipt);
        AuditUnitAssessment after = mapper.convertValue(before, AuditUnitAssessment.class);
        after.getEvidenceMetadata().put("second", receipt("second", "same-content"));
        ContinuationStep step = policy.progress(1, before, after, before.getClaims(), before.getClaims());
        assertEquals(0, step.getNewEvidenceRanges()); assertEquals(0, step.getResolvedClaims());
        after.getEvidenceMetadata().put("third", receipt("third", "different-content"));
        assertEquals(1, policy.progress(2, before, after, before.getClaims(), before.getClaims()).getNewEvidenceRanges());
    }

    @Test
    void crossRunAndReceiptCollisionsAreRejectedBeforeMerge() {
        AuditUnitAssessment previous = assessment(); AuditUnitAssessment fresh = assessment();
        fresh.setRunFingerprint("different-run");
        assertThrows(IllegalArgumentException.class, () -> policy.merge(previous, fresh, Collections.emptyList()));
        fresh.setRunFingerprint(previous.getRunFingerprint());
        previous.getEvidenceMetadata().put("same-id", receipt("same-id", "before"));
        fresh.getEvidenceMetadata().put("same-id", receipt("same-id", "after"));
        assertThrows(IllegalArgumentException.class, () -> policy.merge(previous, fresh, Collections.emptyList()));
    }

    @Test
    void limitsNoProgressAndFailedExecutionRemainOpenAndAreNotRetriedAsSafeCache() {
        AuditUnitAssessment previous = assessment(); assertTrue(policy.eligible(previous, 2));
        Continuation continuation = new Continuation(); continuation.setPolicyVersion(AuditAssessmentContinuationPolicy.VERSION);
        previous.setContinuation(continuation); continuation.setRoundsUsed(2);
        assertFalse(policy.eligible(previous, 2)); continuation.setRoundsUsed(1); continuation.setDisposition("NO_PROGRESS");
        assertFalse(policy.eligible(previous, 2)); continuation.setDisposition(null); previous.setExecutionState(ExecutionState.FAILED);
        assertFalse(policy.eligible(previous, 2)); assertEquals(SemanticCoverage.OPEN, previous.getSemanticCoverage());
    }

    @Test
    void openNonClaimGapTargetsAllFrozenClaimsWithoutPassingPreviousVerdicts() {
        AuditUnitAssessment previous = assessment(); previous.getClaims().add(claim("object", Dimension.OBJECT, ClaimResult.SATISFIED));
        previous.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.SATISFIED));
        AuditEvidenceGapTarget target = gap("OPEN"); previous.getEvidenceGapTargets().add(target);
        List<Claim> selected = policy.targets(previous, previous.getClaims()); assertEquals(2, selected.size());
        assertTrue(selected.stream().allMatch(item -> item.getResult() == ClaimResult.UNKNOWN && item.getEvidenceRefs().isEmpty()));
        assertFalse(policy.onlyReviewPending(previous)); previous.getEvidenceGapTargets().clear();
        AuditUnitAssessment independent = assessment(); independent.getEvidenceGapTargets().add(target);
        Review review = new Review(); review.setIndependentAssessment(independent); previous.setReview(review);
        assertEquals(2, policy.targets(previous, previous.getClaims()).size());
    }

    @Test
    void newGapSourcesAreAdditiveAndRevalidatePreviouslySatisfiedClaims() {
        AuditUnitAssessment previous = assessment(); previous.getClaims().add(claim("object", Dimension.OBJECT, ClaimResult.SATISFIED));
        previous.getClaimSourceRequirements().put("object", Collections.singletonList("entry"));
        AuditUnitAssessment delta = assessment(); delta.getClaims().add(claim("object", Dimension.OBJECT, ClaimResult.UNKNOWN));
        AuditEvidenceGapTarget target = gap("OPEN"); delta.getEvidenceGapTargets().add(target);
        delta.getSourceRequirements().put("helper", target.getSourceRequirement());
        delta.getClaimSourceRequirements().put("object", Arrays.asList("entry", "helper"));
        AuditUnitAssessment merged = policy.merge(previous, delta, delta.getClaims());
        assertEquals(ClaimResult.UNKNOWN, merged.getClaims().get(0).getResult()); assertEquals(SemanticCoverage.OPEN, merged.getSemanticCoverage());
        assertEquals(Arrays.asList("entry", "helper"), merged.getClaimSourceRequirements().get("object"));
        previous.getClaims().get(0).setResult(ClaimResult.VIOLATED);
        Finding old = new Finding(); old.setFindingKey("old-witness"); old.getViolatedClaims().add("object"); previous.getFindings().add(old);
        assertTrue(policy.merge(previous, delta, delta.getClaims()).getFindings().isEmpty());
        delta.getClaimSourceRequirements().put("object", Collections.singletonList("helper"));
        assertThrows(IllegalArgumentException.class, () -> policy.merge(previous, delta, delta.getClaims()));
        delta.getClaimSourceRequirements().put("object", Arrays.asList("entry", "helper", "unbound"));
        assertThrows(IllegalArgumentException.class, () -> policy.merge(previous, delta, delta.getClaims()));
    }

    @Test
    void receiptNonceAloneDoesNotCountAsSourceGapProgressAndVersionsCannotResumeSilently() {
        AuditUnitAssessment before = assessment(); before.getEvidenceGapTargets().add(gap("DELIVERED"));
        before.getEvidenceMetadata().put("old", receipt("old", "same-content"));
        AuditUnitAssessment after = assessment(); after.getEvidenceGapTargets().add(gap("DELIVERED"));
        after.getEvidenceMetadata().put("new", receipt("new", "same-content"));
        ContinuationStep step = policy.progress(1, before, after, Collections.emptyList(), Collections.emptyList());
        assertEquals(0, step.getNewEvidenceRanges()); assertEquals(0, step.getDeliveredGapTargets()); assertEquals(0, step.getResolvedClaims());
        before.getEvidenceGapTargets().get(0).setDisposition("OPEN");
        assertEquals(1, policy.progress(1, before, after, Collections.emptyList(), Collections.emptyList()).getDeliveredGapTargets());
        Continuation old = new Continuation(); old.setPolicyVersion("targeted-evidence-continuation/2.1"); before.setContinuation(old);
        assertFalse(policy.eligible(before, 2));
    }

    @Test
    void sourceAlreadyDeliveredDuringSubsetRoundStillInvalidatesOtherClaimsAndTheirOldFindings() {
        AuditUnitAssessment previous = withFinding(); previous.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.UNKNOWN));
        previous.getClaimSourceRequirements().put("object", Collections.singletonList("entry"));
        previous.getClaimSourceRequirements().put("field", Collections.singletonList("entry"));
        AuditUnitAssessment delta = assessment(); delta.getClaims().add(claim("field", Dimension.FIELD, ClaimResult.SATISFIED));
        AuditEvidenceGapTarget target = gap("DELIVERED"); delta.getEvidenceGapTargets().add(target);
        delta.getSourceRequirements().put("helper", target.getSourceRequirement());
        delta.getClaimSourceRequirements().put("object", Arrays.asList("entry", "helper"));
        delta.getClaimSourceRequirements().put("field", Arrays.asList("entry", "helper"));
        AuditUnitAssessment merged = policy.merge(previous, delta, delta.getClaims());
        assertEquals(ClaimResult.UNKNOWN, merged.getClaims().get(0).getResult());
        assertEquals(ClaimResult.SATISFIED, merged.getClaims().get(1).getResult()); assertTrue(merged.getFindings().isEmpty());
        assertEquals(Collections.singletonList("object"), Collections.singletonList(policy.targets(merged, previous.getClaims()).get(0).getClaimId()));
        assertEquals(Arrays.asList("entry", "helper"), merged.getClaimSourceRequirements().get("object"));
        assertEquals(SemanticCoverage.OPEN, merged.getSemanticCoverage());
        assertEquals(ClaimResult.VIOLATED, previous.getClaims().get(0).getResult()); assertEquals(1, previous.getFindings().size());
    }

    private AuditEvidenceGapTarget gap(String disposition) {
        AuditEvidenceGapTarget target = new AuditEvidenceGapTarget(); target.setTargetId("gap"); target.setRunFingerprint("bound-run");
        target.setScope("bound-entry"); target.setSourceRef("helper"); target.setReasonCode("RELATION_SOURCE_REQUIRED"); target.setDisposition(disposition);
        SourceEvidenceRequirement source = new SourceEvidenceRequirement(); source.setTargetId("helper"); source.setFile("Orders.java");
        target.setSourceRequirement(source); return target;
    }

    private AuditUnitAssessment withFinding() {
        AuditUnitAssessment result = assessment(); result.getClaims().add(claim("object", Dimension.OBJECT, ClaimResult.VIOLATED));
        Finding finding = new Finding(); finding.setFindingKey("root-finding"); finding.getViolatedClaims().add("object");
        result.getFindings().add(finding); result.getReceipts().add("receipt-before"); return result;
    }

    private AuditUnitAssessment assessment() {
        AuditUnitAssessment result = new AuditUnitAssessment(); result.setPlanUnitId(21L); result.setAttemptNo(1);
        result.setRunFingerprint("bound-run"); result.setScope("bound-entry");
        result.setValidatorVersion(AssessmentValidator.VERSION); result.setExecutionState(ExecutionState.COMPLETED);
        return result;
    }

    private Claim claim(String id, Dimension dimension, ClaimResult result) {
        Claim claim = new Claim(); claim.setClaimId(id); claim.setDimension(dimension); claim.setResult(result);
        claim.setApplicableScope("bound-entry"); claim.setSubjectRef("subject"); claim.setActionRef("action");
        claim.setResourceRef("resource"); return claim;
    }

    private Debt debt(String kind, String claimId) {
        Debt debt = new Debt(); debt.setDebtId(kind); debt.setKind(kind); debt.setClaimId(claimId); return debt;
    }

    private SourceEvidenceBundle receipt(String id, String content) {
        SourceEvidenceBundle result = new SourceEvidenceBundle(); result.setDeliveryReceiptId(id); result.setFile("Orders.java");
        result.setSourceSha256("frozen-source"); result.setDeliveredSha256(content);
        result.setDeliveredRange(new SourceEvidenceBundle.Range(1, 0, 1, 20)); return result;
    }
}
