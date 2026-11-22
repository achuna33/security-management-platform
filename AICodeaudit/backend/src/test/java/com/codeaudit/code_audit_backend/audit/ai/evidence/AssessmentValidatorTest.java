package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.Claim;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.ClaimResult;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.Dimension;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.Finding;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class AssessmentValidatorTest {
    private final AssessmentValidator validator = new AssessmentValidator();

    @Test
    void sourceReceiptsAloneCannotCloseAuthorizationOperation() {
        AssessmentValidator.ValidationContext context = context();
        context.setScope("authz:operation");
        String receipt = receipt(context);
        AuditUnitAssessment proposal = proposal(context);
        for (Dimension dimension : Dimension.values()) {
            String claimId = dimension.name().toLowerCase(java.util.Locale.ROOT);
            Claim claim = claim(claimId, dimension, ClaimResult.SATISFIED, receipt);
            claim.setApplicableScope(context.getScope());
            context.getRequiredClaims().add(claim);
            context.getClaimSourceRequirements().put(claimId, java.util.Collections.singletonList("orders-load"));
            proposal.getClaims().add(claim);
        }
        AuditUnitAssessment result = validator.validate(proposal, context);
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, result.getSemanticCoverage());
        assertTrue(result.getClaims().stream().allMatch(value -> value.getResult() == ClaimResult.UNKNOWN));
        assertTrue(result.getDebts().stream().anyMatch(value -> "AUTHORIZATION_SEMANTIC_EVIDENCE_GAP".equals(value.getKind())));
    }

    @Test
    void modelAnalysisCannotSupplyServerAuthorizationEvidence() {
        AssessmentValidator.ValidationContext context = context();
        context.setScope("authz:operation");
        Claim claim = claim("object", Dimension.OBJECT, ClaimResult.VIOLATED, receipt(context));
        claim.setApplicableScope(context.getScope());
        context.getRequiredClaims().add(claim);
        AuditUnitAssessment proposal = proposal(context);
        proposal.getClaims().add(claim);
        proposal.setAuthorizationAnalysis(new AuditAuthorizationAnalysis());
        AuditUnitAssessment result = validator.validate(proposal, context);
        assertEquals(ClaimResult.UNKNOWN, result.getClaims().get(0).getResult());
        assertNull(result.getAuthorizationAnalysis());
        assertTrue(result.getDebts().stream().anyMatch(value -> "SERVER_ANALYSIS_NOT_MODEL_SUBMITTABLE".equals(value.getKind())));
    }

    @Test
    void authorizationModelCannotAddAnotherObjectClaimOutsideFrozenObligations() {
        AssessmentValidator.ValidationContext context = context();
        context.setScope("authz:operation");
        Claim claim = claim("invented-object", Dimension.OBJECT, ClaimResult.VIOLATED, receipt(context));
        claim.setApplicableScope(context.getScope());
        AuditUnitAssessment proposal = proposal(context);
        proposal.getClaims().add(claim);
        AuditUnitAssessment result = validator.validate(proposal, context);
        assertTrue(result.getClaims().isEmpty());
        assertTrue(result.getDebts().stream().anyMatch(value -> "INVALID_AUTHORIZATION_CLAIM_ID".equals(value.getKind())));
    }

    @Test
    void serverSourceRequirementsCannotBeErasedByModelOrBorrowedAcrossClaims() {
        AssessmentValidator.ValidationContext context = context();
        String receipt = receipt(context);
        SourceEvidenceRequirement another = new SourceEvidenceRequirement();
        another.setTargetId("another-entry"); another.setFile("Other.java");
        another.setSourceSha256("other-source"); another.setRequiredRange(new SourceEvidenceBundle.Range(1, 1, 1, 20));
        another.setResolution("RESOLVED"); context.getSourceRequirements().put(another.getTargetId(), another);
        context.getClaimSourceRequirements().put("tenant", java.util.Collections.singletonList(another.getTargetId()));
        Claim object = claim("object", Dimension.OBJECT, ClaimResult.SATISFIED, receipt);
        Claim tenant = claim("tenant", Dimension.TENANT, ClaimResult.NOT_APPLICABLE, receipt);
        context.getRequiredClaims().addAll(Arrays.asList(object, tenant));
        AuditUnitAssessment proposal = proposal(context); proposal.getClaims().addAll(Arrays.asList(object, tenant));
        proposal.getSourceRequirements().put("another-entry", context.getSourceRequirements().get("orders-load"));
        proposal.getClaimSourceRequirements().put("tenant", java.util.Collections.singletonList("orders-load"));
        AuditUnitAssessment result = validator.validate(proposal, context);
        assertEquals(ClaimResult.SATISFIED, result.getClaims().get(0).getResult());
        assertEquals(ClaimResult.UNKNOWN, result.getClaims().get(1).getResult());
        assertTrue(result.getDebts().stream().anyMatch(debt -> "CLAIM_SOURCE_SCOPE_GAP".equals(debt.getKind())
                && "another-entry".equals(debt.getTargetRef())));
        assertEquals("Other.java", result.getSourceRequirements().get("another-entry").getFile());
        assertEquals(java.util.Collections.singletonList("another-entry"), result.getClaimSourceRequirements().get("tenant"));
    }

    @Test
    void unresolvedTargetsAndUnboundExtraClaimsNeverCloseUsingOnlyACompleteReceipt() {
        AssessmentValidator.ValidationContext context = context(); String receipt = receipt(context);
        context.getSourceRequirements().get("orders-load").setResolution("UNRESOLVED");
        Claim object = claim("object", Dimension.OBJECT, ClaimResult.SATISFIED, receipt);
        Claim extra = claim("model-extra", Dimension.STATE, ClaimResult.NOT_APPLICABLE, receipt);
        context.getRequiredClaims().add(object);
        AuditUnitAssessment proposal = proposal(context); proposal.getClaims().addAll(Arrays.asList(object, extra));
        AuditUnitAssessment result = validator.validate(proposal, context);
        assertTrue(result.getClaims().stream().allMatch(claim -> claim.getResult() == ClaimResult.UNKNOWN));
        assertTrue(result.getDebts().stream().anyMatch(debt -> "CLAIM_SOURCE_TARGET_UNRESOLVED".equals(debt.getKind())));
        assertTrue(result.getDebts().stream().anyMatch(debt -> "CLAIM_SOURCE_REQUIREMENTS_MISSING".equals(debt.getKind())));
    }

    @Test
    void missingRequiredDimensionCannotBeDeletedByModel() {
        AssessmentValidator.ValidationContext context = context();
        AuditUnitAssessment proposal = proposal(context);
        Claim identity = claim("identity", Dimension.IDENTITY, ClaimResult.SATISFIED, receipt(context));
        context.getRequiredClaims().add(identity);
        context.getRequiredClaims().add(claim("object", Dimension.OBJECT, ClaimResult.UNKNOWN, null));
        proposal.getClaims().add(identity);
        AuditUnitAssessment result = validator.validate(proposal, context);
        assertEquals(2, result.getClaims().size());
        assertEquals(ClaimResult.SATISFIED, result.getClaims().get(0).getResult());
        assertEquals(ClaimResult.UNKNOWN, result.getClaims().get(1).getResult());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, result.getSemanticCoverage());
        assertTrue(result.getFindings().isEmpty());
    }

    @Test
    void partialDeliveryAndContextRemovalCannotSupportNegativeConclusions() {
        for (boolean clipped : Arrays.asList(true, false)) {
            AssessmentValidator.ValidationContext context = context();
            SourceEvidenceBundle evidence = evidence(context);
            if (clipped) {
                evidence.limitContent(3);
            }
            context.getTrustedReceipts().put(evidence.getDeliveryReceiptId(), evidence);
            if (clipped) {
                context.getFinalInputReceiptIds().add(evidence.getDeliveryReceiptId());
            }
            Claim claim = claim("object", Dimension.OBJECT, ClaimResult.SATISFIED, evidence.getDeliveryReceiptId());
            context.getRequiredClaims().add(claim);
            AuditUnitAssessment proposal = proposal(context);
            proposal.getClaims().add(claim);
            AuditUnitAssessment result = validator.validate(proposal, context);
            assertEquals(ClaimResult.UNKNOWN, result.getClaims().get(0).getResult());
            assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, result.getSemanticCoverage());
        }
    }

    @Test
    void independentFindingsArePreservedWhileAnotherDimensionRemainsOpen() {
        AssessmentValidator.ValidationContext context = context();
        String receipt = receipt(context);
        Claim object = claim("object", Dimension.OBJECT, ClaimResult.VIOLATED, receipt);
        Claim tenant = claim("tenant", Dimension.TENANT, ClaimResult.VIOLATED, receipt);
        context.getRequiredClaims().addAll(Arrays.asList(object, tenant,
                claim("field", Dimension.FIELD, ClaimResult.UNKNOWN, null)));
        AuditUnitAssessment proposal = proposal(context);
        proposal.getClaims().addAll(Arrays.asList(object, tenant));
        proposal.getFindings().add(finding("object", "orders.load", receipt));
        proposal.getFindings().add(finding("tenant", "orders.update", receipt));
        AuditUnitAssessment result = validator.validate(proposal, context);
        assertEquals(2, result.getFindings().size());
        assertNotEquals(result.getFindings().get(0).getFindingKey(), result.getFindings().get(1).getFindingKey());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, result.getSemanticCoverage());
        assertEquals(AuditUnitAssessment.ExecutionState.COMPLETED, result.getExecutionState());
    }

    @Test
    void closedCoverageDoesNotMeanNoFindingsAndForgedKeysAreReplaced() {
        AssessmentValidator.ValidationContext context = context();
        String receipt = receipt(context);
        Claim object = claim("object", Dimension.OBJECT, ClaimResult.VIOLATED, receipt);
        context.getRequiredClaims().add(object);
        AuditUnitAssessment proposal = proposal(context);
        proposal.getClaims().add(object);
        Finding finding = finding("object", "orders.load", receipt);
        finding.setFindingKey("forged");
        proposal.getFindings().add(finding);
        AuditUnitAssessment result = validator.validate(proposal, context);
        assertEquals(AuditUnitAssessment.SemanticCoverage.CLOSED, result.getSemanticCoverage());
        assertEquals(1, result.getFindings().size());
        assertTrue(result.getFindings().get(0).getFindingKey().startsWith("audit-v2|"));
        assertNotEquals("forged", result.getFindings().get(0).getFindingKey());
    }

    @Test
    void untrustedOrForeignReceiptsAndChangedInputsNeverCloseCoverage() {
        AssessmentValidator.ValidationContext context = context();
        SourceEvidenceBundle evidence = evidence(context);
        evidence.setSnapshotId(99L);
        context.getTrustedReceipts().put(evidence.getDeliveryReceiptId(), evidence);
        context.getFinalInputReceiptIds().add(evidence.getDeliveryReceiptId());
        Claim object = claim("object", Dimension.OBJECT, ClaimResult.SATISFIED, evidence.getDeliveryReceiptId());
        context.getRequiredClaims().add(object);
        AuditUnitAssessment proposal = proposal(context);
        proposal.getClaims().add(object);
        assertEquals(ClaimResult.UNKNOWN, validator.validate(proposal, context).getClaims().get(0).getResult());
        proposal.setRunFingerprint("another run");
        AuditUnitAssessment invalid = validator.validate(proposal, context);
        assertEquals(AuditUnitAssessment.ExecutionState.FAILED, invalid.getExecutionState());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, invalid.getSemanticCoverage());
    }

    @Test
    void declarationWindowsMustCoverServerTargetsForThisClaimAndActuallyReachFinalInput() {
        for (String scenario : Arrays.asList("GOOD", "TRUNCATED", "CROSS_CLAIM", "METHOD_TARGET", "HISTORICAL", "NOT_FINAL")) {
            AssessmentValidator.ValidationContext context = context(); String methodReceipt = receipt(context);
            SourceEvidenceBundle window = SourceEvidenceBundle.fromSource("artifact", "Order.java",
                    "preamble\nclass Order { Long id; }\ntrailer".getBytes(StandardCharsets.UTF_8), 2, 1, 2, 1000);
            window.setSnapshotId(context.getRunContext().getSnapshotId());
            SourceEvidenceRequirement target = new SourceEvidenceRequirement(); target.setTargetId("order-declaration");
            target.setFile("Order.java"); target.setSourceSha256(window.getSourceSha256()); target.setRequiredRange(window.getExtractedRange());
            target.setResolution("RESOLVED"); target.setRangeKind("DECLARATION");
            if ("METHOD_TARGET".equals(scenario)) target.setRangeKind(null);
            if ("HISTORICAL".equals(scenario)) target.setVersion("claim-source-requirement/1");
            if ("TRUNCATED".equals(scenario)) window.limitContent(5);
            context.getSourceRequirements().put(target.getTargetId(), target);
            context.getClaimSourceRequirements().put("CROSS_CLAIM".equals(scenario) ? "tenant" : "object",
                    Arrays.asList("orders-load", target.getTargetId()));
            context.getTrustedReceipts().put(window.getDeliveryReceiptId(), window);
            if (!"NOT_FINAL".equals(scenario)) context.getFinalInputReceiptIds().add(window.getDeliveryReceiptId());
            Claim object = claim("object", Dimension.OBJECT, ClaimResult.SATISFIED, methodReceipt);
            object.getEvidenceRefs().add(window.getDeliveryReceiptId()); context.getRequiredClaims().add(object);
            AuditUnitAssessment proposal = proposal(context); proposal.getClaims().add(object);
            AuditUnitAssessment result = validator.validate(proposal, context);
            assertEquals("GOOD".equals(scenario) ? ClaimResult.SATISFIED : ClaimResult.UNKNOWN,
                    result.getClaims().get(0).getResult(), scenario);
            if (!"GOOD".equals(scenario)) assertTrue(result.getDebts().stream()
                    .anyMatch(debt -> "CLAIM_EVIDENCE_GAP".equals(debt.getKind())), scenario);
        }
    }

    private AssessmentValidator.ValidationContext context() {
        AuditRunContext run = new AuditRunContext();
        run.setProjectId(1L);
        run.setOwnerKind("PATROL");
        run.setOwnerId(1L);
        run.setSnapshotId(1L);
        run.setArtifactRef("artifact");
        run.setArtifactSha256("artifact-sha");
        run.setInventoryVersion("inventory");
        run.setExtractorVersion("extractor");
        run.setFactsDigest("facts");
        run.setPolicyDigest("policy");
        run.setConfigDigest("config");
        run.setModelFingerprint("model");
        run.setPromptDigest("prompt");
        run.setSkillDigest("skill");
        run.setToolsetDigest("tools");
        run.setEvaluationMode("mock");
        AssessmentValidator.ValidationContext context = new AssessmentValidator.ValidationContext();
        context.setRunContext(run);
        context.setPlanUnitId(1L);
        context.setAttemptNo(1);
        context.setScope("snapshot-entry-1");
        context.setStableScopeAnchor("GET|/orders/{id}|Orders.load");
        SourceEvidenceBundle source = evidence(context);
        SourceEvidenceRequirement requirement = new SourceEvidenceRequirement();
        requirement.setTargetId("orders-load"); requirement.setFile(source.getFile());
        requirement.setSourceSha256(source.getSourceSha256()); requirement.setRequiredRange(source.getDeliveredRange());
        requirement.setResolution("RESOLVED"); context.getSourceRequirements().put(requirement.getTargetId(), requirement);
        for (String claimId : Arrays.asList("identity", "object", "tenant", "field"))
            context.getClaimSourceRequirements().put(claimId, java.util.Collections.singletonList(requirement.getTargetId()));
        return context;
    }

    private SourceEvidenceBundle evidence(AssessmentValidator.ValidationContext context) {
        SourceEvidenceBundle result = SourceEvidenceBundle.fromSource("artifact", "Orders.java",
                "public Order load() { return repository.load(id); }".getBytes(StandardCharsets.UTF_8),
                1, 1, Integer.MAX_VALUE, 1000);
        result.setSnapshotId(context.getRunContext().getSnapshotId());
        return result;
    }

    private String receipt(AssessmentValidator.ValidationContext context) {
        SourceEvidenceBundle evidence = evidence(context);
        context.getTrustedReceipts().put(evidence.getDeliveryReceiptId(), evidence);
        context.getFinalInputReceiptIds().add(evidence.getDeliveryReceiptId());
        return evidence.getDeliveryReceiptId();
    }

    private AuditUnitAssessment proposal(AssessmentValidator.ValidationContext context) {
        AuditUnitAssessment proposal = new AuditUnitAssessment();
        proposal.setScope(context.getScope());
        proposal.setRunFingerprint(context.getRunContext().fingerprint());
        return proposal;
    }

    private Claim claim(String id, Dimension dimension, ClaimResult result, String receipt) {
        Claim claim = new Claim();
        claim.setClaimId(id);
        claim.setDimension(dimension);
        claim.setSubjectRef("principal");
        claim.setActionRef("read");
        claim.setResourceRef("orders");
        claim.setApplicableScope("snapshot-entry-1");
        claim.setResult(result);
        claim.setReason("Code evidence and applicable policy relation evaluated in this scope");
        if (receipt != null) {
            claim.getEvidenceRefs().add(receipt);
        }
        return claim;
    }

    private Finding finding(String claimId, String operation, String receipt) {
        Finding finding = new Finding();
        finding.setCategory("IDOR");
        finding.setOperationAnchor(operation);
        finding.setBoundaryAnchor("request-to-resource");
        finding.setConclusion("Independent code witness for the evaluated constraint");
        finding.getViolatedClaims().add(claimId);
        finding.getAffectedScopes().add("snapshot-entry-1");
        finding.getWitnessPath().add("Orders.load -> repository.load");
        finding.getEvidenceRefs().add(receipt);
        return finding;
    }
}
