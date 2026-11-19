package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitAssessment.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditEvidenceGapPlannerTest {
    @TempDir Path directory;
    private final ObjectMapper mapper = new ObjectMapper();
    private final AssessmentValidator validator = new AssessmentValidator();
    private final String method = "Object helper() { return null; }";
    private final String source = "class Orders {\n Object load() { return helper(); }\n " + method + "\n}";
    private AssessmentValidator.ValidationContext validation;
    private Map<String, Object> facts;

    @BeforeEach
    void setup() throws Exception {
        Path artifact = directory.resolve("frozen.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("Orders.java")); output.write(source.getBytes(StandardCharsets.UTF_8)); output.closeEntry();
        }
        AuditRunContext run = new AuditRunContext(); run.setProjectId(7L); run.setOwnerKind("ENTRY_PATROL"); run.setOwnerId(11L);
        run.setSnapshotId(3L); run.setArtifactRef(artifact.toString()); run.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(artifact)));
        run.setInventoryVersion("inventory/2"); run.setExtractorVersion("extractor/2"); run.setFactsDigest("facts");
        run.setPolicyDigest("policy"); run.setConfigDigest("config"); run.setModelFingerprint("model"); run.setPromptDigest("prompt");
        run.setSkillDigest("skills"); run.setToolsetDigest("tools"); run.setEvaluationMode("mock");
        validation = new AssessmentValidator.ValidationContext(); validation.setRunContext(run); validation.setScope("entry-load");
        validation.setPlanUnitId(21L); validation.setAttemptNo(1); validation.setStableScopeAnchor("GET /orders");
        Claim claim = new Claim(); claim.setClaimId("object"); claim.setDimension(Dimension.OBJECT); claim.setApplicableScope(validation.getScope());
        claim.setSubjectRef("actor"); claim.setActionRef("read"); claim.setResourceRef("orders"); validation.getRequiredClaims().add(claim);
        facts = new LinkedHashMap<String, Object>(); facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", run.getArtifactSha256(), true));
        facts.put("nodes", new ArrayList<Object>(Collections.singletonList(node())));
    }

    @Test
    void uniqueFrozenSymbolCreatesBoundSourceButNotAReceiptOrSemanticProof() throws Exception {
        try (ProjectArchiveSession session = session()) {
            AuditEvidenceGapPlanner planner = new AuditEvidenceGapPlanner(validation, session, facts);
            AuditUnitAssessment result = planner.validate(proposal("Orders.java#helper", "read_source_file"), validator);
            AuditEvidenceGapTarget target = only(result);
            assertEquals("OPEN", target.getDisposition()); assertEquals("RESOLVED", target.getSourceRequirement().getResolution());
            assertEquals(1, validation.getSourceRequirements().size()); assertEquals(1, result.getClaimSourceRequirements().get("object").size());
            assertTrue(result.getReceipts().isEmpty()); assertTrue(validation.getTrustedReceipts().isEmpty());
            assertEquals(ClaimResult.UNKNOWN, result.getClaims().get(0).getResult()); assertEquals(SemanticCoverage.OPEN, result.getSemanticCoverage());
        }
    }

    @Test
    void actualFinalInputDeliveryNeedsIndependentClaimReferencesAndRetainsPolicyDebt() throws Exception {
        try (ProjectArchiveSession session = session()) {
            SourceEvidenceBundle receipt = receipt(session, "receipt");
            AuditUnitAssessment proposal = proposal("Orders.java#helper", null);
            proposal.getClaims().get(0).setResult(ClaimResult.SATISFIED);
            AuditUnitAssessment delivered = new AuditEvidenceGapPlanner(validation, session, facts).validate(proposal, validator);
            assertEquals("DELIVERED", only(delivered).getDisposition()); assertEquals(ClaimResult.UNKNOWN, delivered.getClaims().get(0).getResult());
            proposal.getClaims().get(0).getEvidenceRefs().add(receipt.getDeliveryReceiptId());
            Debt policy = new Debt(); policy.setKind("POLICY_SEMANTICS_UNKNOWN"); policy.setTargetRef("external-policy"); proposal.getDebts().add(policy);
            AuditUnitAssessment result = new AuditEvidenceGapPlanner(validation, session, facts).validate(proposal, validator);
            assertEquals(ClaimResult.SATISFIED, result.getClaims().get(0).getResult());
            assertTrue(result.getDebts().stream().anyMatch(debt -> "POLICY_SEMANTICS_UNKNOWN".equals(debt.getKind())));
            assertFalse(result.getDebts().stream().anyMatch(debt -> "SOURCE_CONTEXT_REQUIRED".equals(debt.getKind())));
            assertEquals(SemanticCoverage.OPEN, result.getSemanticCoverage());
        }
    }

    @Test
    void crossSnapshotArtifactHashReceiptIdentityAndRemovedFinalInputCannotDeliver() throws Exception {
        for (String attack : Arrays.asList("SNAPSHOT", "ARTIFACT", "CONTENT", "RECEIPT", "FINAL_INPUT", "TRUNCATED")) {
            validation.getTrustedReceipts().clear(); validation.getFinalInputReceiptIds().clear();
            try (ProjectArchiveSession session = session()) {
                SourceEvidenceBundle receipt = receipt(session, "receipt");
                if ("SNAPSHOT".equals(attack)) receipt.setSnapshotId(99L);
                if ("ARTIFACT".equals(attack)) receipt.setArtifactRef("other.zip");
                if ("CONTENT".equals(attack)) receipt.setContent("changed");
                if ("RECEIPT".equals(attack)) receipt.setDeliveryReceiptId("fake");
                if ("FINAL_INPUT".equals(attack)) validation.getFinalInputReceiptIds().clear();
                if ("TRUNCATED".equals(attack)) receipt.setTruncated(true);
                AuditUnitAssessment result = new AuditEvidenceGapPlanner(validation, session, facts).validate(proposal("Orders.java#helper", null), validator);
                assertEquals("OPEN", only(result).getDisposition(), attack);
            }
        }
    }

    @Test
    void arbitraryPathWrongActionAndUnboundFactsRemainBlockedAcrossRecovery() throws Exception {
        for (String attack : Arrays.asList("PATH", "ACTION", "MARKER", "DUPLICATE", "BOUNDARY", "FLOAT", "HASH")) {
            Map<String, Object> changed = mapper.convertValue(facts, Map.class);
            Map<String, Object> node = (Map<String, Object>) ((List<?>) changed.get("nodes")).get(0);
            Map<String, Object> boundary = (Map<String, Object>) node.get("sourceBoundary");
            if ("MARKER".equals(attack)) changed.remove("_snapshotSourceBinding");
            if ("DUPLICATE".equals(attack)) ((List<Object>) changed.get("nodes")).add(node);
            if ("BOUNDARY".equals(attack)) boundary.put("byteEndExclusive", source.length() + 1);
            if ("FLOAT".equals(attack)) boundary.put("byteStart", 1.5);
            if ("HASH".equals(attack)) boundary.put("sourceSha256", "changed");
            try (ProjectArchiveSession session = session()) {
                AuditEvidenceGapPlanner planner = new AuditEvidenceGapPlanner(validation, session, changed);
                AuditUnitAssessment result = planner.validate(proposal("PATH".equals(attack) ? "../../etc/passwd" : "Orders.java#helper",
                        "ACTION".equals(attack) ? "shell" : null), validator);
                assertEquals("BLOCKED", only(result).getDisposition(), attack); assertNull(only(result).getSourceRequirement());
                AuditEvidenceGapPlanner recovered = new AuditEvidenceGapPlanner(validation, session, changed);
                recovered.inherit(result.getEvidenceGapTargets());
                assertEquals("BLOCKED", recovered.instructions().get(0).getDisposition(), attack);
            }
        }
    }

    @Test
    void sourceLimitAndGapLimitLeaveExplicitDebtsRatherThanSilentlyDroppingWork() throws Exception {
        for (int index = 0; index < 128; index++) {
            SourceEvidenceRequirement source = new SourceEvidenceRequirement(); source.setTargetId("source-" + index);
            validation.getSourceRequirements().put(source.getTargetId(), source);
        }
        try (ProjectArchiveSession session = session()) {
            AuditUnitAssessment result = new AuditEvidenceGapPlanner(validation, session, facts).validate(proposal("Orders.java#helper", null), validator);
            assertEquals("SOURCE_TARGET_LIMIT", only(result).getBlockedBy()); assertEquals(128, validation.getSourceRequirements().size());
            AuditEvidenceGapPlanner recovered = new AuditEvidenceGapPlanner(validation, session, facts); recovered.inherit(result.getEvidenceGapTargets());
            assertEquals("BLOCKED", recovered.instructions().get(0).getDisposition());
            AuditUnitAssessment proposal = proposal("unknown-0", null);
            for (int index = 1; index < 40; index++) {
                Debt debt = new Debt(); debt.setKind("RELATION_SOURCE_REQUIRED"); debt.setTargetRef("unknown-" + index); proposal.getDebts().add(debt);
            }
            result = new AuditEvidenceGapPlanner(validation, session, facts).validate(proposal, validator);
            assertEquals(32, result.getEvidenceGapTargets().size());
            assertTrue(result.getDebts().stream().anyMatch(debt -> "EVIDENCE_GAP_TARGET_LIMIT".equals(debt.getKind())));
        }
    }

    @Test
    void modelCannotSupplyGapCompletionAndReviewerCannotInheritReceiptOrPriorDecision() throws Exception {
        try (ProjectArchiveSession session = session()) {
            AuditUnitAssessment proposal = proposal("Orders.java#helper", null);
            AuditEvidenceGapTarget fake = new AuditEvidenceGapTarget(); fake.setTargetId("fake"); fake.setDisposition("DELIVERED");
            proposal.getEvidenceGapTargets().add(fake);
            receipt(session, "primary-receipt");
            AuditUnitAssessment primary = new AuditEvidenceGapPlanner(validation, session, facts).validate(proposal, validator);
            assertNotEquals("fake", only(primary).getTargetId()); assertEquals("DELIVERED", only(primary).getDisposition());
            validation.getTrustedReceipts().clear(); validation.getFinalInputReceiptIds().clear();
            AuditEvidenceGapPlanner reviewer = new AuditEvidenceGapPlanner(validation, session, facts); reviewer.inherit(primary.getEvidenceGapTargets());
            assertTrue(reviewer.instructions().get(0).getReceiptIds().isEmpty()); assertNull(reviewer.instructions().get(0).getDeliveryDigest());
            AuditUnitAssessment independent = reviewer.validate(proposal(null, null), validator);
            assertEquals("OPEN", only(independent).getDisposition());
            AuditEvidenceGapTarget altered = mapper.convertValue(only(primary), AuditEvidenceGapTarget.class); altered.setScope("other");
            assertThrows(IllegalArgumentException.class, () -> reviewer.inherit(Collections.singletonList(altered)));
            altered.setScope(primary.getScope()); altered.getSourceRequirement().setFile("other.java");
            assertThrows(IllegalArgumentException.class, () -> reviewer.inherit(Collections.singletonList(altered)));
        }
    }

    @Test
    void alreadyBoundSourceIdCanBeRequestedWithoutCreatingArbitraryFileAccess() throws Exception {
        try (ProjectArchiveSession session = session()) {
            AuditUnitAssessment first = new AuditEvidenceGapPlanner(validation, session, facts).validate(proposal("Orders.java#helper", null), validator);
            String reference = only(first).getSourceRequirement().getTargetId();
            AuditUnitAssessment second = new AuditEvidenceGapPlanner(validation, session, Collections.emptyMap()).validate(proposal(reference, null), validator);
            assertEquals("OPEN", only(second).getDisposition()); assertEquals(reference, only(second).getSourceRequirement().getTargetId());
            assertEquals(1, validation.getSourceRequirements().size());
        }
    }

    @Test
    void aliasOfNewGapSourceCanResumeWithoutDependingOnPersistedListOrder() throws Exception {
        List<AuditEvidenceGapTarget> inherited;
        try (ProjectArchiveSession session = session()) {
            AuditEvidenceGapPlanner primary = new AuditEvidenceGapPlanner(validation, session, facts);
            AuditUnitAssessment first = primary.validate(proposal("Orders.java#helper", null), validator);
            AuditUnitAssessment second = primary.validate(proposal(only(first).getSourceRequirement().getTargetId(), null), validator);
            inherited = new ArrayList<AuditEvidenceGapTarget>(second.getEvidenceGapTargets()); assertEquals(2, inherited.size()); Collections.reverse(inherited);
        }
        validation.getSourceRequirements().clear(); validation.getClaimSourceRequirements().clear();
        try (ProjectArchiveSession session = session()) {
            AuditEvidenceGapPlanner recovered = new AuditEvidenceGapPlanner(validation, session, facts); recovered.inherit(inherited);
            assertEquals(2, recovered.instructions().size()); assertEquals(1, validation.getSourceRequirements().size());
            assertTrue(recovered.instructions().stream().allMatch(target -> "OPEN".equals(target.getDisposition())));
        }
    }

    private ProjectArchiveSession session() throws Exception {
        return ProjectArchiveSession.openSnapshot(validation.getRunContext(), null, SourceMethodBoundary.fromSnapshotFacts(facts, validation.getRunContext().getArtifactSha256()));
    }

    private Map<String, Object> node() {
        Map<String, Object> boundary = new LinkedHashMap<String, Object>(); boundary.put("contractVersion", 2); boundary.put("file", "Orders.java");
        boundary.put("methodName", "helper"); boundary.put("qualifiedName", "Orders.helper");
        boundary.put("sourceSha256", SourceEvidenceBundle.sha256(source.getBytes(StandardCharsets.UTF_8)));
        boundary.put("byteStart", source.indexOf(method)); boundary.put("byteEndExclusive", source.indexOf(method) + method.length());
        boundary.put("parseStatus", "PARSED"); boundary.put("bodyState", "BODY_PRESENT"); boundary.put("parser", "javaparser"); boundary.put("parserVersion", "fixture/1");
        Map<String, Object> node = new LinkedHashMap<String, Object>(); node.put("logicalId", "Orders.java#helper"); node.put("startLine", 3); node.put("sourceBoundary", boundary); return node;
    }

    private AuditUnitAssessment proposal(String reference, String action) {
        AuditUnitAssessment result = new AuditUnitAssessment(); result.setRunFingerprint(validation.getRunContext().fingerprint()); result.setScope(validation.getScope());
        Claim claim = mapper.convertValue(validation.getRequiredClaims().get(0), Claim.class); claim.setResult(ClaimResult.UNKNOWN);
        claim.setReason("source material does not independently establish applicable policy"); result.getClaims().add(claim);
        if (reference != null) { Debt debt = new Debt(); debt.setKind("SOURCE_CONTEXT_REQUIRED"); debt.setTargetRef(reference); debt.setRequestedAction(action); result.getDebts().add(debt); }
        return result;
    }

    private SourceEvidenceBundle receipt(ProjectArchiveSession session, String id) {
        SourceEvidenceBundle result = session.readEntryMethod("Orders.java", "helper", 3, 10000); result.setDeliveryReceiptId(id);
        validation.getTrustedReceipts().put(id, result); validation.getFinalInputReceiptIds().add(id); return result;
    }

    private AuditEvidenceGapTarget only(AuditUnitAssessment assessment) {
        assertEquals(1, assessment.getEvidenceGapTargets().size()); return assessment.getEvidenceGapTargets().get(0);
    }
}
