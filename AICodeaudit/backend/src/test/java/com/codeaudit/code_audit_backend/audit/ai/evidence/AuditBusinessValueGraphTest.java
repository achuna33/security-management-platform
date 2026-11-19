package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.ZipFile;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.java.values.fixtureDir", matches = ".+")
class AuditBusinessValueGraphTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void realWorkerValuesReachFrozenScopesSourceRequirementsAndCanonicalRecovery() throws Exception {
        AuditRunContext context = context(); Map<String, Object> facts = facts(context);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
            assertEquals(10, graph.values.size()); assertEquals(2, graph.bindings.size());
            assertFalse(graph.debts.contains("BUSINESS_VALUE_METHOD_OR_SOURCE_UNRESOLVED"));
            List<EntryVariant> entries = entries();
            AuditScopeDefinition scope = AuditFlowScopePlanner.plan(context, session, entries, facts).stream()
                    .map(AuditPlanUnit::getScopeDefinition).filter(value -> "FLOW".equals(value.getKind())).findFirst().get();
            assertEquals(4, scope.getValues().size()); assertEquals(2, scope.getKeyBindings().size());
            assertTrue(scope.getValues().stream().allMatch(value -> "TRACKED".equals(value.getResolution())));
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
            assertEquals(scope.unitKey(), restored.unitKey()); assertEquals(mapper.valueToTree(scope), mapper.valueToTree(restored));
            AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, entries, restored, session);
            assertEquals(5, validation.getSourceRequirements().size());
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            assertEquals(5, validation.getClaimSourceRequirements().get("relation").size());
            Map<String, Object> observation = restored.getObservations().stream().filter(row -> row.containsKey("valueRefs")).findFirst().get();
            observation.put("valueRefs", Collections.emptyList());
            AssessmentValidator.ValidationContext missing = validation(restored);
            AuditClaimSourceRequirements.bind(missing, entries, restored, session);
            assertTrue(missing.getSourceRequirements().values().stream().anyMatch(target -> "BUSINESS_SOURCE_VALUE_TARGETS_MISSING".equals(target.getReasonCode())));
        }
    }

    @Test
    void forgedDuplicateCyclicCrossMethodAndChangedSourceValuesCannotBecomeFrozenProof() throws Exception {
        for (String mutation : Arrays.asList("DUPLICATE", "CYCLE", "CROSS_METHOD", "HASH", "MISSING_INPUT", "ROLE", "BINDING_SOURCE", "VERSION")) {
            AuditRunContext context = context(); Map<String, Object> facts = facts(context); Map<String, Object> raw = business(facts);
            Map<String, Object> copy = rows(raw, "values").stream().filter(value -> "COPY".equals(value.get("kind"))).findFirst().get();
            if ("DUPLICATE".equals(mutation)) rows(raw, "values").add(new LinkedHashMap<String, Object>(copy));
            if ("CYCLE".equals(mutation)) copy.put("inputs", Collections.singletonList(copy.get("valueId")));
            if ("CROSS_METHOD".equals(mutation)) copy.put("methodRef", "method:other");
            if ("HASH".equals(mutation)) ((Map<String, Object>) copy.get("source")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
            if ("MISSING_INPUT".equals(mutation)) copy.put("inputs", Collections.singletonList("missing"));
            if ("ROLE".equals(mutation)) { Map<String, Object> binding = rows(raw, "keyBindings").get(1); binding.put("keyField", "id"); }
            if ("BINDING_SOURCE".equals(mutation)) rows(raw, "keyBindings").get(0).put("source", rows(raw, "resources").get(0).get("source"));
            if ("VERSION".equals(mutation)) { raw.put("schemaVersion", BusinessRelationFacts.VERSION); raw.put("adapterVersion", "java-business-relations/1"); }
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                if (Arrays.asList("ROLE", "BINDING_SOURCE").contains(mutation)) {
                    assertTrue(graph.bindings.size() < 2, mutation);
                    assertTrue(graph.debts.contains("BUSINESS_RESOURCE_KEY_BINDING_UNRESOLVED"), mutation);
                } else {
                    assertFalse(graph.values.containsKey(copy.get("valueId")), mutation);
                    assertFalse(graph.debts.isEmpty(), mutation);
                }
            }
        }
    }

    @Test
    void malformedCollectionsAndValueLimitsKeepDiscoveryDebt() throws Exception {
        for (Object invalid : Arrays.asList("not-a-list", Collections.nCopies(20001, new LinkedHashMap<String, Object>()))) {
            AuditRunContext context = context(); Map<String, Object> facts = facts(context); business(facts).put("values", invalid);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                assertTrue(graph.values.isEmpty()); assertTrue(graph.debts.contains("BUSINESS_FACTS_INPUT_LIMIT_OR_INVALID"));
            }
        }
    }

    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) {
        AssessmentValidator.ValidationContext context = new AssessmentValidator.ValidationContext(); context.setScope(scope.unitKey());
        AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects");
        context.getRequiredClaims().add(claim); return context;
    }

    private List<EntryVariant> entries() throws Exception {
        String source;
        try (ZipFile archive = new ZipFile(fixture().resolve("source.zip").toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry("Handler.java"))) {
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
            while ((count = input.read(buffer)) != -1) bytes.write(buffer, 0, count); source = new String(bytes.toByteArray(), StandardCharsets.UTF_8);
        }
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        for (EntryRecord entry : AnnotationRouteEntryExtractor.extract(source, "Handler.java")) { entry.setLanguage("java"); entries.add(EntryVariant.from(3L, entry)); }
        assertEquals(2, entries.size()); return entries;
    }
    private Path fixture() { return Paths.get(System.getProperty("authz.java.values.fixtureDir")); }
    private AuditRunContext context() throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L);
        context.setArtifactRef(fixture().resolve("source.zip").toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(fixture().resolve("source.zip"))));
        context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L); context.setInventoryVersion("inventory/2");
        context.setExtractorVersion("extractor/2"); context.setFactsDigest("facts"); context.setPolicyDigest("policy");
        context.setConfigDigest("config"); context.setModelFingerprint("model"); context.setPromptDigest("prompt");
        context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); return context;
    }
    private Map<String, Object> facts(AuditRunContext context) throws Exception {
        AnalysisResult produced = mapper.readValue(fixture().resolve("worker-result.json").toFile(), AnalysisResult.class);
        assertEquals("java-analysis-worker-0.18.0", produced.getAnalyzerVersion());
        Map<String, Object> facts = AuditWorkerFacts.combine(produced.getCallGraph(), produced.getBusinessRelationFacts());
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true)); return facts;
    }
    @SuppressWarnings("unchecked") private Map<String, Object> business(Map<String, Object> facts) { return (Map<String, Object>) facts.get(AuditWorkerFacts.BUSINESS_FACTS); }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> facts, String key) { return (List<Map<String, Object>>) facts.get(key); }
}
