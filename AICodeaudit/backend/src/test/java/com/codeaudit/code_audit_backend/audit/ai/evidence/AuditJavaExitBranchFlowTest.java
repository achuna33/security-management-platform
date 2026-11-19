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
import java.util.stream.Collectors;
import java.util.zip.ZipFile;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.java.exitbranch.fixtureDir", matches = ".+")
class AuditJavaExitBranchFlowTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualExitExpressionBindingsReachFrozenScopeAndIndependentCompleteMethodReplay() throws Exception {
        for (String variant : Arrays.asList("direct", "block", "or", "and", "throw", "nested-return", "unicode")) {
            Path directory = fixture(variant); AuditRunContext context = context(directory);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(directory, context, session);
                List<Map<String, Object>> observations = operations(scope); assertEquals(1, observations.size(), variant);
                Map<String, Object> relation = first(observations.get(0).get("operationConstraints"));
                Map<String, Object> comparison = first(relation.get("comparisons"));
                Map<String, Object> link = first(comparison.get("argumentLinks"));
                assertEquals("or".equals(variant) ? "NO_TYPED_ARGUMENT_CONSEQUENCE_ESTABLISHED"
                        : "CALL_ARGUMENT_EXPRESSION_PRIMITIVE_RELATION_ON_SELECTED_STRUCTURAL_PATH", link.get("constraint"), variant);
                assertEquals("or".equals(variant) ? "NOT_REQUIRED_BY_BOOLEAN_STRUCTURE" : "TRUE", comparison.get("necessaryOutcome"));
                assertEquals("NOT_EVALUATED", relation.get("reachability")); assertEquals("UNRESOLVED", relation.get("policyAndPrincipalTrust"));
                assertEquals("UNRESOLVED", relation.get("resourceKeyAndRuntimeDispatch"));
                AuditBusinessSourceRequirements requirements = new AuditBusinessSourceRequirements(session, scope);
                assertTrue(requirements.resolve(observations.get(0)).stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant);
                write(directory, scope);
            }
        }
    }

    @Test
    void branchLocalAssignmentsNeverReplaceFollowingPathDefinitionsOrBecomeEqualityProof() throws Exception {
        for (String variant : Arrays.asList("assignment", "nested-call")) {
            Path directory = fixture(variant); AuditRunContext context = context(directory);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(directory, context, session); List<Map<String, Object>> observations = operations(scope);
                assertEquals(2, observations.size()); Map<String, Object> later = observations.get(1);
                Map<String, Object> laterRelation = first(later.get("operationConstraints"));
                Map<String, Object> laterLink = first(first(laterRelation.get("comparisons")).get("argumentLinks"));
                assertEquals("NOT_EQUALS", laterLink.get("effectiveOperator"));
                assertEquals("SAME_DEFINITION_VERSION", laterLink.get("leftRelationship"));
                AuditBusinessSourceRequirements requirements = new AuditBusinessSourceRequirements(session, scope);
                assertTrue(requirements.resolve(later).stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
                if ("assignment".equals(variant)) {
                    Map<String, Object> relation = first(observations.get(0).get("operationConstraints"));
                    Map<String, Object> link = first(first(relation.get("comparisons")).get("argumentLinks"));
                    assertEquals("NO_TYPED_ARGUMENT_CONSEQUENCE_ESTABLISHED", link.get("constraint"));
                    assertEquals("DIFFERENT_ORIGIN_NOT_VALUE_INEQUALITY_PROOF", link.get("leftRelationship"));
                    assertTrue(requirements.resolve(observations.get(0)).stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
                    AuditScopeDefinition forged = restore(scope); Map<String, Object> earlier = operations(forged).get(0);
                    map(earlier.get("operation")).put("argumentValueRefs", map(operations(forged).get(1).get("operation")).get("argumentValueRefs"));
                    assertTrue(new AuditBusinessSourceRequirements(session, forged).resolve(earlier).stream()
                            .anyMatch(target -> !"RESOLVED".equals(target.getResolution())));
                } else {
                    assertFalse(observations.get(0).containsKey("operationConstraints"));
                    assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_OPERATION_VALUE_BINDING_UNRESOLVED"));
                }
                write(directory, scope);
            }
        }
    }

    @Test
    void nonExitElseImpureAndConversionRegionsRemainExplicitlyUnresolved() throws Exception {
        for (String variant : Arrays.asList("statement", "multi-statement", "else", "impure", "narrowing")) {
            Path directory = fixture(variant); AuditRunContext context = context(directory);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(directory, context, session);
                assertEquals(1, operations(scope).size()); assertFalse(operations(scope).get(0).containsKey("operationConstraints"));
                assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_OPERATION_VALUE_BINDING_UNRESOLVED"), variant + scope.getDiscoveryDebts());
                write(directory, scope);
            }
        }
    }

    private AuditScopeDefinition scope(Path directory, AuditRunContext context, ProjectArchiveSession session) throws Exception {
        AnalysisResult result = mapper.readValue(directory.resolve("worker-result.json").toFile(), AnalysisResult.class);
        assertEquals("java-analysis-worker-0.21.0", result.getAnalyzerVersion());
        Map<String, Object> facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true));
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        try (ZipFile archive = new ZipFile(directory.resolve("source.zip").toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry("Handler.java"))) {
            java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
            for (EntryRecord record : AnnotationRouteEntryExtractor.extract(new String(output.toByteArray(), StandardCharsets.UTF_8), "Handler.java")) {
                record.setLanguage("java"); entries.add(EntryVariant.from(3L, record));
            }
        }
        AuditScopeDefinition scope = restore(AuditFlowScopePlanner.plan(context, session, entries, facts).stream().map(AuditPlanUnit::getScopeDefinition)
                .filter(candidate -> candidate.getResourceCandidate() != null && candidate.getResourceCandidate().startsWith("entity-candidate:")).findFirst().get());
        assertTrue(AuditFlowScopePlanner.executableDiscovery(scope)); return scope;
    }

    private List<Map<String, Object>> operations(AuditScopeDefinition scope) {
        return scope.getObservations().stream().filter(row -> row.containsKey("operation"))
                .sorted(Comparator.comparingLong(row -> ((Number) map(map(row.get("operation")).get("source")).get("byteStart")).longValue())).collect(Collectors.toList());
    }

    private AuditScopeDefinition restore(AuditScopeDefinition scope) throws Exception {
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        restored.validate(3L); assertEquals(scope.unitKey(), restored.unitKey()); return restored;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    private Map<String, Object> first(Object rows) { assertNotNull(rows); return map(((List<?>) rows).get(0)); }
    private Path fixture(String variant) { return Paths.get(System.getProperty("authz.java.exitbranch.fixtureDir"), variant); }
    private void write(Path directory, AuditScopeDefinition scope) throws Exception {
        mapper.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("server-scope.json").toFile(), scope);
    }

    private AuditRunContext context(Path directory) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L);
        context.setArtifactRef(directory.resolve("source.zip").toString()); context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(directory.resolve("source.zip"))));
        context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L); context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("model");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); return context;
    }
}
