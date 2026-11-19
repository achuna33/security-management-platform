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

@EnabledIfSystemProperty(named = "authz.java.relations.fixtureDir", matches = ".+")
class AuditJavaPredicateFlowTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    @SuppressWarnings("unchecked")
    void actualWorkerConditionsRetainBooleanTopologyAndRecheckAfterFrozenJsonRecovery() throws Exception {
        Map<String, Integer> variants = new LinkedHashMap<String, Integer>();
        variants.put("and", 2); variants.put("or", 0); variants.put("negated-or", 2); variants.put("nested", 1);
        variants.put("constant", 0); variants.put("coordinates", 2); variants.put("reassigned", 2);
        for (Map.Entry<String, Integer> variant : variants.entrySet()) {
            Path directory = fixture(variant.getKey()); AuditRunContext context = context(directory);
            AnalysisResult result = mapper.readValue(directory.resolve("worker-result.json").toFile(), AnalysisResult.class);
            Map<String, Object> facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
            facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true));
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                List<EntryVariant> entries = entries(directory);
                AuditScopeDefinition scope = AuditFlowScopePlanner.plan(context, session, entries, facts).stream()
                        .map(AuditPlanUnit::getScopeDefinition).filter(value -> "FLOW".equals(value.getKind())).findFirst().get();
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
                restored.validate(3L); assertEquals(scope.unitKey(), restored.unitKey());
                Map<String, Object> observation = restored.getObservations().stream().filter(row -> "read".equals(row.get("methodName"))).findFirst().get();
                List<Map<String, Object>> relations = (List<Map<String, Object>>) observation.get("predicateRelations");
                assertNotNull(relations, variant.getKey() + restored.getDiscoveryDebts()); assertEquals(1, relations.size());
                assertEquals(variant.getValue().intValue(), ((List<?>) relations.get(0).get("necessaryAtomOutcomes")).size(), variant.getKey());
                assertTrue(restored.getDiscoveryDebts().contains("BUSINESS_RESOURCE_PREDICATE_VALUE_SEMANTICS_POLICY_AND_EXECUTION_UNRESOLVED"));
                AuditBusinessSourceRequirements sources = new AuditBusinessSourceRequirements(session, restored);
                for (Map<String, Object> row : restored.getObservations()) if (row.containsKey("operation")) {
                    List<SourceEvidenceRequirement> targets = sources.resolve(row);
                    assertTrue(targets.stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.getKey() + mapper.writeValueAsString(targets));
                }
                if ("reassigned".equals(variant.getKey())) {
                    Map<String, Object> operation = (Map<String, Object>) observation.get("operation");
                    List<String> arguments = (List<String>) operation.get("argumentValueRefs");
                    List<Map<String, Object>> nodes = (List<Map<String, Object>>) relations.get(0).get("nodes");
                    assertTrue(nodes.stream().filter(node -> node.containsKey("valueRef")).noneMatch(node -> arguments.contains(node.get("valueRef"))));
                }
                mapper.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("server-scope.json").toFile(), restored);
            }
        }
    }

    @Test
    void actualUnsupportedOperatorsRetainOtherMethodsAndExplicitSemanticDebt() throws Exception {
        for (String variant : Arrays.asList("bitwise", "arithmetic")) {
            Path directory = fixture(variant); AuditRunContext context = context(directory);
            AnalysisResult result = mapper.readValue(directory.resolve("worker-result.json").toFile(), AnalysisResult.class);
            Map<String, Object> facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
            facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true));
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                assertEquals(2, graph.predicates.size()); assertEquals(1, graph.predicateRelations.size());
                assertTrue(graph.debts.contains("BUSINESS_RESOURCE_PREDICATE_RELATION_UNRESOLVED"));
                AuditScopeDefinition scope = AuditFlowScopePlanner.plan(context, session, entries(directory), facts).stream()
                        .map(AuditPlanUnit::getScopeDefinition).filter(value -> "FLOW".equals(value.getKind())).findFirst().get();
                assertTrue(scope.getObservations().stream().filter(row -> "read".equals(row.get("methodName"))).noneMatch(row -> row.containsKey("predicateRelations")));
                assertTrue(scope.getObservations().stream().anyMatch(row -> "write".equals(row.get("methodName")) && row.containsKey("predicateRelations")));
                mapper.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("server-scope.json").toFile(), scope);
            }
        }
    }

    private List<EntryVariant> entries(Path directory) throws Exception {
        byte[] bytes;
        try (ZipFile archive = new ZipFile(directory.resolve("source.zip").toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry("Handler.java"))) {
            java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count); bytes = output.toByteArray();
        }
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        for (EntryRecord record : AnnotationRouteEntryExtractor.extract(new String(bytes, StandardCharsets.UTF_8), "Handler.java")) {
            record.setLanguage("java"); entries.add(EntryVariant.from(3L, record));
        }
        assertEquals(2, entries.size()); return entries;
    }

    private Path fixture(String variant) { return Paths.get(System.getProperty("authz.java.relations.fixtureDir"), variant); }

    private AuditRunContext context(Path directory) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L);
        context.setArtifactRef(directory.resolve("source.zip").toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(directory.resolve("source.zip"))));
        context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L); context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("model");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); return context;
    }
}
