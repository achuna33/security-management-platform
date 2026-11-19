package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.node.NodeFactMapper;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Collectors;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.node.values.fixtureDir", matches = ".+")
class AuditValueRelationsTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualDefinitionVersionsQueryUsesAndUnknownEffectsSurviveFrozenReplay() throws Exception {
        List<String> variants = Arrays.asList("direct", "reassigned", "shadow", "branch", "both-branches", "before-declaration", "self", "compound", "increment", "logical", "logical-assignment", "conditional",
                "heap-write", "await-boundary", "spread-after", "unknown", "loop", "exception", "closure", "var", "eval", "destructure", "node-limit", "binding-limit", "depth-limit", "coordinates", "parameter", "default", "destructured-parameter");
        for (String variant : variants) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session); assertTrue(AuditNodeAuthorizationPlanner.executableDiscovery(scope), variant);
                assertEquals("shadow".equals(variant) ? 2 : 1, scope.getObservations().size());
                for (Map<String, Object> observation : scope.getObservations()) {
                    Map<String, Object> graph = map(map(observation.get("nodeOperation")).get("valueRelations"));
                    Map<String, Object> checked = map(observation.get("nodeValueRecheck"));
                    assertEquals(AuditValueRelations.VERSION, checked.get("schemaVersion")); assertEquals(AuditRunContext.digest(graph), checked.get("graphDigest"));
                    for (String key : Arrays.asList("policyAndPrincipalTrust", "heapAndRuntimeValues", "controlAndReachability")) assertEquals("UNRESOLVED", checked.get(key), variant);
                    assertEquals("UNRESOLVED".equals(graph.get("resolution")) ? "NOT_RECHECKED" : AuditNodeLexicalRecheck.VERIFIED, checked.get("independentLexicalSemantics"), variant);
                    assertEquals("UNRESOLVED".equals(graph.get("resolution")) ? "UNRESOLVED" : "FINITE_LEXICAL_BINDINGS_AND_SOURCE_REFERENCES_RECHECKED", checked.get("resolution"), variant);
                    List<SourceEvidenceRequirement> requirements = new AuditNodeAuthorizationPlanner(session).requirements(observation, fixture.entries.get(0));
                    assertTrue(requirements.stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant + mapper.writeValueAsString(requirements));
                }
                assertTrue(scope.getDiscoveryDebts().contains("NODE_AUTHZ_VALUE_BINDINGS_NOT_HEAP_POLICY_OR_RUNTIME_PROOF"));
                mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-scope.json").toFile(), scope);
            }
        }
    }

    @Test
    void malformedReferencesChangedSourcesDerivedTrustAndQueryBindingTamperingAreRejected() throws Exception {
        Fixture fixture = fixture("reassigned");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition original = scope(fixture, session);
            for (String mutation : Arrays.asList("cycle", "unknown-ref", "symbol", "name", "path", "source", "declaration-source", "query-read", "missing-query-read", "operation-source", "trust", "derived", "version", "old-wire", "unknown-field", "column", "duplicate")) {
                AuditScopeDefinition changed = restore(original); Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> graph = map(map(observation.get("nodeOperation")).get("valueRelations"));
                List<Map<String, Object>> nodes = rows(graph, "nodes");
                Map<String, Object> read = nodes.stream().filter(node -> "READ".equals(node.get("kind")) && "tenant".equals(node.get("name"))).findFirst().get();
                switch (mutation) {
                    case "cycle": read.put("inputRefs", Collections.singletonList(read.get("nodeId"))); break;
                    case "unknown-ref": read.put("inputRefs", Collections.singletonList("v999")); break;
                    case "symbol": read.put("symbolRef", "s0"); break;
                    case "name": read.put("name", "trustedTenant"); break;
                    case "path": read.put("path", Arrays.asList("tenant", "trusted")); break;
                    case "source": map(read.get("source")).put("byteStart", 0); break;
                    case "declaration-source": read.put("declarationSource", nodes.get(0).get("declarationSource")); break;
                    case "query-read": rows(graph, "queryBindings").get(0).put("readRef", "v0"); break;
                    case "missing-query-read": rows(graph, "queryBindings").clear(); break;
                    case "operation-source": graph.put("operationSource", graph.get("handlerSource")); break;
                    case "trust": graph.put("policyAndPrincipalTrust", "RESOLVED"); break;
                    case "derived": map(observation.get("nodeValueRecheck")).put("independentLexicalSemantics", "PROVEN"); break;
                    case "version": graph.put("schemaVersion", "audit-value-relations/99"); break;
                    case "old-wire": observation.put("nodeFactsSchema", NodeAuthorizationFacts.QUERY_SCHEMA); break;
                    case "unknown-field": graph.put("authorizationEstablished", true); break;
                    case "column": map(read.get("source")).put("column", 1.5); break;
                    case "duplicate": nodes.add(nodes.get(0)); break;
                    default: fail(mutation);
                }
                assertTrue(new AuditNodeAuthorizationPlanner(session).requirements(observation, fixture.entries.get(0)).stream()
                        .anyMatch(target -> !"RESOLVED".equals(target.getResolution())), mutation);
            }
        }
    }

    @Test
    void independentFiniteRecheckRejectsSelfConsistentStaleDefinitionEvenWithRecomputedDerivedDigest() throws Exception {
        Fixture fixture = fixture("reassigned");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); Map<String, Object> observation = scope.getObservations().get(0);
            Map<String, Object> graph = map(map(observation.get("nodeOperation")).get("valueRelations"));
            Map<String, Object> definition = rows(graph, "nodes").stream().filter(node -> "DECLARATION".equals(node.get("kind"))).findFirst().get();
            Map<String, Object> read = rows(graph, "nodes").stream().filter(node -> "READ".equals(node.get("kind")) && "tenant".equals(node.get("name"))).findFirst().get();
            read.put("inputRefs", Collections.singletonList(definition.get("nodeId")));
            map(observation.get("nodeValueRecheck")).put("graphDigest", AuditRunContext.digest(graph));
            assertTrue(new AuditNodeAuthorizationPlanner(session).requirements(observation, fixture.entries.get(0)).stream().anyMatch(target -> !"RESOLVED".equals(target.getResolution())));
            assertEquals(AuditNodeLexicalRecheck.VERIFIED, map(observation.get("nodeValueRecheck")).get("independentLexicalSemantics"));
            assertTrue(scope.getDiscoveryDebts().contains("NODE_AUTHZ_VALUE_BINDINGS_NOT_HEAP_POLICY_OR_RUNTIME_PROOF"));
        }
    }

    @Test
    void cumulativeNodesWrongAdapterAndScanWorkBudgetsAreIndependentOfQueryBudgets() throws Exception {
        Fixture fixture = fixture("direct"); Map<String, Object> facts = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
        Map<String, Object> changed = mapper.readValue(mapper.writeValueAsBytes(facts), Map.class); changed.put("adapterVersion", NodeAuthorizationFacts.QUERY_ADAPTER);
        assertThrows(IllegalArgumentException.class, () -> AuditNodeAuthorizationPlanner.decode(changed));
        changed.put("adapterVersion", NodeAuthorizationFacts.VALUE_ADAPTER);
        Map<String, Object> operation = rows(changed, "operations").get(0); List<Map<String, Object>> operations = rows(changed, "operations");
        int count = rows(map(operation.get("valueRelations")), "nodes").size();
        while (operations.size() * count <= 20000) operations.add(operation);
        assertThrows(IllegalArgumentException.class, () -> AuditNodeAuthorizationPlanner.decode(changed));
        try (ProjectArchiveSession session = fixture.open()) {
            Map<String, Object> graph = map(map(scope(fixture, session).getObservations().get(0).get("nodeOperation")).get("valueRelations"));
            assertThrows(IllegalArgumentException.class, () -> AuditValueRelations.recheck(graph, location -> true, location -> "ignored", new int[]{0}));
        }
    }

    private AuditScopeDefinition scope(Fixture fixture, ProjectArchiveSession session) throws Exception {
        List<AuditScopeDefinition> scopes = AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts).stream()
                .map(AuditPlanUnit::getScopeDefinition).filter(scope -> scope.getResourceCandidate() != null && scope.getResourceCandidate().startsWith("node-prisma:")).collect(Collectors.toList());
        assertEquals(1, scopes.size(), fixture.directory.toString()); return restore(scopes.get(0));
    }
    private AuditScopeDefinition restore(AuditScopeDefinition scope) throws Exception {
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        restored.validate(3L); assertEquals(scope.unitKey(), restored.unitKey()); return restored;
    }
    private Fixture fixture(String variant) throws Exception {
        Fixture fixture = new Fixture(); fixture.directory = Paths.get(System.getProperty("authz.node.values.fixtureDir"), variant);
        Map<String, Object> envelope = mapper.readValue(fixture.directory.resolve("worker-result.json").toFile(), Map.class);
        Map<String, Object> worker = NodeFactMapper.extractFacts(envelope); AnalysisResult result = NodeFactMapper.toResult("actual-values", worker);
        assertEquals(NodeAuthorizationFacts.VALUE_SCHEMA, result.getBusinessRelationFacts().get("schemaVersion"));
        fixture.facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        fixture.context = new AuditRunContext(); fixture.context.setSnapshotId(3L); fixture.context.setProjectId(7L);
        fixture.context.setArtifactRef(fixture.directory.resolve("source.zip").toString()); fixture.context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(fixture.context.getArtifactRef()))));
        fixture.context.setOwnerKind("ENTRY_PATROL"); fixture.context.setOwnerId(11L); fixture.context.setInventoryVersion("inventory/2"); fixture.context.setExtractorVersion("values/1");
        fixture.context.setFactsDigest("facts"); fixture.context.setPolicyDigest("policy"); fixture.context.setConfigDigest("config"); fixture.context.setModelFingerprint("mock");
        fixture.context.setPromptDigest("prompt"); fixture.context.setSkillDigest("skills"); fixture.context.setToolsetDigest("tools"); fixture.context.setEvaluationMode("mock");
        fixture.facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", fixture.context.getArtifactSha256(), true));
        fixture.entries = new ArrayList<EntryVariant>();
        for (EntryRecord entry : FactsRouteEntryNormalizer.normalize(rows(worker, "routes"), rows(worker, "symbols"), "javascript", "EXPRESS")) fixture.entries.add(EntryVariant.from(3L, entry));
        assertEquals(1, fixture.entries.size()); fixture.boundaries = new ArrayList<SourceMethodBoundary>();
        for (Map<String, Object> node : rows(fixture.facts, "nodes")) if (node.get("sourceBoundary") instanceof Map) fixture.boundaries.add(mapper.convertValue(node.get("sourceBoundary"), SourceMethodBoundary.class));
        return fixture;
    }
    private class Fixture {
        Path directory; AuditRunContext context; Map<String, Object> facts; List<EntryVariant> entries; List<SourceMethodBoundary> boundaries;
        ProjectArchiveSession open() throws Exception { return ProjectArchiveSession.openSnapshot(context, null, boundaries); }
    }
    @SuppressWarnings("unchecked") private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> value, String key) { return (List<Map<String, Object>>) value.get(key); }
}
