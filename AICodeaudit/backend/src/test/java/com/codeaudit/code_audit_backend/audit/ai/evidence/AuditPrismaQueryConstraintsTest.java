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

@EnabledIfSystemProperty(named = "authz.node.query.fixtureDir", matches = ".+")
class AuditPrismaQueryConstraintsTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualQueryTreesReachFrozenScopesAndReplayWithoutBecomingIdentityOrPolicyProof() throws Exception {
        List<String> variants = Arrays.asList("direct", "or", "and-not", "duplicate", "nested-duplicate", "spread-before", "spread-after", "computed",
                "shorthand", "getter", "prototype", "branches", "empty", "absent", "dynamic", "optional", "call", "template", "regex", "array-spread", "coordinates", "escaped-key",
                "member-limit", "node-limit", "depth-limit", "source-limit", "omitted");
        Set<String> unresolvedGrammar = new HashSet<String>(Arrays.asList("computed", "shorthand", "getter", "prototype", "template", "regex", "escaped-key"));
        for (String variant : variants) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session); assertTrue(AuditNodeAuthorizationPlanner.executableDiscovery(scope), variant);
                Map<String, Object> observation = scope.getObservations().get(0);
                Map<String, Object> query = map(map(observation.get("nodeOperation")).get("queryConstraints"));
                Map<String, Object> recheck = map(observation.get("nodeQueryRecheck"));
                assertEquals(AuditPrismaQueryConstraints.VERSION, recheck.get("schemaVersion"));
                assertEquals("UNRESOLVED", recheck.get("policyAndPrincipalTrust")); assertEquals("UNRESOLVED", recheck.get("runtimeQueryEffect"));
                if (variant.endsWith("-limit") || "omitted".equals(variant)) assertEquals("UNRESOLVED", recheck.get("resolution"), variant);
                else assertEquals(unresolvedGrammar.contains(variant) ? "SOURCE_RANGES_ONLY_UNSUPPORTED_EXPRESSION_GRAMMAR"
                        : "SOURCE_RANGES_LITERAL_BOUNDARIES_AND_SLOT_ORDER_RECHECKED", recheck.get("resolution"), variant + recheck);
                assertEquals(AuditRunContext.digest(query), recheck.get("queryDigest"));
                if ("duplicate".equals(variant)) {
                    Map<String, Object> binding = map(((List<?>) recheck.get("roleBindings")).get(0));
                    assertEquals(2, ((List<?>) binding.get("propertyRefs")).size());
                    assertEquals(((List<?>) binding.get("propertyRefs")).get(1), binding.get("effectivePropertyRef"));
                }
                if ("spread-after".equals(variant)) assertEquals("SOURCE_DYNAMIC_OVERRIDE_UNRESOLVED", map(((List<?>) recheck.get("roleBindings")).get(0)).get("resolution"));
                List<SourceEvidenceRequirement> requirements = new AuditNodeAuthorizationPlanner(session).requirements(observation, fixture.entries.get(0));
                assertTrue(requirements.stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant + mapper.writeValueAsString(requirements));
                assertTrue(scope.getDiscoveryDebts().contains("NODE_AUTHZ_QUERY_VALUES_TYPES_SCHEMA_AND_RUNTIME_EFFECT_UNRESOLVED"));
                mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-scope.json").toFile(), scope);
            }
        }
    }

    @Test
    void forgedPathsFieldsRoleOrderOmittedNodesAndDerivedTrustCannotSurviveReplay() throws Exception {
        Fixture fixture = fixture("direct");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition original = scope(fixture, session);
            for (String mutation : Arrays.asList("path", "key", "key-source", "child-order", "omit", "cycle", "duplicate", "role", "trust", "derived", "byte", "unit", "unknown", "version")) {
                AuditScopeDefinition changed = restore(original); Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> query = map(map(observation.get("nodeOperation")).get("queryConstraints"));
                List<Map<String, Object>> nodes = rows(query, "nodes");
                Map<String, Object> path = nodes.stream().filter(node -> node.containsKey("path")).findFirst().get();
                Map<String, Object> property = nodes.stream().filter(node -> "PROPERTY".equals(node.get("kind"))).findFirst().get();
                switch (mutation) {
                    case "path": path.put("path", Arrays.asList("trusted", "tenant")); break;
                    case "key": property.put("key", "tenantId"); break;
                    case "key-source": property.put("keySource", path.get("source")); break;
                    case "child-order": Collections.reverse(rowsChildren(nodes.get(2))); break;
                    case "omit": rowsChildren(nodes.get(2)).remove(0); break;
                    case "cycle": rowsChildren(nodes.get(0)).set(0, "q0"); break;
                    case "duplicate": nodes.add(nodes.get(nodes.size() - 1)); break;
                    case "role": map(((List<?>) query.get("slots")).get(0)).put("effectivePropertyRef", null); break;
                    case "trust": query.put("policyAndPrincipalTrust", "RESOLVED"); break;
                    case "derived": map(observation.get("nodeQueryRecheck")).put("runtimeQueryEffect", "RESOLVED"); break;
                    case "byte": map(path.get("source")).put("byteStart", 0); break;
                    case "unit": map(path.get("source")).put("column", 1.5); break;
                    case "unknown": query.put("authorizationEstablished", true); break;
                    case "version": query.put("schemaVersion", "prisma-query-constraints/99"); break;
                    default: fail(mutation);
                }
                assertTrue(new AuditNodeAuthorizationPlanner(session).requirements(observation, fixture.entries.get(0)).stream()
                        .anyMatch(target -> !"RESOLVED".equals(target.getResolution())), mutation);
            }
        }
    }

    @Test
    void sourceConsistentDroppedRootPropertiesStillFailLiteralBoundaryCoverage() throws Exception {
        Fixture fixture = fixture("direct");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition changed = scope(fixture, session); Map<String, Object> observation = changed.getObservations().get(0);
            Map<String, Object> query = map(map(observation.get("nodeOperation")).get("queryConstraints"));
            rowsChildren(rows(query, "nodes").get(0)).clear(); rows(query, "nodes").subList(1, rows(query, "nodes").size()).clear();
            for (Map<String, Object> binding : rows(query, "slots")) {
                rowsChildrenProperty(binding).clear(); binding.put("effectivePropertyRef", null); binding.put("resolution", "NO_LITERAL_PROPERTY_NOT_RUNTIME_ABSENCE_PROOF");
            }
            assertTrue(new AuditNodeAuthorizationPlanner(session).requirements(observation, fixture.entries.get(0)).stream()
                    .anyMatch(target -> !"RESOLVED".equals(target.getResolution())));
        }
    }

    @Test
    void aggregateWireBudgetAndWrongVersionMixturesAreRejectedWithoutDroppingOperations() throws Exception {
        Fixture fixture = fixture("direct");
        Map<String, Object> raw = mapper.convertValue(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS), Map.class);
        Map<String, Object> operation = rows(raw, "operations").get(0);
        raw.put("operations", Collections.nCopies(3000, operation));
        assertThrows(IllegalArgumentException.class, () -> AuditNodeAuthorizationPlanner.decode(raw));
        raw.put("operations", Collections.singletonList(operation)); raw.put("schemaVersion", NodeAuthorizationFacts.SCHEMA); raw.put("adapterVersion", NodeAuthorizationFacts.ADAPTER);
        assertThrows(IllegalArgumentException.class, () -> AuditNodeAuthorizationPlanner.decode(raw));
    }

    @Test
    void independentGrammarBudgetCannotBeBypassedByAlreadyValidSourceCoordinates() throws Exception {
        Fixture fixture = fixture("direct");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session);
            Map<String, Object> operation = map(scope.getObservations().get(0).get("nodeOperation"));
            Map<String, Object> query = map(operation.get("queryConstraints"));
            BusinessRelationFacts.Source argument = mapper.convertValue(operation.get("argumentSource"), BusinessRelationFacts.Source.class);
            byte[] bytes = session.readEntryText("orders.ts", 65536).getBytes(java.nio.charset.StandardCharsets.UTF_8);
            AuditPrismaQueryConstraints exhausted = new AuditPrismaQueryConstraints(location -> {
                SourceEvidenceBundle actual = SourceEvidenceBundle.fromByteRange("test", location.getFile(), bytes, location.getByteStart(), location.getByteEndExclusive(), 1);
                return "FOUND".equals(actual.getResolution()) && location.getSourceSha256().equals(actual.getSourceSha256())
                        && AuditBusinessRelationGraph.range(location).equals(actual.getExtractedRange());
            }, location -> new String(bytes, location.getByteStart(), location.getByteEndExclusive() - location.getByteStart(), java.nio.charset.StandardCharsets.UTF_8), new int[]{0});
            assertThrows(IllegalArgumentException.class, () -> exhausted.recheck(query, argument));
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
        Fixture fixture = new Fixture(); fixture.directory = Paths.get(System.getProperty("authz.node.query.fixtureDir"), variant);
        Map<String, Object> envelope = mapper.readValue(fixture.directory.resolve("worker-result.json").toFile(), Map.class);
        Map<String, Object> worker = NodeFactMapper.extractFacts(envelope); AnalysisResult result = NodeFactMapper.toResult("actual-query", worker);
        assertEquals(NodeAuthorizationFacts.QUERY_SCHEMA, result.getBusinessRelationFacts().get("schemaVersion"));
        fixture.facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        fixture.context = new AuditRunContext(); fixture.context.setSnapshotId(3L); fixture.context.setProjectId(7L);
        fixture.context.setArtifactRef(fixture.directory.resolve("source.zip").toString()); fixture.context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(fixture.context.getArtifactRef()))));
        fixture.context.setOwnerKind("ENTRY_PATROL"); fixture.context.setOwnerId(11L); fixture.context.setInventoryVersion("inventory/2"); fixture.context.setExtractorVersion("query/1");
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
    @SuppressWarnings("unchecked") private List<String> rowsChildren(Map<String, Object> node) { return (List<String>) node.get("children"); }
    @SuppressWarnings("unchecked") private List<String> rowsChildrenProperty(Map<String, Object> node) { return (List<String>) node.get("propertyRefs"); }
}
