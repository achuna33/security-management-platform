package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.node.NodeFactMapper;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.ZipFile;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.node.lexical.fixtureDir", matches = ".+")
class AuditNodeLexicalRecheckTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private static final List<String> SUPPORTED = Arrays.asList("comments", "strings", "branch-nested", "shadow-future", "shadow-same-value", "comma-declarations", "parentheses", "prefix", "field-write", "array", "unknown-assignment", "unicode", "commented-property");
    private static final List<String> UNSUPPORTED = Arrays.asList("asi", "template", "regex", "division", "computed-property", "non-simple-property", "long-property", "typed-parameter", "typed-declaration", "optional", "arguments-alias", "arrow", "source-limit");

    @Test
    void actualProducerRelationsAreIndependentlyParsedInFiniteDomainAndOthersNeverGetSemanticProof() throws Exception {
        for (String variant : SUPPORTED) {
            Fixture fixture = fixture(variant); Map<String, Object> result = check(fixture);
            assertEquals(AuditNodeLexicalRecheck.VERIFIED, result.get("resolution"), variant + result);
            assertNull(result.get("reasonCode"));
            verifyFrozen(fixture, result);
        }
        for (String variant : UNSUPPORTED) {
            Fixture fixture = fixture(variant); Map<String, Object> result = check(fixture);
            assertEquals("NOT_RECHECKED", result.get("resolution"), variant + result);
            assertNotNull(result.get("reasonCode"), variant);
            verifyFrozen(fixture, result);
        }
    }

    @Test
    void sameNameSameValueOuterSymbolCannotReplaceLexicallyShadowingDeclaration() throws Exception {
        Fixture fixture = fixture("shadow-same-value");
        Map<String, Object> read = queryRead(fixture.graph);
        Map<String, Object> outer = rows(fixture.graph, "nodes").stream().filter(node -> "DECLARATION".equals(node.get("kind")) && "tenant".equals(node.get("name"))).findFirst().get();
        assertNotEquals(outer.get("symbolRef"), read.get("symbolRef"));
        read.put("symbolRef", outer.get("symbolRef")); read.put("declarationSource", outer.get("declarationSource")); read.put("inputRefs", Collections.singletonList(outer.get("nodeId")));
        assertThrows(IllegalArgumentException.class, () -> check(fixture));
    }

    @Test
    void branchCandidateCannotBeNarrowedAndUnusedConditionReadCannotBeOmitted() throws Exception {
        Fixture fixture = fixture("branch-nested"); Map<String, Object> read = queryRead(fixture.graph);
        List<?> definitions = (List<?>) read.get("inputRefs"); assertTrue(definitions.size() > 1);
        read.put("inputRefs", Collections.singletonList(definitions.get(0))); read.put("resolution", "WORKER_REPORTED_SINGLE_DEFINITION");
        assertThrows(IllegalArgumentException.class, () -> check(fixture));
        Fixture omitted = fixture("branch-nested");
        assertTrue(rows(omitted.graph, "nodes").removeIf(node -> "READ".equals(node.get("kind")) && Arrays.asList("req", "query", "flag").equals(node.get("path"))));
        assertThrows(IllegalArgumentException.class, () -> check(omitted));
    }

    @Test
    void initializerSourceCannotBeReplacedByAnotherActualRead() throws Exception {
        Fixture fixture = fixture("comma-declarations");
        Map<String, Object> declaration = rows(fixture.graph, "nodes").stream().filter(node -> "DECLARATION".equals(node.get("kind"))).findFirst().get();
        Map<String, Object> other = rows(fixture.graph, "nodes").stream().filter(node -> "READ".equals(node.get("kind")) && Arrays.asList("req", "query", "tenant").equals(node.get("path"))).findFirst().get();
        declaration.put("inputRefs", Collections.singletonList(other.get("nodeId")));
        assertThrows(IllegalArgumentException.class, () -> check(fixture));
    }

    @Test
    void unknownSyntaxIsNotPromotedEvenWhenBindingsLookSelfConsistent() throws Exception {
        Fixture fixture = fixture("typed-declaration");
        Map<String, Object> read = queryRead(fixture.graph); read.put("inputRefs", Collections.emptyList()); read.put("resolution", "UNRESOLVED_BINDING_OR_INITIALIZATION");
        assertEquals("NOT_RECHECKED", check(fixture).get("resolution"));
        assertEquals("NOT_RECHECKED", check(fixture("arrow")).get("resolution"));
    }

    @Test
    void lexicalBudgetCannotBeHiddenBySourceCacheAndLimitFallbackDoesNotProduceProof() throws Exception {
        Fixture fixture = fixture("comments"); int size = fixture.handler.getBytes(StandardCharsets.UTF_8).length;
        int[] budget = {size};
        assertEquals(AuditNodeLexicalRecheck.VERIFIED, AuditNodeLexicalRecheck.check(fixture.graph, fixture.handler, budget).get("resolution"));
        assertEquals(0, budget[0]);
        Map<String, Object> exhausted = AuditNodeLexicalRecheck.check(fixture.graph, fixture.handler, budget);
        assertEquals("NOT_RECHECKED", exhausted.get("resolution")); assertEquals("LEXICAL_SOURCE_BUDGET", exhausted.get("reasonCode"));
        assertEquals("LEXICAL_SOURCE_BUDGET", check(fixture("source-limit")).get("reasonCode"));
    }

    @Test
    void tokenizerAndRecursiveParseLimitsReturnExplicitUnknownBeforeRelationComparison() throws Exception {
        Fixture fixture = fixture("comments"); StringBuilder tokens = new StringBuilder("function read(req,res){");
        for (int index = 0; index < 8200; index++) tokens.append(';'); tokens.append('}');
        Map<String, Object> tokenLimit = AuditNodeLexicalRecheck.check(fixture.graph, tokens.toString(), new int[]{65536});
        assertEquals("NOT_RECHECKED", tokenLimit.get("resolution")); assertEquals("LEXICAL_TOKEN_LIMIT", tokenLimit.get("reasonCode"));
        StringBuilder nested = new StringBuilder("function read(req,res){");
        for (int index = 0; index < 70; index++) nested.append('{');
        for (int index = 0; index < 71; index++) nested.append('}');
        Map<String, Object> depthLimit = AuditNodeLexicalRecheck.check(fixture.graph, nested.toString(), new int[]{65536});
        assertEquals("NOT_RECHECKED", depthLimit.get("resolution")); assertEquals("LEXICAL_DEPTH_LIMIT", depthLimit.get("reasonCode"));
    }

    @Test
    void sourcePathOnlyAcceptsACompleteBoundedPathAndChargesEachReadBeyondCachedCoordinates() throws Exception {
        assertEquals(Arrays.asList("req", "user", "tenantId"), AuditNodeLexicalRecheck.sourcePath("req/* tenant=other; */.user\n.tenantId"));
        for (String source : Arrays.asList("req;other.user", "req().user", "req['user']", "req?.user", "req.user+other", "'req.user'", "req.user/other", "req.user.`tenant`"))
            assertNull(AuditNodeLexicalRecheck.sourcePath(source), source);
        Fixture fixture = fixture("comments");
        Set<BusinessRelationFacts.Source> locations = new LinkedHashSet<BusinessRelationFacts.Source>(AuditValueRelations.sources(fixture.graph));
        int initial = locations.stream().mapToInt(location -> location.getByteEndExclusive() - location.getByteStart()).sum();
        int base = ((Number) map(fixture.graph.get("handlerSource")).get("byteStart")).intValue(); byte[] bytes = fixture.handler.getBytes(StandardCharsets.UTF_8);
        assertThrows(IllegalArgumentException.class, () -> AuditValueRelations.recheck(fixture.graph, location -> true,
                location -> new String(bytes, location.getByteStart() - base, location.getByteEndExclusive() - location.getByteStart(), StandardCharsets.UTF_8), new int[]{initial}, new int[]{65536}));
    }

    private Map<String, Object> check(Fixture fixture) { return AuditNodeLexicalRecheck.check(fixture.graph, fixture.handler, new int[]{64 * 1024 * 1024}); }
    private void verifyFrozen(Fixture fixture, Map<String, Object> lexical) throws Exception {
        Map<String, Object> worker = NodeFactMapper.extractFacts(fixture.envelope); AnalysisResult actual = NodeFactMapper.toResult("actual-lexical", worker);
        Map<String, Object> facts = AuditWorkerFacts.combine(actual.getCallGraph(), actual.getBusinessRelationFacts());
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L);
        context.setArtifactRef(fixture.directory.resolve("source.zip").toString()); context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(context.getArtifactRef()))));
        context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L); context.setInventoryVersion("inventory/2"); context.setExtractorVersion("lexical/1");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("mock");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock");
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true));
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        for (EntryRecord entry : FactsRouteEntryNormalizer.normalize(rows(worker, "routes"), rows(worker, "symbols"), "javascript", "EXPRESS")) entries.add(EntryVariant.from(3L, entry));
        assertEquals(1, entries.size()); List<SourceMethodBoundary> boundaries = new ArrayList<SourceMethodBoundary>();
        for (Map<String, Object> node : rows(facts, "nodes")) if (node.get("sourceBoundary") instanceof Map) boundaries.add(mapper.convertValue(node.get("sourceBoundary"), SourceMethodBoundary.class));
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null, boundaries)) {
            List<AuditScopeDefinition> scopes = new ArrayList<AuditScopeDefinition>();
            for (com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit unit : AuditFlowScopePlanner.plan(context, session, entries, facts))
                if (unit.getScopeDefinition().getResourceCandidate() != null && unit.getScopeDefinition().getResourceCandidate().startsWith("node-prisma:")) scopes.add(unit.getScopeDefinition());
            assertEquals(1, scopes.size(), fixture.directory.toString());
            AuditScopeDefinition scope = mapper.readValue(mapper.writeValueAsBytes(scopes.get(0)), AuditScopeDefinition.class); scope.validate(3L);
            Map<String, Object> observation = scope.getObservations().get(0); Map<String, Object> checked = map(observation.get("nodeValueRecheck"));
            assertEquals(lexical, checked.get("lexicalRecheck"));
            assertTrue(new AuditNodeAuthorizationPlanner(session).requirements(observation, entries.get(0)).stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), fixture.directory.toString());
            assertTrue(scope.getDiscoveryDebts().contains("NODE_AUTHZ_VALUE_BINDINGS_NOT_HEAP_POLICY_OR_RUNTIME_PROOF"));
            assertEquals(!AuditNodeLexicalRecheck.VERIFIED.equals(lexical.get("resolution")), scope.getDiscoveryDebts().contains("NODE_AUTHZ_VALUE_BINDINGS_WORKER_REPORTED_NOT_INDEPENDENT_LEXICAL_OR_RUNTIME_PROOF"));
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-scope.json").toFile(), scope);
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("lexical-recheck.json").toFile(), lexical);
        }
    }
    private Map<String, Object> queryRead(Map<String, Object> graph) {
        String reference = (String) rows(graph, "queryBindings").get(0).get("readRef");
        return rows(graph, "nodes").stream().filter(node -> reference.equals(node.get("nodeId"))).findFirst().get();
    }
    private Fixture fixture(String variant) throws Exception {
        Path directory = Paths.get(System.getProperty("authz.node.lexical.fixtureDir"), variant);
        Map<String, Object> envelope = mapper.readValue(directory.resolve("worker-result.json").toFile(), Map.class);
        NodeAuthorizationFacts facts = AuditNodeAuthorizationPlanner.decode(envelope.get("businessRelationFacts"));
        Fixture fixture = new Fixture(); fixture.graph = facts.getOperations().get(0).getValueRelations(); fixture.directory = directory; fixture.envelope = envelope;
        Map<String, Object> location = map(fixture.graph.get("handlerSource"));
        try (ZipFile archive = new ZipFile(directory.resolve("source.zip").toFile())) {
            byte[] bytes = new byte[(int) archive.getEntry("orders.ts").getSize()];
            try (java.io.InputStream input = archive.getInputStream(archive.getEntry("orders.ts"))) {
                int cursor = 0; while (cursor < bytes.length) { int amount = input.read(bytes, cursor, bytes.length - cursor); assertTrue(amount > 0); cursor += amount; }
            }
            int begin = ((Number) location.get("byteStart")).intValue(), end = ((Number) location.get("byteEndExclusive")).intValue();
            fixture.handler = new String(bytes, begin, end - begin, StandardCharsets.UTF_8);
        }
        return fixture;
    }
    private static class Fixture { String handler; Path directory; Map<String, Object> graph; Map<String, Object> envelope; }
    @SuppressWarnings("unchecked") private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> value, String key) { return (List<Map<String, Object>>) value.get(key); }
}
