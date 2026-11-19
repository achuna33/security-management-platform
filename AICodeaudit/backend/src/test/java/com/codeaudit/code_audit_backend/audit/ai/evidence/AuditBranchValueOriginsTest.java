package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.stmt.IfStmt;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.ZipFile;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.java.joins.fixtureDir", matches = ".+")
class AuditBranchValueOriginsTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualOrdinaryIfAssignmentsKeepBothDefinitionSourcesAcrossReturnsAndFrames() throws Exception {
        inspect("", (scope, session, entries) -> {
            AuditValueOrigin merge = merges(scope).get(0); AuditValueOrigin.Branch branch = merge.getBranch();
            assertEquals("selected", branch.getSymbol()); assertEquals("DEFINITION", branch.getThenOutcome()); assertEquals("DEFINITION", branch.getElseOutcome());
            assertEquals(new HashSet<String>(Arrays.asList("Long used", "Long checked", "null")), roots(scope, merge.getOriginId(), ""));
            assertEquals(Collections.singleton("Long checked"), roots(scope, input(merge, "WHEN_TRUE"), ""));
            assertEquals(Collections.singleton("Long used"), roots(scope, input(merge, "WHEN_FALSE"), ""));
            assertEquals("UNRESOLVED", mapper.convertValue(read(scope).get("operation"), BusinessRelationFacts.Operation.class).getArgumentBindingResolution());
            assertFalse(scope.getValueOrigins().stream().anyMatch(origin -> "UNRESOLVED".equals(origin.getKind())));
            verifyBranches(scope, ""); scope.validate(3L);
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class); restored.validate(3L);
            assertEquals(scope.unitKey(), restored.unitKey());
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture("").resolve("server-flow-scope-2.11.json").toFile(), restored);
        });
    }

    @Test
    void missingElseCarriesThePriorDefinitionAndBothAssignmentsCanInitializeAnUnknownLocal() throws Exception {
        inspect("no-else", (scope, session, entries) -> {
            AuditValueOrigin merge = merges(scope).get(0); assertNull(merge.getBranch().getElseSource()); assertEquals("CARRIED", merge.getBranch().getElseOutcome());
            assertEquals(Collections.singleton("Long used"), roots(scope, input(merge, "WHEN_FALSE"), "no-else"));
            assertEquals(Collections.singleton("Long checked"), roots(scope, input(merge, "WHEN_TRUE"), "no-else"));
            verifyBranches(scope, "no-else"); scope.validate(3L);
        });
        inspect("uninitialized", (scope, session, entries) -> {
            assertEquals("DEFINITION", merges(scope).get(0).getBranch().getThenOutcome());
            assertEquals("DEFINITION", merges(scope).get(0).getBranch().getElseOutcome());
            assertFalse(scope.getValueOrigins().stream().anyMatch(origin -> "UNRESOLVED".equals(origin.getKind())));
            verifyBranches(scope, "uninitialized"); scope.validate(3L);
        });
    }

    @Test
    void syntacticReturnThrowAndNestedExitsDoNotSupplyValuesAtTheLaterJoin() throws Exception {
        for (String variant : Arrays.asList("then-exit", "else-exit", "nested-exit")) inspect(variant, (scope, session, entries) -> {
            AuditValueOrigin merge = merges(scope).get(0); boolean exitedThen = !"else-exit".equals(variant);
            assertEquals("EXITED", exitedThen ? merge.getBranch().getThenOutcome() : merge.getBranch().getElseOutcome());
            assertFalse(merge.getInputs().stream().anyMatch(edge -> (exitedThen ? "WHEN_TRUE" : "WHEN_FALSE").equals(edge.getKind())));
            BusinessRelationFacts.Source exit = exitedThen ? merge.getBranch().getThenExitSource() : merge.getBranch().getElseExitSource();
            assertEquals("nested-exit".equals(variant) ? "IfStmt" : exitedThen ? "ReturnStmt" : "ThrowStmt", exit.getNodeKind());
            verifyBranches(scope, variant); scope.validate(3L);
        });
    }

    @Test
    void nestedSequentialAndSameStatementDifferentSymbolsNeverCollapseTheirDefinitions() throws Exception {
        for (String variant : Arrays.asList("nested", "sequential", "two-symbols", "coordinates", "call-condition")) inspect(variant, (scope, session, entries) -> {
            assertTrue(merges(scope).size() >= (Arrays.asList("coordinates", "call-condition").contains(variant) ? 1 : 2));
            if ("two-symbols".equals(variant)) {
                AuditValueOrigin selected = merges(scope).stream().filter(origin -> "selected".equals(origin.getBranch().getSymbol())).findFirst().get();
                AuditValueOrigin other = merges(scope).stream().filter(origin -> "other".equals(origin.getBranch().getSymbol())).findFirst().get();
                assertEquals(selected.getDefinitions().get(selected.getDefinitions().size() - 1), other.getDefinitions().get(other.getDefinitions().size() - 1));
                assertNotEquals(selected.getOriginId(), other.getOriginId());
                assertEquals(Collections.singleton("Long checked"), roots(scope, input(selected, "WHEN_TRUE"), variant));
                assertEquals(Collections.singleton("Long used"), roots(scope, input(other, "WHEN_TRUE"), variant));
            }
            if ("call-condition".equals(variant)) assertFalse(scope.getValueOrigins().stream().anyMatch(origin -> "UNRESOLVED".equals(origin.getKind())));
            verifyBranches(scope, variant); scope.validate(3L);
        });
    }

    @Test
    void unsupportedWritesControlAndTerminatingBranchesRemainExplicitUnknowns() throws Exception {
        for (String variant : Arrays.asList("compound", "condition-write", "condition-other-write", "uninitialized-no-else", "loop", "try-finally", "switch", "shadow", "unknown-branch", "opaque-before-return", "both-exit", "deep-join")) inspect(variant, (scope, session, entries) -> {
            assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "UNRESOLVED".equals(origin.getKind())), variant);
            assertTrue(scope.getDiscoveryDebts().stream().anyMatch(reason -> reason.startsWith("BUSINESS_RESOURCE_VALUE_ORIGIN_")), variant);
            if ("opaque-before-return".equals(variant)) assertEquals("UNRESOLVED", merges(scope).get(0).getBranch().getThenOutcome());
            if ("both-exit".equals(variant)) assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "AFTER_TERMINATING_BRANCH".equals(origin.getReasonCode())));
            if ("condition-other-write".equals(variant)) assertTrue(roots(scope, input(merges(scope).get(0), "WHEN_TRUE"), variant).isEmpty());
            assertTrue(scope.getValueOrigins().size() <= 512); verifyBranches(scope, variant); scope.validate(3L);
        });
    }

    @Test
    void forgedBranchRangesOutcomesRolesExitsAndHistoricalFieldsAreRejected() throws Exception {
        inspect("", (baseline, session, entries) -> {
            for (String mutation : Arrays.asList("CONDITION", "BODY", "ROLE", "ORDER", "CARRIED", "MISSING", "FAKE_EXIT", "NO_ELSE", "BINDING", "SELF", "HISTORICAL", "NON_BRANCH")) {
                AuditScopeDefinition scope = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class); AuditValueOrigin merge = merges(scope).get(0);
                if ("CONDITION".equals(mutation)) merge.getBranch().setConditionSource(merge.getBranch().getThenSource());
                if ("BODY".equals(mutation)) merge.getBranch().setThenSource(merge.getMethod().getSource());
                if ("ROLE".equals(mutation)) merge.getInputs().get(1).setKind("WHEN_FALSE");
                if ("ORDER".equals(mutation)) Collections.reverse(merge.getInputs());
                if ("CARRIED".equals(mutation)) merge.getBranch().setThenOutcome("CARRIED");
                if ("MISSING".equals(mutation)) merge.getInputs().remove(1);
                if ("FAKE_EXIT".equals(mutation)) { merge.getBranch().setThenOutcome("EXITED"); merge.getBranch().setThenExitSource(merge.getBranch().getThenSource()); merge.getInputs().remove(1); }
                if ("NO_ELSE".equals(mutation)) merge.getBranch().setElseSource(null);
                if ("BINDING".equals(mutation)) merge.getInputs().get(0).setBindingId(scope.getCallBindings().get(0).getBindingId());
                if ("SELF".equals(mutation)) merge.getInputs().get(1).setOriginId(merge.getOriginId());
                if ("HISTORICAL".equals(mutation)) scope.setVersion("snapshot-flow-scope/2.10");
                if ("NON_BRANCH".equals(mutation)) scope.getValueOrigins().stream().filter(origin -> "LOCAL_ROOT".equals(origin.getKind())).findFirst().get().setBranch(merge.getBranch());
                assertThrows(IllegalArgumentException.class, () -> scope.validate(3L), mutation);
            }
        });
    }

    @Test
    void branchInputsReachFullHelperObligationsAndMissingValuesCannotEraseKnownMethods() throws Exception {
        inspect("", (scope, session, entries) -> {
            AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, entries, scope, session);
            assertEquals(11, validation.getSourceRequirements().size()); assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture("").resolve("server-source-requirements-9.json").toFile(), validation.getSourceRequirements());
            String child = input(merges(scope).get(0), "WHEN_TRUE"); scope.getValueOrigins().removeIf(origin -> child.equals(origin.getOriginId()));
            assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
            AssessmentValidator.ValidationContext missing = validation(scope); AuditClaimSourceRequirements.bind(missing, entries, scope, session);
            assertEquals(11, missing.getSourceRequirements().values().stream().filter(target -> "RESOLVED".equals(target.getResolution())).count());
            assertTrue(missing.getSourceRequirements().values().stream().anyMatch(target -> "VALUE_ORIGIN_GRAPH_INVALID".equals(target.getReasonCode())));
        });
    }

    @Test
    void actualHistorical210ExpressionScopeKeepsCanonicalAndRejectsNewBranchFields() throws Exception {
        Path original = Paths.get(System.getProperty("authz.java.expressions.fixtureDir"), "server-flow-scope-2.10.json");
        AuditScopeDefinition scope = mapper.readValue(original.toFile(), AuditScopeDefinition.class); scope.validate(3L);
        assertEquals("snapshot-flow-scope/2.10", scope.getVersion());
        assertEquals("flow:" + AuditRunContext.digest(mapper.readValue(original.toFile(), Object.class)), scope.unitKey());
        assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        assertFalse(mapper.writeValueAsString(scope).contains("\"branch\""));
        scope.getValueOrigins().get(0).setBranch(new AuditValueOrigin.Branch()); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
    }

    private void verifyBranches(AuditScopeDefinition scope, String variant) throws Exception {
        for (AuditValueOrigin origin : scope.getValueOrigins()) {
            assertFalse(text(variant, origin.getSource()).isEmpty()); if (!"BRANCH_MERGE".equals(origin.getKind())) continue;
            assertEquals("IF_BRANCH_CANDIDATES_NOT_PATH_OR_POLICY_PROOF", origin.getReasonCode());
            IfStmt parsed = StaticJavaParser.parseStatement(text(variant, origin.getDefinitions().get(origin.getDefinitions().size() - 1))).asIfStmt();
            assertEquals(parsed.getCondition().toString(), StaticJavaParser.parseExpression(text(variant, origin.getBranch().getConditionSource())).toString());
            assertEquals(parsed.getThenStmt().toString(), StaticJavaParser.parseStatement(text(variant, origin.getBranch().getThenSource())).toString());
            assertEquals(parsed.getElseStmt().isPresent(), origin.getBranch().getElseSource() != null);
            if (parsed.getElseStmt().isPresent()) assertEquals(parsed.getElseStmt().get().toString(), StaticJavaParser.parseStatement(text(variant, origin.getBranch().getElseSource())).toString());
        }
    }
    private List<AuditValueOrigin> merges(AuditScopeDefinition scope) { List<AuditValueOrigin> result = new ArrayList<AuditValueOrigin>(); for (AuditValueOrigin origin : scope.getValueOrigins()) if ("BRANCH_MERGE".equals(origin.getKind())) result.add(origin); return result; }
    private String input(AuditValueOrigin origin, String role) { return origin.getInputs().stream().filter(edge -> role.equals(edge.getKind())).findFirst().get().getOriginId(); }
    private Set<String> roots(AuditScopeDefinition scope, String identity, String variant) throws Exception {
        Map<String, AuditValueOrigin> origins = new HashMap<String, AuditValueOrigin>(); for (AuditValueOrigin origin : scope.getValueOrigins()) origins.put(origin.getOriginId(), origin);
        Set<String> result = new HashSet<String>(); Deque<String> pending = new ArrayDeque<String>(); Set<String> visited = new HashSet<String>(); pending.push(identity);
        while (!pending.isEmpty()) {
            AuditValueOrigin origin = origins.get(pending.pop()); assertNotNull(origin); if (!visited.add(origin.getOriginId())) continue;
            if ("LOCAL_ROOT".equals(origin.getKind())) result.add(text(variant, origin.getDefinitions().get(origin.getDefinitions().size() - 1)));
            for (AuditValueOrigin.Input edge : origin.getInputs()) pending.push(edge.getOriginId());
        }
        return result;
    }
    private void inspect(String variant, Check check) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L); context.setArtifactRef(fixture(variant).resolve("source.zip").toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(context.getArtifactRef())))); context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L);
        context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2"); context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config");
        context.setModelFingerprint("model"); context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock");
        AnalysisResult result = mapper.readValue(fixture(variant).resolve("worker-result.json").toFile(), AnalysisResult.class);
        Map<String, Object> facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts()); facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true));
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        for (EntryRecord entry : AnnotationRouteEntryExtractor.extract(file(variant, "Handler.java"), "Handler.java")) { entry.setLanguage("java"); entries.add(EntryVariant.from(3L, entry)); }
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = AuditFlowScopePlanner.plan(context, session, entries, facts).stream().map(AuditPlanUnit::getScopeDefinition)
                    .filter(value -> value.getResourceCandidate() != null && value.getResourceCandidate().startsWith("entity-candidate:")).findFirst().get(); check.run(scope, session, entries);
        }
    }
    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) {
        AssessmentValidator.ValidationContext context = new AssessmentValidator.ValidationContext(); context.setScope(scope.unitKey());
        AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects"); context.getRequiredClaims().add(claim); return context;
    }
    private Map<String, Object> read(AuditScopeDefinition scope) { return scope.getObservations().stream().filter(row -> "load".equals(row.get("methodName")) && row.containsKey("operationOriginRefs")).findFirst().get(); }
    private Path fixture(String variant) { return Paths.get(System.getProperty("authz.java.joins.fixtureDir"), variant); }
    private String file(String variant, String name) throws Exception {
        try (ZipFile archive = new ZipFile(fixture(variant).resolve("source.zip").toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry(name))) {
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
            while ((count = input.read(buffer)) != -1) bytes.write(buffer, 0, count); return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
        }
    }
    private String text(String variant, BusinessRelationFacts.Source source) throws Exception {
        byte[] bytes = file(variant, source.getFile()).getBytes(StandardCharsets.UTF_8); assertEquals(source.getSourceSha256(), SourceEvidenceBundle.sha256(bytes));
        return new String(Arrays.copyOfRange(bytes, source.getByteStart(), source.getByteEndExclusive()), StandardCharsets.UTF_8);
    }
    private interface Check { void run(AuditScopeDefinition scope, ProjectArchiveSession session, List<EntryVariant> entries) throws Exception; }
}
