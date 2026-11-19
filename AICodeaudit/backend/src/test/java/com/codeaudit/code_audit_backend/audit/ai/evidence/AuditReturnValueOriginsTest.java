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
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.java.returns.fixtureDir", matches = ".+")
class AuditReturnValueOriginsTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualRepositoryUseCrossesHelperReturnsAndFramesToUsedNotCheckedWithoutUpgradingWorkerValues() throws Exception {
        AuditRunContext context = context(""); Map<String, Object> facts = facts(context, "");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = scope(context, facts, session, ""); Map<String, Object> observation = read(scope);
            Set<String> actual = roots(scope, (String) ((List<?>) observation.get("operationOriginRefs")).get(0), "");
            assertEquals(Collections.singleton("Long used"), actual, scope.getDiscoveryDebts().toString());
            Map<?, ?> predicateRefs = (Map<?, ?>) observation.get("predicateOriginRefs");
            assertEquals(Collections.singleton("Long checked"), roots(scope, (String) ((List<?>) predicateRefs.values().iterator().next()).get(0), ""));
            assertEquals(6, scope.getCallBindings().size());
            assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "CALL_RETURNS".equals(origin.getKind())));
            assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "PARAMETER_SUBSTITUTION".equals(origin.getKind())));
            BusinessRelationFacts.Operation operation = mapper.convertValue(observation.get("operation"), BusinessRelationFacts.Operation.class);
            assertEquals("UNRESOLVED", operation.getArgumentBindingResolution());
            assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_VALUE_ORIGIN_NOT_RUNTIME_EQUALITY_DISPATCH_BRANCH_OR_POLICY_PROOF"));
            scope.validate(3L); assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture("").resolve("server-flow-scope-2.11.json").toFile(), scope);
        }
    }

    @Test
    void allReturnBranchesAndOverloadCandidatesRemainSeparateSourcesRatherThanFirstMatch() throws Exception {
        for (String variant : Arrays.asList("branches", "overload")) {
            AuditRunContext context = context(variant);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(context, facts(context, variant), session, variant);
                Set<String> actual = roots(scope, (String) ((List<?>) read(scope).get("operationOriginRefs")).get(0), variant);
                assertEquals(new HashSet<String>(Arrays.asList("Long used", "branches".equals(variant) ? "Long checked" : "99L")), actual);
                assertTrue(scope.getValueOrigins().stream().filter(origin -> "CALL_RETURNS".equals(origin.getKind())).anyMatch(origin -> origin.getInputs().size() >= 2));
                assertTrue(scope.getDiscoveryDebts().stream().anyMatch(reason -> reason.contains("branches".equals(variant) ? "RETURN_BRANCHES" : "MULTIPLE_DECLARED_TARGETS")));
                scope.validate(3L);
            }
        }
    }

    @Test
    void recursiveUnknownFieldDeepAndPrefixReturnSourcesRetainExplicitDebtAndWriteRoots() throws Exception {
        for (String variant : Arrays.asList("recursion", "field-return", "unknown-return", "prefix-write", "deep-copy", "return-limit")) {
            AuditRunContext context = context(variant);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(context, facts(context, variant), session, variant);
                assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "UNRESOLVED".equals(origin.getKind())
                        || "return-limit".equals(variant) && "RETURN_OR_EDGE_LIMIT".equals(origin.getReasonCode())), variant);
                assertTrue(scope.getDiscoveryDebts().stream().anyMatch(reason -> reason.startsWith("BUSINESS_RESOURCE_VALUE_ORIGIN_")), variant);
                Map<String, Object> write = scope.getObservations().stream().filter(row -> "update".equals(row.get("methodName")) && row.containsKey("operationOriginRefs")).findFirst().get();
                assertEquals(Collections.singleton("Order order"), roots(scope, (String) ((List<?>) write.get("operationOriginRefs")).get(0), variant));
                if ("recursion".equals(variant)) assertTrue(scope.getDiscoveryDebts().stream().anyMatch(reason -> reason.contains("RECURSION")), scope.getDiscoveryDebts().toString());
                scope.validate(3L);
            }
        }
    }

    @Test
    void unicodeAndPreciseUsageBytesSurviveAllCrossMethodSources() throws Exception {
        AuditRunContext context = context("coordinates");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = scope(context, facts(context, "coordinates"), session, "coordinates");
            assertEquals(Collections.singleton("Long used"), roots(scope, (String) ((List<?>) read(scope).get("operationOriginRefs")).get(0), "coordinates"));
            for (AuditValueOrigin origin : scope.getValueOrigins()) {
                assertFalse(text("coordinates", origin.getSource()).isEmpty());
                for (BusinessRelationFacts.Source definition : origin.getDefinitions()) assertFalse(text("coordinates", definition).isEmpty());
            }
        }
    }

    @Test
    void graphCyclesForeignEntriesWrongFormalPositionsAndBindingForgeriesAreRejected() throws Exception {
        AuditRunContext context = context("");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition baseline = scope(context, facts(context, ""), session, "");
            for (String mutation : Arrays.asList("CYCLE", "FOREIGN_ENTRY", "WRONG_ARGUMENT", "WRONG_BINDING", "MISSING_CHILD", "HISTORICAL", "NODE_LIMIT")) {
                AuditScopeDefinition scope = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                AuditValueOrigin origin = scope.getValueOrigins().stream().filter(value -> "PARAMETER_SUBSTITUTION".equals(value.getKind())).findFirst().get();
                AuditValueOrigin.Input edge = origin.getInputs().get(0);
                if ("CYCLE".equals(mutation)) edge.setOriginId(origin.getOriginId());
                if ("FOREIGN_ENTRY".equals(mutation)) origin.setEntryKey(scope.getEntryKeys().stream().filter(key -> !key.equals(origin.getEntryKey())).findFirst().get());
                if ("WRONG_ARGUMENT".equals(mutation)) edge.setArgumentIndex(12);
                if ("WRONG_BINDING".equals(mutation)) edge.setBindingId("call:unrelated");
                if ("MISSING_CHILD".equals(mutation)) edge.setOriginId("origin:missing");
                if ("HISTORICAL".equals(mutation)) scope.setVersion("snapshot-flow-scope/2.8");
                if ("NODE_LIMIT".equals(mutation)) scope.setValueOrigins(Collections.nCopies(513, origin));
                assertThrows(IllegalArgumentException.class, () -> scope.validate(3L), mutation);
            }
        }
    }

    @Test
    void actualHelperMethodsAreObligationsAndRemovingRootsOrNodesCannotEraseMissingEvidence() throws Exception {
        AuditRunContext context = context("");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = scope(context, facts(context, ""), session, "");
            AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, entries(""), scope, session);
            assertEquals(11, validation.getSourceRequirements().size(), validation.getSourceRequirements().toString());
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(requirement -> "RESOLVED".equals(requirement.getResolution())));
            assertEquals(2, validation.getSourceRequirements().values().stream().filter(requirement -> "Selectors.java".equals(requirement.getFile()) && requirement.getMethodName() != null).count());
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture("").resolve("server-source-requirements-9.json").toFile(), validation.getSourceRequirements());
            for (Map<String, Object> observation : scope.getObservations()) observation.remove("operationOriginRefs");
            AssessmentValidator.ValidationContext missing = validation(scope); AuditClaimSourceRequirements.bind(missing, entries(""), scope, session);
            assertEquals(11, missing.getSourceRequirements().values().stream().filter(requirement -> "RESOLVED".equals(requirement.getResolution())).count());
            assertTrue(missing.getSourceRequirements().values().stream().anyMatch(requirement -> "VALUE_ORIGIN_ROOTS_MISSING_OR_INVALID".equals(requirement.getReasonCode())));
            scope.setValueOrigins(Collections.emptyList()); AssessmentValidator.ValidationContext removed = validation(scope);
            AuditClaimSourceRequirements.bind(removed, entries(""), scope, session);
            assertTrue(removed.getSourceRequirements().values().stream().anyMatch(requirement -> "VALUE_ORIGIN_ROOTS_MISSING_OR_INVALID".equals(requirement.getReasonCode())));
        }
    }

    @Test
    void legalButUnrelatedHelperTargetsAndMissingFrozenHelperSourcesCannotAcquireReturnedOrigins() throws Exception {
        for (String mutation : Arrays.asList("DECOY", "MISSING_EDGE", "SOURCE_HASH", "DUPLICATE_NODE")) {
            AuditRunContext context = context(""); Map<String, Object> facts = facts(context, "");
            Map<String, Object> picker = rows(facts, "nodes").stream().filter(node -> "Picker".equals(node.get("className"))).findFirst().get();
            Map<String, Object> edge = rows(facts, "edges").stream().filter(row -> Objects.equals(row.get("calleeId"), picker.get("id"))).findFirst().get();
            if ("DECOY".equals(mutation)) edge.put("calleeId", rows(facts, "nodes").stream().filter(node -> "Decoy".equals(node.get("className"))).findFirst().get().get("id"));
            if ("MISSING_EDGE".equals(mutation)) rows(facts, "edges").remove(edge);
            if ("SOURCE_HASH".equals(mutation)) map(picker.get("sourceBoundary")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
            if ("DUPLICATE_NODE".equals(mutation)) rows(facts, "nodes").add(new LinkedHashMap<String, Object>(picker));
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(context, facts, session, "");
                assertTrue(roots(scope, (String) ((List<?>) read(scope).get("operationOriginRefs")).get(0), "").isEmpty(), mutation);
                assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "UNRESOLVED".equals(origin.getKind())), mutation);
                assertTrue(scope.getDiscoveryDebts().stream().anyMatch(reason -> reason.contains("CALL_RETURN_UNRESOLVED")), scope.getDiscoveryDebts().toString());
            }
        }
    }

    @Test
    void actualHistorical29ScopeKeepsItsCanonicalIdentityAndRejectsExpressionFields() throws Exception {
        Path historical = fixture("").resolve("server-flow-scope.json");
        AuditScopeDefinition scope = mapper.readValue(historical.toFile(), AuditScopeDefinition.class);
        assertEquals("snapshot-flow-scope/2.9", scope.getVersion()); scope.validate(3L);
        assertEquals("flow:" + AuditRunContext.digest(mapper.readValue(historical.toFile(), Object.class)), scope.unitKey());
        assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        assertFalse(mapper.writeValueAsString(scope).contains("expressionOperator"));
        scope.getValueOrigins().get(0).setExpressionOperator("CAST");
        assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
    }

    private Set<String> roots(AuditScopeDefinition scope, String root, String variant) throws Exception {
        Map<String, AuditValueOrigin> origins = new HashMap<String, AuditValueOrigin>(); for (AuditValueOrigin origin : scope.getValueOrigins()) origins.put(origin.getOriginId(), origin);
        Set<String> result = new HashSet<String>(), visited = new HashSet<String>(); Deque<String> pending = new ArrayDeque<String>(); pending.push(root);
        while (!pending.isEmpty()) {
            AuditValueOrigin origin = origins.get(pending.pop()); assertNotNull(origin); if (!visited.add(origin.getOriginId())) continue;
            if ("LOCAL_ROOT".equals(origin.getKind())) result.add(text(variant, origin.getDefinitions().get(origin.getDefinitions().size() - 1)));
            for (AuditValueOrigin.Input input : origin.getInputs()) pending.push(input.getOriginId());
        }
        return result;
    }
    private Map<String, Object> read(AuditScopeDefinition scope) { return scope.getObservations().stream().filter(row -> "load".equals(row.get("methodName")) && row.containsKey("operationOriginRefs")).findFirst().get(); }
    private AuditScopeDefinition scope(AuditRunContext context, Map<String, Object> facts, ProjectArchiveSession session, String variant) throws Exception {
        return AuditFlowScopePlanner.plan(context, session, entries(variant), facts).stream().map(AuditPlanUnit::getScopeDefinition)
                .filter(scope -> scope.getResourceCandidate() != null && scope.getResourceCandidate().startsWith("entity-candidate:")).findFirst().get();
    }
    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) {
        AssessmentValidator.ValidationContext context = new AssessmentValidator.ValidationContext(); context.setScope(scope.unitKey());
        AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects"); context.getRequiredClaims().add(claim); return context;
    }
    private List<EntryVariant> entries(String variant) throws Exception {
        List<EntryVariant> result = new ArrayList<EntryVariant>();
        for (EntryRecord entry : AnnotationRouteEntryExtractor.extract(file(variant, "Handler.java"), "Handler.java")) { entry.setLanguage("java"); result.add(EntryVariant.from(3L, entry)); }
        assertEquals(2, result.size()); return result;
    }
    private String text(String variant, BusinessRelationFacts.Source source) throws Exception {
        byte[] bytes = file(variant, source.getFile()).getBytes(StandardCharsets.UTF_8); assertEquals(source.getSourceSha256(), SourceEvidenceBundle.sha256(bytes));
        return new String(Arrays.copyOfRange(bytes, source.getByteStart(), source.getByteEndExclusive()), StandardCharsets.UTF_8);
    }
    private String file(String variant, String name) throws Exception {
        try (ZipFile archive = new ZipFile(fixture(variant).resolve("source.zip").toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry(name))) {
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
            while ((count = input.read(buffer)) != -1) bytes.write(buffer, 0, count); return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
        }
    }
    private Path fixture(String variant) { return Paths.get(System.getProperty("authz.java.returns.fixtureDir"), variant); }
    private AuditRunContext context(String variant) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L); context.setArtifactRef(fixture(variant).resolve("source.zip").toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(context.getArtifactRef())))); context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L);
        context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2"); context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config");
        context.setModelFingerprint("model"); context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); return context;
    }
    private Map<String, Object> facts(AuditRunContext context, String variant) throws Exception {
        AnalysisResult result = mapper.readValue(fixture(variant).resolve("worker-result.json").toFile(), AnalysisResult.class);
        Map<String, Object> facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts()); facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true)); return facts;
    }
    @SuppressWarnings("unchecked") private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> value, String name) { return (List<Map<String, Object>>) value.get(name); }
}
