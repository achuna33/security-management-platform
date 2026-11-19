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

@EnabledIfSystemProperty(named = "authz.java.inputs.fixtureDir", matches = ".+")
class AuditBusinessInputGraphTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualCheckedAndUsedDefinitionsAreIndependentlyRecheckedAndActuallyFrozen() throws Exception {
        AuditRunContext context = context(""); Map<String, Object> facts = facts(context, "");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
            assertEquals(2, graph.predicates.size(), graph.debts.toString()); assertEquals(2, graph.controls.size(), graph.debts.toString());
            assertTrue(graph.predicates.values().stream().allMatch(predicate -> "AST_RECHECKED_LEXICAL".equals(predicate.getInputResolution())), graph.debts.toString());
            assertTrue(graph.byMethod.values().stream().flatMap(Collection::stream).allMatch(operation -> "AST_RECHECKED_LEXICAL".equals(operation.getArgumentBindingResolution())), graph.debts.toString());
            BusinessRelationFacts.Predicate predicate = predicate(graph, "read"); BusinessRelationFacts.Operation operation = operation(graph, "read");
            assertNotEquals(root(graph, predicate.getInputs().get(0).getValueId()), root(graph, operation.getArgumentValueRefs().get(0)));
            assertTrue(rows(business(facts), "predicates").stream().allMatch(row -> "WORKER_REPORTED_LEXICAL".equals(row.get("inputResolution"))));
            assertTrue(rows(business(facts), "operations").stream().allMatch(row -> "WORKER_REPORTED_LEXICAL".equals(row.get("argumentBindingResolution"))));
            AuditScopeDefinition scope = AuditFlowScopePlanner.plan(context, session, entries(), facts).stream()
                    .map(AuditPlanUnit::getScopeDefinition).filter(value -> "FLOW".equals(value.getKind())).findFirst().get();
            assertEquals(6, scope.getValues().size()); assertEquals(2, scope.getPredicates().size()); assertEquals(2, scope.getControlBindings().size());
            assertEquals(2, scope.getObservations().stream().filter(observation -> observation.containsKey("predicateRelations")).count());
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
            restored.validate(3L); assertEquals(scope.unitKey(), restored.unitKey());
            AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, entries(), scope, session);
            assertEquals(5, validation.getSourceRequirements().size());
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_LEXICAL_BINDINGS_NOT_POLICY_KEY_OR_RUNTIME_VALUE_EQUALITY_PROOF"));
            assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_PREDICATE_VALUE_SEMANTICS_POLICY_AND_EXECUTION_UNRESOLVED"));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void restoredConditionRelationsAreIndependentlyReparsedAndTamperingLeavesAnEvidenceGap() throws Exception {
        for (String mutation : Arrays.asList("NONE", "OPERATOR", "OUTCOME", "VALUE", "EXTRA", "VERSION", "REMOVE_NODE")) {
            AuditRunContext context = context("");
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition original = AuditFlowScopePlanner.plan(context, session, entries(), facts(context, "")).stream()
                        .map(AuditPlanUnit::getScopeDefinition).filter(value -> "FLOW".equals(value.getKind())).findFirst().get();
                AuditScopeDefinition scope = mapper.readValue(mapper.writeValueAsBytes(original), AuditScopeDefinition.class);
                Map<String, Object> observation = scope.getObservations().stream().filter(row -> row.containsKey("predicateRelations")).findFirst().get();
                Map<String, Object> relation = ((List<Map<String, Object>>) observation.get("predicateRelations")).get(0);
                List<Map<String, Object>> nodes = (List<Map<String, Object>>) relation.get("nodes");
                if ("OPERATOR".equals(mutation)) nodes.get(0).put("kind", "BOOLEAN_OR");
                if ("OUTCOME".equals(mutation)) relation.put("requiredOutcome", "TRUE".equals(relation.get("requiredOutcome")) ? "FALSE" : "TRUE");
                if ("VALUE".equals(mutation)) nodes.stream().filter(node -> node.containsKey("valueRef")).findFirst().get().put("valueRef", "other");
                if ("EXTRA".equals(mutation)) relation.put("policyProof", true);
                if ("VERSION".equals(mutation)) relation.put("schemaVersion", "java-predicate-relations/999");
                if ("REMOVE_NODE".equals(mutation)) nodes.remove(nodes.size() - 1);
                List<SourceEvidenceRequirement> targets = new AuditBusinessSourceRequirements(session, scope).resolve(observation);
                assertEquals(!"NONE".equals(mutation), targets.stream().anyMatch(target -> "BUSINESS_SOURCE_PREDICATE_RELATION_INVALID".equals(target.getReasonCode())), mutation);
                if ("NONE".equals(mutation)) assertTrue(targets.stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), targets.toString());
                assertEquals(original.getDiscoveryDebts(), scope.getDiscoveryDebts());
            }
        }
    }

    @Test
    void actualSameRootCoordinatesAndSiblingScopesKeepTheirRealDefinitions() throws Exception {
        for (String variant : Arrays.asList("same-root", "coordinates", "sibling")) {
            AuditRunContext context = context(variant);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts(context, variant), session);
                assertEquals("sibling".equals(variant) ? 3 : 2, graph.predicates.size(), variant + graph.debts);
                assertTrue(graph.predicates.values().stream().allMatch(predicate -> "AST_RECHECKED_LEXICAL".equals(predicate.getInputResolution())), variant + graph.debts);
                assertTrue(graph.byMethod.values().stream().flatMap(Collection::stream).allMatch(operation -> "AST_RECHECKED_LEXICAL".equals(operation.getArgumentBindingResolution())), variant + graph.debts);
                if ("same-root".equals(variant)) assertEquals(root(graph, predicate(graph, "read").getInputs().get(0).getValueId()), root(graph, operation(graph, "read").getArgumentValueRefs().get(0)));
                if ("sibling".equals(variant)) assertEquals(2, graph.predicates.values().stream().filter(predicate -> "read".equals(predicate.getMethodName()))
                        .map(predicate -> root(graph, predicate.getInputs().get(0).getValueId())).distinct().count());
            }
        }
    }

    @Test
    void sideEffectingConditionsInputOverflowAndEvaluationPrefixesCannotAcquireLexicalProof() throws Exception {
        for (String variant : Arrays.asList("side-effect", "input-limit", "prefix-write", "scope-write")) {
            AuditRunContext context = context(variant);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts(context, variant), session);
                assertEquals("UNRESOLVED", operation(graph, "read").getArgumentBindingResolution(), variant + graph.debts);
                if (Arrays.asList("side-effect", "input-limit").contains(variant)) assertEquals("UNRESOLVED", predicate(graph, "read").getInputResolution());
                assertEquals("AST_RECHECKED_LEXICAL", operation(graph, "write").getArgumentBindingResolution());
                assertTrue(graph.debts.contains("BUSINESS_RESOURCE_OPERATION_VALUE_BINDING_UNRESOLVED"));
            }
        }
    }

    @Test
    void constantConditionsMayHaveZeroInputsWithoutBecomingAuthorizationProof() throws Exception {
        AuditRunContext context = context("constant");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts(context, "constant"), session);
            assertEquals("AST_RECHECKED_LEXICAL", predicate(graph, "read").getInputResolution());
            assertTrue(predicate(graph, "read").getInputs().isEmpty());
            assertTrue(graph.debts.contains("BUSINESS_RESOURCE_PREDICATE_VALUE_SEMANTICS_POLICY_AND_EXECUTION_UNRESOLVED"));
        }
    }

    @Test
    void deepDefinitionHistoriesRetainExplicitLimitsAndDoNotHideOtherMethods() throws Exception {
        AuditRunContext context = context("deep-copy");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts(context, "deep-copy"), session);
            assertEquals("UNRESOLVED", predicate(graph, "read").getInputResolution());
            assertEquals("UNRESOLVED", operation(graph, "read").getArgumentBindingResolution());
            assertEquals("AST_RECHECKED_LEXICAL", operation(graph, "write").getArgumentBindingResolution());
            assertTrue(graph.debts.contains("BUSINESS_RESOURCE_LEXICAL_BINDING_TRAVERSAL_LIMIT"), graph.debts.toString());
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void forgedInputUsesAndCopyRootsCannotPassMerelyBecauseTheirSourcesAreValid() throws Exception {
        for (String mutation : Arrays.asList("INPUT_VALUE", "INPUT_SOURCE", "COPY_INPUT", "VERSION")) {
            AuditRunContext context = context(""); Map<String, Object> facts = facts(context, ""); Map<String, Object> raw = business(facts);
            Map<String, Object> predicate = rows(raw, "predicates").get(0); Map<String, Object> input = rows(predicate, "inputs").get(0);
            Map<String, Object> operation = rows(raw, "operations").get(0);
            Map<String, Object> value = rows(raw, "values").stream().filter(row -> input.get("valueId").equals(row.get("valueId"))).findFirst().get();
            String used = (String) ((List<?>) operation.get("argumentValueRefs")).get(0);
            if ("INPUT_VALUE".equals(mutation)) input.put("valueId", used);
            if ("INPUT_SOURCE".equals(mutation)) input.put("source", operation.get("source"));
            if ("COPY_INPUT".equals(mutation)) {
                Map<String, Object> usedValue = rows(raw, "values").stream().filter(row -> used.equals(row.get("valueId"))).findFirst().get();
                value.put("inputs", new ArrayList<Object>((List<?>) usedValue.get("inputs")));
            }
            if ("VERSION".equals(mutation)) value.put("assignmentVersion", 7);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                assertEquals(2, graph.predicates.size(), mutation + graph.debts);
                assertEquals("UNRESOLVED", predicate(graph, "read").getInputResolution(), mutation);
                assertTrue(graph.debts.contains("BUSINESS_RESOURCE_PREDICATE_INPUT_AST_UNRESOLVED"), mutation);
            }
        }
    }

    @Test
    void forgedOperationUseCopyRootsAndVersionsCannotBorrowConditionProof() throws Exception {
        for (String mutation : Arrays.asList("ARGUMENT_REF", "COPY_INPUT", "VERSION")) {
            AuditRunContext context = context(""); Map<String, Object> facts = facts(context, ""); Map<String, Object> raw = business(facts);
            Map<String, Object> operation = rows(raw, "operations").get(0);
            String checked = (String) rows(rows(raw, "predicates").get(0), "inputs").get(0).get("valueId");
            String used = (String) ((List<?>) operation.get("argumentValueRefs")).get(0);
            Map<String, Object> value = rows(raw, "values").stream().filter(row -> used.equals(row.get("valueId"))).findFirst().get();
            if ("ARGUMENT_REF".equals(mutation)) operation.put("argumentValueRefs", Collections.singletonList(checked));
            if ("COPY_INPUT".equals(mutation)) value.put("inputs", Collections.singletonList(checked));
            if ("VERSION".equals(mutation)) value.put("assignmentVersion", 1);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                assertEquals("AST_RECHECKED_LEXICAL", predicate(graph, "read").getInputResolution());
                assertEquals("UNRESOLVED", operation(graph, "read").getArgumentBindingResolution(), mutation);
                assertTrue(graph.debts.contains("BUSINESS_RESOURCE_OPERATION_VALUE_BINDING_UNRESOLVED"), mutation);
            }
        }
    }

    @Test
    void forgedPreMutationValuesCannotCrossArgumentOrAnonymousConstructorScopeWrites() throws Exception {
        for (String variant : Arrays.asList("prefix-write", "scope-write", "constructor-scope")) {
            AuditRunContext context = context(variant); Map<String, Object> facts = facts(context, variant); Map<String, Object> raw = business(facts);
            Map<String, Object> predicate = rows(raw, "predicates").stream().filter(row -> "read".equals(row.get("methodName"))).findFirst().get();
            Map<String, Object> operation = rows(raw, "operations").stream().filter(row -> "read".equals(row.get("methodName"))).findFirst().get();
            operation.put("argumentValueRefs", Collections.singletonList(rows(predicate, "inputs").get(0).get("valueId")));
            operation.put("argumentBindingResolution", "WORKER_REPORTED_LEXICAL");
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                assertEquals("AST_RECHECKED_LEXICAL", predicate(graph, "read").getInputResolution(), variant + graph.debts);
                assertEquals("UNRESOLVED", operation(graph, "read").getArgumentBindingResolution(), variant + graph.debts);
                assertTrue(graph.debts.contains("BUSINESS_RESOURCE_OPERATION_VALUE_BINDING_UNRESOLVED"));
            }
        }
    }

    @Test
    void droppingConditionOnlyValueReferencesCannotRemoveTheirSourceObligations() throws Exception {
        AuditRunContext context = context(""); Map<String, Object> facts = facts(context, "");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = AuditFlowScopePlanner.plan(context, session, entries(), facts).stream()
                    .map(AuditPlanUnit::getScopeDefinition).filter(value -> "FLOW".equals(value.getKind())).findFirst().get();
            String input = scope.getPredicates().stream().filter(predicate -> "read".equals(predicate.getMethodName())).findFirst().get().getInputs().get(0).getValueId();
            for (Map<String, Object> observation : scope.getObservations()) if (observation.get("valueRefs") instanceof List)
                ((List<?>) observation.get("valueRefs")).remove(input);
            AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, entries(), scope, session);
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "BUSINESS_SOURCE_PREDICATE_INPUT_TARGETS_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    void oldGraphsAndSelfReportedProofGradesCannotAcquireInputSemantics() throws Exception {
        for (String mutation : Arrays.asList("V3", "INPUT_SELF_VERIFIED", "OPERATION_SELF_VERIFIED", "INPUT_LIMIT", "NULL_INPUT")) {
            AuditRunContext context = context(""); Map<String, Object> facts = facts(context, ""); Map<String, Object> raw = business(facts);
            if ("V3".equals(mutation)) { raw.put("schemaVersion", BusinessRelationFacts.CONTROL_VERSION); raw.put("adapterVersion", "java-business-relations/3"); }
            if ("INPUT_SELF_VERIFIED".equals(mutation)) rows(raw, "predicates").get(0).put("inputResolution", "AST_RECHECKED_LEXICAL");
            if ("OPERATION_SELF_VERIFIED".equals(mutation)) rows(raw, "operations").get(0).put("argumentBindingResolution", "AST_RECHECKED_LEXICAL");
            if ("INPUT_LIMIT".equals(mutation)) rows(raw, "predicates").get(0).put("inputs", Collections.nCopies(17, rows(rows(raw, "predicates").get(0), "inputs").get(0)));
            if ("NULL_INPUT".equals(mutation)) rows(raw, "predicates").get(0).put("inputs", Collections.singletonList(null));
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                if (!"OPERATION_SELF_VERIFIED".equals(mutation)) assertTrue(graph.predicates.values().stream().noneMatch(predicate -> "read".equals(predicate.getMethodName()) && "AST_RECHECKED_LEXICAL".equals(predicate.getInputResolution())), mutation);
                else assertTrue(graph.byMethod.values().stream().flatMap(Collection::stream).noneMatch(operation -> "read".equals(operation.getMethodName())), mutation);
                assertFalse(graph.debts.isEmpty(), mutation);
            }
        }
    }

    private BusinessRelationFacts.Predicate predicate(AuditBusinessRelationGraph.Result graph, String name) {
        return graph.predicates.values().stream().filter(predicate -> name.equals(predicate.getMethodName())).findFirst().get();
    }
    private BusinessRelationFacts.Operation operation(AuditBusinessRelationGraph.Result graph, String name) {
        return graph.byMethod.values().stream().flatMap(Collection::stream).filter(operation -> name.equals(operation.getMethodName())).findFirst().get();
    }
    private String root(AuditBusinessRelationGraph.Result graph, String identity) {
        BusinessRelationFacts.Value value = graph.values.get(identity);
        while ("COPY".equals(value.getKind())) value = graph.values.get(value.getInputs().get(0));
        assertEquals("PARAMETER", value.getKind()); return value.getValueId();
    }
    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) {
        AssessmentValidator.ValidationContext context = new AssessmentValidator.ValidationContext(); context.setScope(scope.unitKey());
        AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects");
        context.getRequiredClaims().add(claim); return context;
    }
    private List<EntryVariant> entries() throws Exception {
        String source;
        try (ZipFile archive = new ZipFile(fixture("").resolve("source.zip").toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry("Handler.java"))) {
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
            while ((count = input.read(buffer)) != -1) bytes.write(buffer, 0, count); source = new String(bytes.toByteArray(), StandardCharsets.UTF_8);
        }
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        for (EntryRecord entry : AnnotationRouteEntryExtractor.extract(source, "Handler.java")) { entry.setLanguage("java"); entries.add(EntryVariant.from(3L, entry)); }
        assertEquals(2, entries.size()); return entries;
    }
    private Path fixture(String variant) { return Paths.get(System.getProperty("authz.java.inputs.fixtureDir"), variant); }
    private AuditRunContext context(String variant) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L);
        context.setArtifactRef(fixture(variant).resolve("source.zip").toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(fixture(variant).resolve("source.zip"))));
        context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L); context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("model");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); return context;
    }
    private Map<String, Object> facts(AuditRunContext context, String variant) throws Exception {
        AnalysisResult produced = mapper.readValue(fixture(variant).resolve("worker-result.json").toFile(), AnalysisResult.class);
        assertEquals("java-analysis-worker-0.20.0", produced.getAnalyzerVersion());
        Map<String, Object> facts = AuditWorkerFacts.combine(produced.getCallGraph(), produced.getBusinessRelationFacts());
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true)); return facts;
    }
    @SuppressWarnings("unchecked") private Map<String, Object> business(Map<String, Object> facts) { return (Map<String, Object>) facts.get(AuditWorkerFacts.BUSINESS_FACTS); }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> facts, String key) { return (List<Map<String, Object>>) facts.get(key); }
}
