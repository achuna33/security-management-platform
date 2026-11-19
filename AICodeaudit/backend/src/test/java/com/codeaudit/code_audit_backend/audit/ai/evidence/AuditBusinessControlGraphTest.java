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

@EnabledIfSystemProperty(named = "authz.java.controls.fixtureDir", matches = ".+")
class AuditBusinessControlGraphTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualWorkerControlFactsAreIndependentlyRecheckedAndReachFrozenSourceRequirements() throws Exception {
        AuditRunContext context = context(); Map<String, Object> facts = facts(context);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
            assertEquals(2, graph.predicates.size(), graph.debts.toString()); assertEquals(2, graph.controls.size(), graph.debts.toString());
            assertTrue(graph.controls.values().stream().flatMap(Collection::stream).allMatch(binding -> "AST_RECHECKED_STRUCTURAL".equals(binding.getResolution())));
            assertTrue(rows(business(facts), "controlBindings").stream().allMatch(binding -> "WORKER_REPORTED_STRUCTURAL".equals(binding.get("resolution"))));
            assertTrue(graph.debts.contains("BUSINESS_RESOURCE_PREDICATE_INPUT_POLICY_AND_EXECUTION_UNRESOLVED"));
            AuditScopeDefinition scope = scope(context, session, facts);
            assertEquals(2, scope.getPredicates().size()); assertEquals(2, scope.getControlBindings().size());
            assertEquals(2, scope.getObservations().stream().filter(row -> row.containsKey("controlRefs"))
                    .mapToInt(row -> ((List<?>) row.get("controlRefs")).size()).sum());
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
            restored.validate(context.getSnapshotId()); assertEquals(scope.unitKey(), restored.unitKey());
            assertEquals(mapper.valueToTree(scope), mapper.valueToTree(restored));
            AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, entries(), restored, session);
            assertEquals(5, validation.getSourceRequirements().size());
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
        }
    }

    @Test
    void validSourceHashesCannotAuthorizeForgedControlRelations() throws Exception {
        for (String mutation : Arrays.asList("OUTCOME", "KIND", "OPERATION", "SOURCE", "STATEMENT", "METHOD", "DUPLICATE", "SELF_VERIFIED")) {
            AuditRunContext context = context(); Map<String, Object> facts = facts(context); Map<String, Object> raw = business(facts);
            Map<String, Object> binding = rows(raw, "controlBindings").get(0);
            String identity = (String) binding.get("bindingId");
            if ("OUTCOME".equals(mutation)) binding.put("requiredOutcome", "TRUE");
            if ("KIND".equals(mutation)) binding.put("kind", "BRANCH_CONTAINMENT");
            if ("OPERATION".equals(mutation)) binding.put("operationId", rows(raw, "operations").get(1).get("operationId"));
            if ("SOURCE".equals(mutation)) binding.put("source", rows(raw, "operations").get(1).get("source"));
            if ("STATEMENT".equals(mutation)) rows(raw, "predicates").get(0).put("statementSource", rows(raw, "predicates").get(1).get("statementSource"));
            if ("METHOD".equals(mutation)) rows(raw, "predicates").get(0).put("methodRef", "method:other");
            if ("DUPLICATE".equals(mutation)) rows(raw, "controlBindings").add(new LinkedHashMap<String, Object>(binding));
            if ("SELF_VERIFIED".equals(mutation)) binding.put("resolution", "AST_RECHECKED_STRUCTURAL");
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                assertTrue(graph.controls.values().stream().flatMap(Collection::stream).noneMatch(value -> identity.equals(value.getBindingId())), mutation);
                assertTrue(graph.debts.contains("BUSINESS_RESOURCE_CONTROL_AST_UNRESOLVED"), mutation + graph.debts);
            }
        }
    }

    @Test
    void actualNonExitingBranchCannotBeRelabeledAsGuard() throws Exception {
        AuditRunContext context = context(); Map<String, Object> facts = facts(context);
        Map<String, Object> binding = rows(business(facts), "controlBindings").get(1);
        binding.put("kind", "GUARD_FALLTHROUGH"); binding.put("requiredOutcome", "FALSE");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
            assertEquals(1, graph.controls.size()); assertTrue(graph.debts.contains("BUSINESS_RESOURCE_CONTROL_AST_UNRESOLVED"));
        }
    }

    @Test
    void missingOrInvalidControlReferencesCannotLoseSourceObligations() throws Exception {
        for (String mutation : Arrays.asList("REMOVED", "EMPTY", "DANGLING", "WRONG_OPERATION", "UNVERIFIED")) {
            AuditRunContext context = context(); Map<String, Object> facts = facts(context);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(context, session, facts);
                Map<String, Object> observation = scope.getObservations().stream().filter(row -> row.get("controlRefs") instanceof List
                        && !((List<?>) row.get("controlRefs")).isEmpty()).findFirst().get();
                if ("REMOVED".equals(mutation)) observation.remove("controlRefs");
                if ("EMPTY".equals(mutation)) observation.put("controlRefs", Collections.emptyList());
                if ("DANGLING".equals(mutation)) observation.put("controlRefs", Collections.singletonList("missing"));
                if ("WRONG_OPERATION".equals(mutation)) observation.put("controlRefs", Collections.singletonList(scope.getControlBindings().get(1).getBindingId()));
                if ("UNVERIFIED".equals(mutation)) scope.getControlBindings().forEach(binding -> binding.setResolution("WORKER_REPORTED_STRUCTURAL"));
                AssessmentValidator.ValidationContext validation = validation(scope);
                AuditClaimSourceRequirements.bind(validation, entries(), scope, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> target.getReasonCode() != null
                        && target.getReasonCode().startsWith("BUSINESS_SOURCE_CONTROL_TARGETS_")), mutation);
            }
        }
    }

    @Test
    void oldVersionsAndOversizedOrMalformedCollectionsDoNotAcquireControlProof() throws Exception {
        for (String mutation : Arrays.asList("V2", "PREDICATE_LIMIT", "CONTROL_LIMIT", "NULL_ROW", "FLOAT_LINE", "DUPLICATE_PREDICATE")) {
            AuditRunContext context = context(); Map<String, Object> facts = facts(context); Map<String, Object> raw = business(facts);
            if ("V2".equals(mutation)) { raw.put("schemaVersion", BusinessRelationFacts.VALUE_VERSION); raw.put("adapterVersion", "java-business-relations/2"); }
            if ("PREDICATE_LIMIT".equals(mutation)) raw.put("predicates", Collections.nCopies(4097, rows(raw, "predicates").get(0)));
            if ("CONTROL_LIMIT".equals(mutation)) raw.put("controlBindings", Collections.nCopies(10001, rows(raw, "controlBindings").get(0)));
            if ("NULL_ROW".equals(mutation)) raw.put("predicates", Arrays.asList(null, null));
            if ("FLOAT_LINE".equals(mutation)) rows(raw, "predicates").get(0).put("methodLine", 2.5);
            if ("DUPLICATE_PREDICATE".equals(mutation)) rows(raw, "predicates").add(new LinkedHashMap<String, Object>(rows(raw, "predicates").get(0)));
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                assertTrue(graph.controls.size() < 2, mutation); assertFalse(graph.debts.isEmpty(), mutation);
            }
        }
    }

    @Test
    void repeatedSourceClaimsConsumeSharedRecheckBudget() throws Exception {
        AuditRunContext context = context(); Map<String, Object> facts = facts(context); Map<String, Object> raw = business(facts);
        Map<String, Object> original = rows(raw, "predicates").get(0);
        List<Map<String, Object>> expanded = new ArrayList<Map<String, Object>>();
        for (int index = 0; index < 4096; index++) {
            Map<String, Object> predicate = new LinkedHashMap<String, Object>(original);
            predicate.put("predicateId", "repeated:" + index); expanded.add(predicate);
        }
        raw.put("predicates", expanded);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
            assertTrue(graph.predicates.size() < 4096);
            assertTrue(graph.debts.contains("BUSINESS_RESOURCE_CONTROL_RECHECK_LIMIT"), graph.debts.toString());
            assertTrue(graph.controls.isEmpty());
        }
    }

    @Test
    void independentlyRechecksUnicodeCrLfTabsAnnotationsAndSameLineMethods() throws Exception {
        AuditRunContext context = context("coordinates"); Map<String, Object> facts = facts(context, "coordinates");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
            assertEquals(2, graph.predicates.size(), graph.debts.toString()); assertEquals(2, graph.controls.size(), graph.debts.toString());
            assertEquals(2, graph.predicates.values().stream().map(BusinessRelationFacts.Predicate::getMethodRef).distinct().count());
            assertTrue(graph.predicates.values().stream().allMatch(predicate -> predicate.getMethodLine() == 2));
        }
    }

    @Test
    void truncatedMethodsAndOversizedAstRemainUnresolvedWithoutHidingOtherMethods() throws Exception {
        for (String variant : Arrays.asList("long-method", "many-conditions")) {
            AuditRunContext context = context(variant); Map<String, Object> facts = facts(context, variant);
            assertEquals(2, rows(business(facts), "controlBindings").size());
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
                assertEquals(2, graph.byMethod.size(), graph.debts.toString());
                assertEquals(1, graph.predicates.size(), graph.debts.toString()); assertEquals(1, graph.controls.size(), graph.debts.toString());
                assertTrue(graph.predicates.values().stream().allMatch(predicate -> "write".equals(predicate.getMethodName())));
                assertTrue(graph.debts.contains("long-method".equals(variant) ? "BUSINESS_RESOURCE_CONTROL_METHOD_INCOMPLETE"
                        : "BUSINESS_RESOURCE_CONTROL_AST_PARSE_LIMIT"), graph.debts.toString());
            }
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void exactValidNonExitAstAndHashesStillCannotProveGuardFallthrough() throws Exception {
        AuditRunContext context = context("non-exit"); Map<String, Object> facts = facts(context, "non-exit");
        Map<String, Object> positive = business(facts(context()));
        Map<String, Object> predicate = mapper.convertValue(rows(positive, "predicates").get(0), Map.class);
        Map<String, Object> binding = mapper.convertValue(rows(positive, "controlBindings").get(0), Map.class);
        Map<String, Object> operation = rows(business(facts), "operations").stream().filter(row -> "read".equals(row.get("methodName"))).findFirst().get();
        String hash = (String) ((Map<?, ?>) operation.get("source")).get("sourceSha256");
        for (String field : Arrays.asList("source", "statementSource")) ((Map<String, Object>) predicate.get(field)).put("sourceSha256", hash);
        Map<String, Object> statement = (Map<String, Object>) predicate.get("statementSource");
        statement.put("byteEndExclusive", ((Number) statement.get("byteEndExclusive")).intValue() - 4);
        statement.put("endColumnExclusive", ((Number) statement.get("endColumnExclusive")).intValue() - 4);
        binding.put("operationId", operation.get("operationId")); binding.put("source", operation.get("source"));
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            SourceEvidenceBundle method = session.readEntryMethod("Handler.java", "read", ((Number) operation.get("methodLine")).intValue(), 24000);
            predicate.put("methodRef", "method:" + SourceEvidenceBundle.sha256((hash + "\0Handler.java\0read\0"
                    + method.getResolvedMethodRange().getStartLine() + "\0" + method.getResolvedMethodRange().getStartColumn()).getBytes(StandardCharsets.UTF_8)));
            rows(business(facts), "predicates").add(predicate); rows(business(facts), "controlBindings").add(binding);
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
            assertEquals(2, graph.predicates.size(), graph.debts.toString());
            assertTrue(graph.predicates.containsKey(predicate.get("predicateId")));
            assertEquals(1, graph.controls.size(), graph.debts.toString());
            assertTrue(graph.debts.contains("BUSINESS_RESOURCE_CONTROL_AST_UNRESOLVED"));
            assertFalse(graph.debts.contains("BUSINESS_RESOURCE_PREDICATE_AST_UNRESOLVED"));
        }
    }

    private AuditScopeDefinition scope(AuditRunContext context, ProjectArchiveSession session, Map<String, Object> facts) throws Exception {
        return AuditFlowScopePlanner.plan(context, session, entries(), facts).stream().map(AuditPlanUnit::getScopeDefinition)
                .filter(value -> "FLOW".equals(value.getKind())).findFirst().get();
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
    private Path fixture() { return Paths.get(System.getProperty("authz.java.controls.fixtureDir")); }
    private AuditRunContext context() throws Exception {
        return context("");
    }
    private AuditRunContext context(String variant) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L);
        context.setArtifactRef(fixture().resolve(variant).resolve("source.zip").toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(fixture().resolve(variant).resolve("source.zip"))));
        context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L); context.setInventoryVersion("inventory/2");
        context.setExtractorVersion("extractor/2"); context.setFactsDigest("facts"); context.setPolicyDigest("policy");
        context.setConfigDigest("config"); context.setModelFingerprint("model"); context.setPromptDigest("prompt");
        context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); return context;
    }
    private Map<String, Object> facts(AuditRunContext context) throws Exception {
        return facts(context, "");
    }
    private Map<String, Object> facts(AuditRunContext context, String variant) throws Exception {
        AnalysisResult produced = mapper.readValue(fixture().resolve(variant).resolve("worker-result.json").toFile(), AnalysisResult.class);
        assertEquals("java-analysis-worker-0.19.0", produced.getAnalyzerVersion());
        Map<String, Object> facts = AuditWorkerFacts.combine(produced.getCallGraph(), produced.getBusinessRelationFacts());
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true)); return facts;
    }
    @SuppressWarnings("unchecked") private Map<String, Object> business(Map<String, Object> facts) { return (Map<String, Object>) facts.get(AuditWorkerFacts.BUSINESS_FACTS); }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> facts, String key) { return (List<Map<String, Object>>) facts.get(key); }
}
