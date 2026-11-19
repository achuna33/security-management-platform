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

@EnabledIfSystemProperty(named = "authz.java.calls.fixtureDir", matches = ".+")
class AuditInterproceduralBindingsTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualCrossFileArgumentsAndReturnSourcesAreFrozenWithoutPromotingDispatch() throws Exception {
        AuditRunContext context = context(""); Map<String, Object> facts = facts(context, "");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = scope(context, facts, session);
            assertEquals(4, scope.getCallBindings().size(), scope.getDiscoveryDebts().toString()); scope.validate(3L);
            AuditCallBinding root = scope.getCallBindings().stream().filter(binding -> "read".equals(binding.getCaller().getMethodName())).findFirst().get();
            assertEquals("Gateway", root.getCallee().getDeclaredOwner()); assertEquals(2, root.getArguments().size());
            AuditCallBinding.ValueTrace actual = root.getArguments().get(0).getActual();
            assertEquals("AST_RECHECKED_LEXICAL", actual.getResolution());
            assertEquals("Long used", sourceText("", actual.getDefinitions().get(actual.getDefinitions().size() - 1)));
            assertEquals("Long key", sourceText("", root.getArguments().get(0).getParameterSource()));
            AuditCallBinding downstream = scope.getCallBindings().stream().filter(binding -> "Service".equals(binding.getCallee().getDeclaredOwner()) && "load".equals(binding.getCallee().getMethodName())).findFirst().get();
            assertTrue(downstream.getReturns().stream().anyMatch(value -> !value.getDefinitions().isEmpty()
                    && "Parameter".equals(value.getDefinitions().get(value.getDefinitions().size() - 1).getNodeKind())));
            assertTrue(scope.getCallBindings().stream().allMatch(binding -> "AST_RECHECKED_DECLARED_MAPPING".equals(binding.getResolution())
                    && "DECLARED_TARGET_CANDIDATE_NOT_RUNTIME_PROOF".equals(binding.getDispatchResolution())));
            assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_CALL_MAPPING_NOT_RUNTIME_POLICY_OR_VALUE_EQUALITY_PROOF"));
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
            restored.validate(3L); assertEquals(scope.unitKey(), restored.unitKey()); assertEquals(scope.getCallBindings(), restored.getCallBindings());
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture("").resolve("server-flow-scope-2.11.json").toFile(), restored);
        }
    }

    @Test
    void actualUnicodeCoordinatesAndEvaluationPrefixWritesKeepDifferentProofLevels() throws Exception {
        for (String variant : Arrays.asList("coordinates", "prefix-write", "field-argument")) {
            AuditRunContext context = context(variant); Map<String, Object> facts = facts(context, variant);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(context, facts, session);
                AuditCallBinding binding = scope.getCallBindings().stream().filter(value -> "read".equals(value.getCaller().getMethodName())).findFirst().get();
                assertTrue(sourceText(variant, binding.getCallSource()).startsWith("reader.load("));
                if ("coordinates".equals(variant)) assertEquals("AST_RECHECKED_LEXICAL", binding.getArguments().get(0).getActual().getResolution());
                if ("prefix-write".equals(variant)) {
                    assertEquals("AST_RECHECKED_LEXICAL", binding.getArguments().get(0).getActual().getResolution());
                    assertEquals("UNRESOLVED", binding.getArguments().get(1).getActual().getResolution());
                }
                if ("field-argument".equals(variant)) assertEquals("UNRESOLVED", binding.getArguments().get(0).getActual().getResolution());
                scope.validate(3L);
            }
        }
    }

    @Test
    void sameLineCallsAndVarargsCannotBeGuessedFromWorkerLineNumbers() throws Exception {
        for (String variant : Arrays.asList("same-line", "varargs")) {
            AuditRunContext context = context(variant); Map<String, Object> facts = facts(context, variant); Set<String> debts = new TreeSet<String>();
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                List<AuditCallBinding> bindings = new AuditInterproceduralBindings(context, facts, session).derive("entry", path(facts, "Handler", "read", "Gateway", "load"), debts);
                assertTrue(bindings.isEmpty(), variant); assertTrue(debts.stream().anyMatch(reason -> reason.contains("AMBIGUOUS") || reason.contains("ARITY")), debts.toString());
            }
        }
    }

    @Test
    void validButUnrelatedCalleeSourcesAndMalformedHopCoordinatesAreRejected() throws Exception {
        for (String mutation : Arrays.asList("DECOY", "FLOAT_LINE", "SOURCE_OFFSET", "SOURCE_HASH", "MISSING_FILE", "DUPLICATE_NODE", "ARTIFACT_UNBOUND", "PATH_LIMIT", "DISCONNECTED_PATH")) {
            AuditRunContext context = context(""); Map<String, Object> facts = facts(context, ""); List<Map<String, Object>> path = path(facts, "Handler", "read", "Gateway", "load");
            if ("DECOY".equals(mutation)) path.get(0).put("calleeRef", node(facts, "OtherGateway", "load").get("id"));
            if ("FLOAT_LINE".equals(mutation)) path.get(0).put("line", 2.5);
            if ("SOURCE_OFFSET".equals(mutation)) {
                Map<String, Object> boundary = map(node(facts, "Gateway", "load").get("sourceBoundary")); boundary.put("byteStart", ((Number) boundary.get("byteStart")).intValue() + 1);
            }
            if ("SOURCE_HASH".equals(mutation)) map(node(facts, "Gateway", "load").get("sourceBoundary")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
            if ("MISSING_FILE".equals(mutation)) node(facts, "Gateway", "load").put("file", "missing.java");
            if ("DUPLICATE_NODE".equals(mutation)) rows(facts, "nodes").add(new LinkedHashMap<String, Object>(node(facts, "Gateway", "load")));
            if ("ARTIFACT_UNBOUND".equals(mutation)) facts.remove("_snapshotSourceBinding");
            if ("PATH_LIMIT".equals(mutation)) path = Collections.nCopies(7, path.get(0));
            if ("DISCONNECTED_PATH".equals(mutation)) path = Collections.nCopies(2, path.get(0));
            Set<String> debts = new TreeSet<String>();
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                assertTrue(new AuditInterproceduralBindings(context, facts, session).derive("entry", path, debts).isEmpty(), mutation);
                assertFalse(debts.isEmpty(), mutation);
            }
        }
    }

    @Test
    void definitionAndReturnLimitsLeaveDebtWithoutDiscardingOtherMethods() throws Exception {
        for (String variant : Arrays.asList("deep-copy", "return-limit")) {
            AuditRunContext context = context(variant); Map<String, Object> facts = facts(context, variant);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(context, facts, session);
                assertTrue(scope.getCallBindings().stream().anyMatch(binding -> "write".equals(binding.getCaller().getMethodName())));
                if ("deep-copy".equals(variant)) {
                    assertTrue(scope.getDiscoveryDebts().stream().anyMatch(reason -> reason.contains("DEFINITION_DEPTH")), scope.getDiscoveryDebts().toString());
                    assertTrue(scope.getCallBindings().stream().filter(binding -> "read".equals(binding.getCaller().getMethodName()))
                            .anyMatch(binding -> "UNRESOLVED".equals(binding.getArguments().get(0).getActual().getResolution())));
                } else {
                    assertTrue(scope.getDiscoveryDebts().stream().anyMatch(reason -> reason.contains("RETURN_LIMIT")), scope.getDiscoveryDebts().toString());
                    assertTrue(scope.getCallBindings().stream().allMatch(binding -> binding.getReturns().size() <= 16));
                }
            }
        }
    }

    @Test
    void callersAndCalleesAreCompleteMethodObligationsAndMissingRefsCannotEraseThem() throws Exception {
        AuditRunContext context = context(""); Map<String, Object> facts = facts(context, "");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = scope(context, facts, session); AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, entries(""), scope, session);
            assertEquals(9, validation.getSourceRequirements().size(), validation.getSourceRequirements().toString());
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(requirement -> "RESOLVED".equals(requirement.getResolution())));
            assertEquals(2, validation.getSourceRequirements().values().stream().filter(requirement -> "Gateway.java".equals(requirement.getFile()) && requirement.getMethodName() != null && requirement.getRangeKind() == null).count());
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture("").resolve("server-source-requirements-9.json").toFile(), validation.getSourceRequirements());
            for (Map<String, Object> observation : scope.getObservations()) observation.remove("callBindingRefs");
            AssessmentValidator.ValidationContext missing = validation(scope); AuditClaimSourceRequirements.bind(missing, entries(""), scope, session);
            assertEquals(9, missing.getSourceRequirements().values().stream().filter(requirement -> "RESOLVED".equals(requirement.getResolution())).count());
            assertTrue(missing.getSourceRequirements().values().stream().anyMatch(requirement -> "CALL_MAPPING_PATH_OR_REFS_MISSING".equals(requirement.getReasonCode())));
            for (Map<String, Object> observation : scope.getObservations()) if (observation.get("callPath") instanceof List) {
                List<String> refs = new ArrayList<String>();
                for (Object hop : (List<?>) observation.get("callPath")) refs.add(AuditInterproceduralBindings.identity((String) observation.get("entryKey"), (Map<?, ?>) hop));
                refs.add("call:unrelated"); observation.put("callBindingRefs", refs);
            }
            AssessmentValidator.ValidationContext foreign = validation(scope); AuditClaimSourceRequirements.bind(foreign, entries(""), scope, session);
            assertTrue(foreign.getSourceRequirements().values().stream().anyMatch(requirement -> "CALL_MAPPING_REFS_OUTSIDE_PATH".equals(requirement.getReasonCode())));
            scope.setCallBindings(Collections.emptyList());
            AssessmentValidator.ValidationContext removed = validation(scope); AuditClaimSourceRequirements.bind(removed, entries(""), scope, session);
            assertTrue(removed.getSourceRequirements().values().stream().anyMatch(requirement -> requirement.getReasonCode() != null && requirement.getReasonCode().startsWith("CALL_MAPPING")));
        }
    }

    @Test
    void crossMethodTraceForgeryAndHistoricalScopePromotionFailValidation() throws Exception {
        AuditRunContext context = context(""); Map<String, Object> facts = facts(context, "");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = scope(context, facts, session);
            scope.setVersion("snapshot-flow-scope/2.7"); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
            scope.setVersion(AuditScopeDefinition.VERSION); AuditCallBinding binding = scope.getCallBindings().get(0);
            binding.getArguments().get(0).getActual().setDefinitions(Collections.singletonList(binding.getCallee().getSource()));
            assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
            binding.setDispatchResolution("RUNTIME_PROVEN"); assertFalse(binding.valid());
        }
    }

    @Test
    void bothReceiverAndEntityFlowVariantsRetainTheirOwnMethodMappingsAndSourceDebt() throws Exception {
        AuditRunContext context = context("shared-receiver"); Map<String, Object> facts = facts(context, "shared-receiver");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            List<AuditPlanUnit> units = AuditFlowScopePlanner.plan(context, session, entries("shared-receiver"), facts);
            List<AuditScopeDefinition> flows = new ArrayList<AuditScopeDefinition>();
            for (AuditPlanUnit unit : units) if ("FLOW".equals(unit.getScopeDefinition().getKind())) flows.add(unit.getScopeDefinition());
            assertEquals(3, flows.size());
            for (AuditScopeDefinition scope : flows) {
                scope.validate(3L); AssessmentValidator.ValidationContext validation = validation(scope);
                AuditClaimSourceRequirements.bind(validation, entries("shared-receiver"), scope, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(requirement -> "RESOLVED".equals(requirement.getResolution())), validation.getSourceRequirements().toString());
                for (Map<String, Object> observation : scope.getObservations()) if (observation.containsKey("callPath")) {
                    assertEquals(((List<?>) observation.get("callPath")).size(), ((List<?>) observation.get("callBindingRefs")).size());
                }
            }
        }
    }

    private AuditScopeDefinition scope(AuditRunContext context, Map<String, Object> facts, ProjectArchiveSession session) throws Exception {
        for (AuditPlanUnit unit : AuditFlowScopePlanner.plan(context, session, entries(variant(context)), facts)) {
            AuditScopeDefinition scope = unit.getScopeDefinition();
            if (scope.getResourceCandidate() != null && scope.getResourceCandidate().startsWith("entity-candidate:")) return scope;
        }
        throw new AssertionError("No actual entity FLOW");
    }
    private String variant(AuditRunContext context) {
        Path parent = Paths.get(context.getArtifactRef()).getParent(); Path root = Paths.get(System.getProperty("authz.java.calls.fixtureDir"));
        return root.relativize(parent).toString();
    }
    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) {
        AssessmentValidator.ValidationContext validation = new AssessmentValidator.ValidationContext(); validation.setScope(scope.unitKey());
        AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects"); validation.getRequiredClaims().add(claim); return validation;
    }
    private List<EntryVariant> entries(String variant) throws Exception {
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        try (ZipFile archive = new ZipFile(fixture(variant).resolve("source.zip").toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry("Handler.java"))) {
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
            while ((count = input.read(buffer)) != -1) bytes.write(buffer, 0, count);
            for (EntryRecord entry : AnnotationRouteEntryExtractor.extract(new String(bytes.toByteArray(), StandardCharsets.UTF_8), "Handler.java")) { entry.setLanguage("java"); entries.add(EntryVariant.from(3L, entry)); }
        }
        assertEquals(2, entries.size()); return entries;
    }
    private String sourceText(String variant, BusinessRelationFacts.Source source) throws Exception {
        try (ZipFile archive = new ZipFile(fixture(variant).resolve("source.zip").toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry(source.getFile()))) {
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
            while ((count = input.read(buffer)) != -1) bytes.write(buffer, 0, count);
            assertEquals(source.getSourceSha256(), SourceEvidenceBundle.sha256(bytes.toByteArray()));
            return new String(Arrays.copyOfRange(bytes.toByteArray(), source.getByteStart(), source.getByteEndExclusive()), StandardCharsets.UTF_8);
        }
    }
    private Path fixture(String variant) { return Paths.get(System.getProperty("authz.java.calls.fixtureDir"), variant); }
    private AuditRunContext context(String variant) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L); context.setArtifactRef(fixture(variant).resolve("source.zip").toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(context.getArtifactRef()))));
        context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L); context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("model");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); return context;
    }
    private Map<String, Object> facts(AuditRunContext context, String variant) throws Exception {
        AnalysisResult result = mapper.readValue(fixture(variant).resolve("worker-result.json").toFile(), AnalysisResult.class);
        Map<String, Object> facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true)); return facts;
    }
    private List<Map<String, Object>> path(Map<String, Object> facts, String callerOwner, String callerName, String calleeOwner, String calleeName) {
        Map<String, Object> caller = node(facts, callerOwner, callerName), callee = node(facts, calleeOwner, calleeName);
        Map<String, Object> edge = rows(facts, "edges").stream().filter(row -> Objects.equals(row.get("callerId"), caller.get("id")) && Objects.equals(row.get("calleeId"), callee.get("id"))).findFirst().get();
        Map<String, Object> hop = new TreeMap<String, Object>(); hop.put("callerRef", caller.get("id")); hop.put("calleeRef", callee.get("id")); hop.put("file", edge.get("file")); hop.put("line", edge.get("line"));
        return new ArrayList<Map<String, Object>>(Collections.singletonList(hop));
    }
    private Map<String, Object> node(Map<String, Object> facts, String owner, String name) {
        return rows(facts, "nodes").stream().filter(row -> owner.equals(row.get("className")) && name.equals(row.get("name"))).findFirst().get();
    }
    @SuppressWarnings("unchecked") private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> facts, String field) { return (List<Map<String, Object>>) facts.get(field); }
}
