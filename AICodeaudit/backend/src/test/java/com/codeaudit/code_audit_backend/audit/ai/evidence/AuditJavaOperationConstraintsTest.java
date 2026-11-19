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

class AuditJavaOperationConstraintsTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void integerOperatorInversionAndOrientationHoldAcrossExtremeValues() {
        long[] operands = {Long.MIN_VALUE, -1, 0, 1, Character.MAX_VALUE, Integer.MAX_VALUE, Long.MAX_VALUE};
        for (String operator : Arrays.asList("EQUALS", "NOT_EQUALS", "LESS", "LESS_EQUALS", "GREATER", "GREATER_EQUALS")) {
            for (long left : operands) for (long right : operands) {
                assertEquals(!compare(operator, left, right), compare(AuditJavaOperationConstraints.invert(operator), left, right));
                assertEquals(compare(operator, left, right), compare(AuditJavaOperationConstraints.reverse(operator), right, left));
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.java.constraints.fixtureDir", matches = ".+")
    void actualSourceTypesAndVersionsSurviveFreezeAndIndependentReplay() throws Exception {
        Set<String> strong = new HashSet<String>(Arrays.asList("direct", "right", "and", "not", "boolean", "promoted", "unicode", "byte", "short", "int"));
        for (String variant : Arrays.asList("direct", "different", "right", "or", "and", "not", "copy", "reassigned",
                "boxed", "string", "floating", "array", "boolean", "promoted", "varargs", "unicode", "byte", "short", "int", "float")) {
            Path directory = fixture(variant); AuditRunContext context = context(directory);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(directory, context, session);
                assertTrue(AuditFlowScopePlanner.executableDiscovery(scope), variant);
                assertNotNull(observation(scope).get("operationConstraints"), variant + scope.getDiscoveryDebts());
                Map<String, Object> relation = constraint(scope);
                assertEquals(AuditJavaOperationConstraints.VERSION, relation.get("schemaVersion"));
                assertEquals("NOT_EVALUATED", relation.get("reachability"));
                assertEquals("UNRESOLVED", relation.get("policyAndPrincipalTrust"));
                assertEquals("UNRESOLVED", relation.get("resourceKeyAndRuntimeDispatch"));
                Map<String, Object> comparison = first(relation.get("comparisons"));
                Map<String, Object> link = first(comparison.get("argumentLinks"));
                assertEquals(strong.contains(variant), "CALL_ARGUMENT_EXPRESSION_PRIMITIVE_RELATION_ON_SELECTED_STRUCTURAL_PATH".equals(link.get("constraint")), variant + relation);
                if ("right".equals(variant) || "promoted".equals(variant)) assertEquals("LESS_EQUALS", link.get("effectiveOperator"));
                if ("or".equals(variant)) assertEquals("NOT_REQUIRED_BY_BOOLEAN_STRUCTURE", comparison.get("necessaryOutcome"));
                if ("copy".equals(variant)) assertEquals("SAME_ORIGIN_DIFFERENT_DEFINITION_NOT_VALUE_EQUALITY_PROOF", link.get("leftRelationship"));
                if ("different".equals(variant) || "reassigned".equals(variant)) assertEquals("DIFFERENT_ORIGIN_NOT_VALUE_INEQUALITY_PROOF", link.get("leftRelationship"));
                List<SourceEvidenceRequirement> targets = new AuditBusinessSourceRequirements(session, scope).resolve(observation(scope));
                assertTrue(targets.stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant + mapper.writeValueAsString(targets));
                mapper.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("server-scope.json").toFile(), scope);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.java.constraints.fixtureDir", matches = ".+")
    void unsupportedBranchAndNarrowingBindingsRetainExplicitDebtInsteadOfInventingConstraints() throws Exception {
        for (String variant : Arrays.asList("branch", "branch-block", "narrowing")) {
            Path directory = fixture(variant); AuditRunContext context = context(directory);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditScopeDefinition scope = scope(directory, context, session);
                assertFalse(observation(scope).containsKey("operationConstraints"), variant);
                assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_OPERATION_CONSTRAINTS_UNRESOLVED"), variant + scope.getDiscoveryDebts());
                assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_OPERATION_VALUE_BINDING_UNRESOLVED"), variant + scope.getDiscoveryDebts());
                mapper.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("server-scope.json").toFile(), scope);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.java.constraints.fixtureDir", matches = ".+")
    void frozenConsequenceTypeOrientationIdentityAndUnknownFieldsCannotBeForged() throws Exception {
        Path directory = fixture("direct"); AuditRunContext context = context(directory);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition original = scope(directory, context, session);
            for (String mutation : Arrays.asList("schema", "type", "operator", "argument", "counterpart", "outcome", "trust", "unknown", "null", "duplicate", "call-use")) {
                AuditScopeDefinition changed = restore(original); Map<String, Object> relation = constraint(changed);
                Map<String, Object> comparison = first(relation.get("comparisons")); Map<String, Object> link = first(comparison.get("argumentLinks"));
                switch (mutation) {
                    case "schema": relation.put("schemaVersion", "java-operation-constraints/999"); break;
                    case "type": first(relation.get("valueFacts")).put("semanticType", "TRUSTED_PRINCIPAL"); break;
                    case "operator": link.put("effectiveOperator", "NOT_EQUALS"); break;
                    case "argument": link.put("valueRef", "another-definition"); break;
                    case "counterpart": link.put("counterpartValueRef", "another-definition"); break;
                    case "outcome": comparison.put("necessaryOutcome", "TRUE"); break;
                    case "trust": relation.put("policyAndPrincipalTrust", "RESOLVED"); break;
                    case "unknown": relation.put("authorizationEstablished", true); break;
                    case "null": observation(changed).put("operationConstraints", Arrays.asList((Object) null)); break;
                    case "duplicate": observation(changed).put("operationConstraints", Arrays.asList(relation, relation)); break;
                    case "call-use": map(observation(changed).get("operation")).put("argumentValueRefs", Arrays.asList(link.get("counterpartValueRef"))); break;
                    default: fail(mutation);
                }
                List<SourceEvidenceRequirement> targets = new AuditBusinessSourceRequirements(session, changed).resolve(observation(changed));
                assertTrue(targets.stream().anyMatch(target -> !"RESOLVED".equals(target.getResolution())), mutation + targets);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.java.constraints.fixtureDir", matches = ".+")
    void replayRejectsMissingCoordinatesNullReferencesAndExhaustedReadBudget() throws Exception {
        Path directory = fixture("direct"); AuditRunContext context = context(directory);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = scope(directory, context, session);
            BusinessRelationFacts.Operation operation = mapper.convertValue(observation(scope).get("operation"), BusinessRelationFacts.Operation.class);
            BusinessRelationFacts.Predicate predicate = scope.getPredicates().get(0);
            BusinessRelationFacts.ControlBinding binding = scope.getControlBindings().get(0);
            Map<String, BusinessRelationFacts.Value> values = new HashMap<String, BusinessRelationFacts.Value>();
            for (BusinessRelationFacts.Value value : scope.getValues()) values.put(value.getValueId(), value);
            assertNotNull(AuditBusinessControlGraph.recheckOperationConstraint(predicate, binding, operation, values, session, new long[]{64L * 1024 * 1024}));
            assertNull(AuditBusinessControlGraph.recheckOperationConstraint(predicate, binding, operation, values, session, new long[]{0}));
            operation.setArgumentValueRefs(Arrays.asList((String) null));
            assertNull(AuditBusinessControlGraph.recheckOperationConstraint(predicate, binding, operation, values, session, new long[]{64L * 1024 * 1024}));
            operation = mapper.convertValue(observation(scope).get("operation"), BusinessRelationFacts.Operation.class);
            BusinessRelationFacts.Value argument = values.get(operation.getArgumentValueRefs().get(0));
            List<String> inputs = argument.getInputs(); argument.setInputs(Arrays.asList((String) null));
            assertNull(AuditBusinessControlGraph.recheckOperationConstraint(predicate, binding, operation, values, session, new long[]{64L * 1024 * 1024}));
            argument.setInputs(inputs);
            String methodRef = predicate.getMethodRef(); predicate.setMethodRef(null);
            assertNull(AuditBusinessControlGraph.recheckOperationConstraint(predicate, binding, operation, values, session, new long[]{64L * 1024 * 1024}));
            predicate.setMethodRef(methodRef);
            String kind = binding.getKind(); binding.setKind("UNRECOGNIZED_GUARD");
            assertNull(AuditBusinessControlGraph.recheckOperationConstraint(predicate, binding, operation, values, session, new long[]{64L * 1024 * 1024}));
            binding.setKind(kind);
            predicate.getSource().setColumn(null);
            assertNull(AuditBusinessControlGraph.recheckOperationConstraint(predicate, binding, operation, values, session, new long[]{64L * 1024 * 1024}));
        }
    }

    private boolean compare(String operator, long left, long right) {
        switch (operator) {
            case "EQUALS": return left == right;
            case "NOT_EQUALS": return left != right;
            case "LESS": return left < right;
            case "LESS_EQUALS": return left <= right;
            case "GREATER": return left > right;
            case "GREATER_EQUALS": return left >= right;
            default: throw new IllegalArgumentException(operator);
        }
    }

    private AuditScopeDefinition scope(Path directory, AuditRunContext context, ProjectArchiveSession session) throws Exception {
        AnalysisResult result = mapper.readValue(directory.resolve("worker-result.json").toFile(), AnalysisResult.class);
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
        return restore(AuditFlowScopePlanner.plan(context, session, entries, facts).stream().map(AuditPlanUnit::getScopeDefinition)
                .filter(candidate -> candidate.getResourceCandidate() != null && candidate.getResourceCandidate().startsWith("entity-candidate:")).findFirst().get());
    }

    private AuditScopeDefinition restore(AuditScopeDefinition scope) throws Exception {
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        restored.validate(3L); assertEquals(scope.unitKey(), restored.unitKey()); return restored;
    }

    private Map<String, Object> observation(AuditScopeDefinition scope) {
        return scope.getObservations().stream().filter(row -> row.containsKey("operation")).findFirst().get();
    }

    private Map<String, Object> constraint(AuditScopeDefinition scope) { return first(observation(scope).get("operationConstraints")); }
    @SuppressWarnings("unchecked")
    private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    @SuppressWarnings("unchecked")
    private Map<String, Object> first(Object rows) { assertNotNull(rows); return (Map<String, Object>) ((List<?>) rows).get(0); }
    private Path fixture(String variant) { return Paths.get(System.getProperty("authz.java.constraints.fixtureDir"), variant); }

    private AuditRunContext context(Path directory) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L);
        context.setArtifactRef(directory.resolve("source.zip").toString()); context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(directory.resolve("source.zip"))));
        context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L); context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("model");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); return context;
    }
}
