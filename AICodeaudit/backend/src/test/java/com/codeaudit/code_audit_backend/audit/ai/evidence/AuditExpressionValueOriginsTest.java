package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.expr.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.ZipFile;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.java.expressions.fixtureDir", matches = ".+")
class AuditExpressionValueOriginsTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualUseRetainsOrderedExpressionAndBranchInputsAcrossCallsWithoutEvaluation() throws Exception {
        inspect("", (scope, session, entries) -> {
            Map<String, Object> read = read(scope);
            assertEquals(AuditScopeDefinition.VERSION, scope.getVersion());
            assertEquals("UNRESOLVED", mapper.convertValue(read.get("operation"), BusinessRelationFacts.Operation.class).getArgumentBindingResolution());
            assertEquals(new HashSet<String>(Arrays.asList("Long used", "Long checked", "null", "1L")), roots(scope, (String) ((List<?>) read.get("operationOriginRefs")).get(0), ""));
            assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "BINARY_PLUS".equals(origin.getExpressionOperator())));
            assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "CONDITIONAL".equals(origin.getExpressionOperator())));
            verifyExpressions(scope, "");
            scope.validate(3L);
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
            restored.validate(3L); assertEquals(scope.unitKey(), restored.unitKey());
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture("").resolve("server-flow-scope-2.11.json").toFile(), restored);
        });
    }

    @Test
    void everyJavaBinaryOperatorKeepsItsIdentityAndInputsRatherThanClaimingEqualValues() throws Exception {
        for (BinaryExpr.Operator operator : BinaryExpr.Operator.values()) {
            String variant = "operator-" + operator.name().toLowerCase(Locale.ROOT);
            inspect(variant, (scope, session, entries) -> {
                assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> ("BINARY_" + operator.name()).equals(origin.getExpressionOperator())), variant);
                verifyExpressions(scope, variant); scope.validate(3L);
                assertTrue(scope.getDiscoveryDebts().stream().anyMatch(reason -> reason.contains("JAVA_EXPRESSION_VALUE_TYPE_EXCEPTION_AND_BRANCH_UNRESOLVED")));
            });
        }
    }

    @Test
    void conditionalShortCircuitCastUnaryCopyAndUnicodePreserveSourceRoles() throws Exception {
        for (String variant : Arrays.asList("cast", "unary", "unary-plus", "unary-not", "short-and", "short-or", "branch-call", "local-copy", "coordinates")) {
            inspect(variant, (scope, session, entries) -> {
                verifyExpressions(scope, variant); scope.validate(3L);
                assertFalse(scope.getValueOrigins().stream().anyMatch(origin -> "UNRESOLVED".equals(origin.getKind())), variant);
                if ("cast".equals(variant)) assertEquals("long", scope.getValueOrigins().stream().filter(origin -> "CAST".equals(origin.getExpressionOperator())).findFirst().get().getDeclaredType());
                if (variant.startsWith("short-")) assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> origin.getInputs().stream().anyMatch(input -> "RIGHT_IF_REQUIRED".equals(input.getKind()))));
                if ("unary".equals(variant)) {
                    assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "UNARY_MINUS".equals(origin.getExpressionOperator())));
                    assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "UNARY_BITWISE_COMPLEMENT".equals(origin.getExpressionOperator())));
                }
                if ("unary-plus".equals(variant)) assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "UNARY_PLUS".equals(origin.getExpressionOperator())));
                if ("unary-not".equals(variant)) assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "UNARY_LOGICAL_COMPLEMENT".equals(origin.getExpressionOperator())));
            });
        }
    }

    @Test
    void assignmentsAndIncrementsCannotRecoverStaleDefinitionsAndUnknownLeavesStayUnknown() throws Exception {
        for (String variant : Arrays.asList("condition-write", "binary-write", "increment", "field", "unknown-call")) {
            inspect(variant, (scope, session, entries) -> {
                assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "UNRESOLVED".equals(origin.getKind())), variant);
                Set<String> actual = roots(scope, (String) ((List<?>) read(scope).get("operationOriginRefs")).get(0), variant);
                if (Arrays.asList("condition-write", "binary-write", "increment", "unknown-call").contains(variant)) assertFalse(actual.contains("Long used"), variant + actual);
                if ("increment".equals(variant)) assertTrue(actual.isEmpty(), actual.toString());
                if ("binary-write".equals(variant)) assertEquals(Collections.singleton("Long checked"), actual);
                if ("condition-write".equals(variant)) assertEquals(new HashSet<String>(Arrays.asList("Long checked", "null")), actual);
                verifyExpressions(scope, variant); scope.validate(3L);
            });
        }
    }

    @Test
    void forgedOperatorsRolesOrderMethodAndCrossCallInputsCannotValidate() throws Exception {
        inspect("", (baseline, session, entries) -> {
            for (String mutation : Arrays.asList("OPERATOR", "ROLE", "ORDER", "BINDING", "ARGUMENT", "SELF", "WRONG_METHOD", "DUPLICATE_INPUT", "CAST_TYPE", "HISTORICAL", "NON_EXPRESSION_FIELDS")) {
                AuditScopeDefinition scope = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                AuditValueOrigin expression = scope.getValueOrigins().stream().filter(origin -> "BINARY_PLUS".equals(origin.getExpressionOperator())).findFirst().get();
                if ("OPERATOR".equals(mutation)) expression.setExpressionOperator("BINARY_PROVEN_EQUAL");
                if ("ROLE".equals(mutation)) expression.getInputs().get(1).setKind("WHEN_TRUE");
                if ("ORDER".equals(mutation)) Collections.reverse(expression.getInputs());
                if ("BINDING".equals(mutation)) expression.getInputs().get(0).setBindingId(scope.getCallBindings().get(0).getBindingId());
                if ("ARGUMENT".equals(mutation)) expression.getInputs().get(0).setArgumentIndex(0);
                if ("SELF".equals(mutation)) expression.getInputs().get(0).setOriginId(expression.getOriginId());
                if ("WRONG_METHOD".equals(mutation)) expression.getInputs().get(0).setOriginId(scope.getValueOrigins().get(0).getOriginId());
                if ("DUPLICATE_INPUT".equals(mutation)) expression.getInputs().set(1, expression.getInputs().get(0));
                if ("CAST_TYPE".equals(mutation)) expression.setDeclaredType("long");
                if ("HISTORICAL".equals(mutation)) scope.setVersion("snapshot-flow-scope/2.9");
                if ("NON_EXPRESSION_FIELDS".equals(mutation)) scope.getValueOrigins().stream().filter(origin -> "LOCAL_ROOT".equals(origin.getKind())).findFirst().get().setExpressionOperator("CAST");
                assertThrows(IllegalArgumentException.class, () -> scope.validate(3L), mutation);
            }
        });
    }

    @Test
    void expressionDepthRemainsAnExplicitDebtInsteadOfCompletingTheSourceGraph() throws Exception {
        inspect("deep-expression", (scope, session, entries) -> {
            assertTrue(scope.getValueOrigins().stream().anyMatch(origin -> "UNRESOLVED".equals(origin.getKind())));
            assertTrue(scope.getDiscoveryDebts().stream().anyMatch(reason -> reason.contains("TRAVERSAL_LIMIT")));
            assertTrue(scope.getValueOrigins().size() <= 512); scope.validate(3L);
        });
    }

    @Test
    void expressionInputsReachCompleteSourceObligationsAndMissingChildrenCannotEraseHelpers() throws Exception {
        inspect("", (scope, session, entries) -> {
            AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, entries, scope, session);
            assertEquals(11, validation.getSourceRequirements().size());
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture("").resolve("server-source-requirements-9.json").toFile(), validation.getSourceRequirements());
            AuditValueOrigin expression = scope.getValueOrigins().stream().filter(origin -> "EXPRESSION".equals(origin.getKind())).findFirst().get();
            String child = expression.getInputs().get(0).getOriginId(); scope.getValueOrigins().removeIf(origin -> child.equals(origin.getOriginId()));
            assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
            AssessmentValidator.ValidationContext missing = validation(scope); AuditClaimSourceRequirements.bind(missing, entries, scope, session);
            assertEquals(11, missing.getSourceRequirements().values().stream().filter(target -> "RESOLVED".equals(target.getResolution())).count());
            assertTrue(missing.getSourceRequirements().values().stream().anyMatch(target -> "VALUE_ORIGIN_GRAPH_INVALID".equals(target.getReasonCode())));
        });
    }

    private void verifyExpressions(AuditScopeDefinition scope, String variant) throws Exception {
        Map<String, AuditValueOrigin> origins = new HashMap<String, AuditValueOrigin>();
        for (AuditValueOrigin origin : scope.getValueOrigins()) origins.put(origin.getOriginId(), origin);
        for (AuditValueOrigin origin : scope.getValueOrigins()) {
            assertFalse(text(variant, origin.getSource()).isEmpty());
            if (!"EXPRESSION".equals(origin.getKind())) continue;
            assertEquals("JAVA_EXPRESSION_NOT_EVALUATED", origin.getReasonCode());
            Expression parsed = StaticJavaParser.parseExpression(text(variant, origin.getDefinitions().get(origin.getDefinitions().size() - 1)));
            List<Expression> expected = new ArrayList<Expression>(); List<String> roles = new ArrayList<String>();
            if (parsed.isBinaryExpr()) {
                BinaryExpr binary = parsed.asBinaryExpr(); assertEquals("BINARY_" + binary.getOperator().name(), origin.getExpressionOperator());
                expected.add(binary.getLeft()); expected.add(binary.getRight()); roles.add("LEFT_OPERAND");
                roles.add(Arrays.asList(BinaryExpr.Operator.AND, BinaryExpr.Operator.OR).contains(binary.getOperator()) ? "RIGHT_IF_REQUIRED" : "RIGHT_OPERAND");
            } else if (parsed.isConditionalExpr()) {
                assertEquals("CONDITIONAL", origin.getExpressionOperator()); expected.add(parsed.asConditionalExpr().getCondition());
                expected.add(parsed.asConditionalExpr().getThenExpr()); expected.add(parsed.asConditionalExpr().getElseExpr()); roles.addAll(Arrays.asList("CONDITION", "WHEN_TRUE", "WHEN_FALSE"));
            } else if (parsed.isCastExpr()) {
                assertEquals("CAST", origin.getExpressionOperator()); assertEquals(parsed.asCastExpr().getType().asString(), origin.getDeclaredType()); expected.add(parsed.asCastExpr().getExpression()); roles.add("OPERAND");
            } else {
                assertTrue(parsed.isUnaryExpr()); assertEquals("UNARY_" + parsed.asUnaryExpr().getOperator().name(), origin.getExpressionOperator()); expected.add(parsed.asUnaryExpr().getExpression()); roles.add("OPERAND");
            }
            assertEquals(expected.size(), origin.getInputs().size());
            for (int index = 0; index < expected.size(); index++) {
                AuditValueOrigin.Input input = origin.getInputs().get(index); assertEquals(roles.get(index), input.getKind());
                assertEquals(expected.get(index).toString(), StaticJavaParser.parseExpression(text(variant, origins.get(input.getOriginId()).getSource())).toString());
            }
        }
    }

    private Set<String> roots(AuditScopeDefinition scope, String identity, String variant) throws Exception {
        Map<String, AuditValueOrigin> origins = new HashMap<String, AuditValueOrigin>(); for (AuditValueOrigin origin : scope.getValueOrigins()) origins.put(origin.getOriginId(), origin);
        Set<String> result = new HashSet<String>(); Deque<String> pending = new ArrayDeque<String>(); Set<String> visited = new HashSet<String>(); pending.push(identity);
        while (!pending.isEmpty()) {
            AuditValueOrigin origin = origins.get(pending.pop()); assertNotNull(origin); if (!visited.add(origin.getOriginId())) continue;
            if ("LOCAL_ROOT".equals(origin.getKind())) result.add(text(variant, origin.getDefinitions().get(origin.getDefinitions().size() - 1)));
            for (AuditValueOrigin.Input input : origin.getInputs()) pending.push(input.getOriginId());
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
        assertEquals(2, entries.size());
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition scope = AuditFlowScopePlanner.plan(context, session, entries, facts).stream().map(AuditPlanUnit::getScopeDefinition)
                    .filter(value -> value.getResourceCandidate() != null && value.getResourceCandidate().startsWith("entity-candidate:")).findFirst().get();
            check.run(scope, session, entries);
        }
    }

    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) {
        AssessmentValidator.ValidationContext context = new AssessmentValidator.ValidationContext(); context.setScope(scope.unitKey());
        AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects"); context.getRequiredClaims().add(claim); return context;
    }
    private Map<String, Object> read(AuditScopeDefinition scope) { return scope.getObservations().stream().filter(row -> "load".equals(row.get("methodName")) && row.containsKey("operationOriginRefs")).findFirst().get(); }
    private Path fixture(String variant) { return Paths.get(System.getProperty("authz.java.expressions.fixtureDir"), variant); }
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
