package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import static org.junit.jupiter.api.Assertions.*;

class AuditAuthorizationSemanticVerifierTest {
    private static final String ENTRY = "entry-1";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String PYTHON_PROVIDER = "def authenticated():\n    pass\n";
    private static final String JAVA_PROVIDER = "final class SecurityConfig {}\n";
    private static final String CORE_PROVIDER = PYTHON_PROVIDER + "def get_session():\n    pass\n";
    @TempDir Path temporary;
    private int sequence;

    @Test
    void pythonOwnerAndTenantVulnerableFixedPairProducesServerResults() throws Exception {
        Fixture vulnerable = fixture(python("    repository.delete(order)\n"), "python", "repository.delete(order)");
        Fixture fixed = fixture(python("    if order.owner_id != principal.id or order.tenant_id != principal.tenant_id:\n"
                + "        raise PermissionError()\n    repository.delete(order)\n"), "python", "repository.delete(order)");
        AuditAuthorizationAnalysis open = vulnerable.analysis();
        AuditAuthorizationAnalysis guarded = fixed.analysis();
        for (AuditUnitAssessment.Dimension dimension : Arrays.asList(AuditUnitAssessment.Dimension.OBJECT, AuditUnitAssessment.Dimension.TENANT)) {
            assertEquals("VIOLATED", open.verifiedResult(dimension));
            assertEquals("SATISFIED", guarded.verifiedResult(dimension));
        }
        assertEquals("SATISFIED", guarded.verifiedResult(AuditUnitAssessment.Dimension.ACTION));
        assertEquals("UNKNOWN", guarded.verifiedResult(AuditUnitAssessment.Dimension.FIELD));
        assertEquals("UNKNOWN", guarded.verifiedResult(AuditUnitAssessment.Dimension.STATE));
        assertEquals("SUPPORTED", guarded.getControlEffectCandidates().stream()
                .filter(relation -> "CONTROL_EFFECT_ON_OPERATION".equals(relation.getKind())).findFirst().get().getRelation());
        assertTrue(guarded.getIdentityBindings().get(0).getConditionRefs()
                .contains("credential-validation:EXTERNALLY_ATTESTED_NOT_IMPLEMENTATION_VERIFIED"));
    }

    @Test
    void realPythonWorkerFactsToScopeToCoreVerifierDistinguishSelectUpdateDeletePairs() throws Exception {
        for (String action : Arrays.asList("READ", "UPDATE", "DELETE")) {
            String root = "READ".equals(action) ? "select" : "UPDATE".equals(action) ? "update" : "delete";
            String suffix = "UPDATE".equals(action) ? ".values(note='updated')" : "";
            Fixture vulnerable = coreFixture("    return session.execute(" + root + "(orders).where(orders.c.id == order_id)" + suffix + ")\n", action);
            Fixture fixed = coreFixture("    owner = principal.id\n    query = " + root + "(orders).where(and_(orders.c.id == order_id, "
                    + "orders.c.owner_id == owner, orders.c.tenant_id == principal.tenant_id))" + suffix
                    + "\n    return session.execute(query)\n", action);
            AuditAuthorizationAnalysis open = vulnerable.analysis();
            AuditAuthorizationAnalysis guarded = fixed.analysis();
            assertEquals("VIOLATED", open.verifiedResult(AuditUnitAssessment.Dimension.OBJECT), action);
            assertEquals("VIOLATED", open.verifiedResult(AuditUnitAssessment.Dimension.TENANT), action);
            assertEquals("SATISFIED", guarded.verifiedResult(AuditUnitAssessment.Dimension.OBJECT), action);
            assertEquals("SATISFIED", guarded.verifiedResult(AuditUnitAssessment.Dimension.TENANT), action);
            assertEquals("SATISFIED", guarded.verifiedResult(AuditUnitAssessment.Dimension.ACTION), action);
            assertTrue(guarded.getSupportDomain().contains("sqlalchemy-core"));
            assertEquals("SATISFIED", guarded.verifiedResult(AuditUnitAssessment.Dimension.IDENTITY));
            assertEquals("UNKNOWN", guarded.verifiedResult(AuditUnitAssessment.Dimension.FIELD));
            assertEquals("UNKNOWN", guarded.verifiedResult(AuditUnitAssessment.Dimension.STATE));
            Map<String, Object> facts = fixed.facts();
            List<Map<String, Object>> bindings = (List<Map<String, Object>>) facts.get("sourceBindings");
            for (String role : Arrays.asList("route", "handler", "table", "query", "execution")) {
                assertTrue(bindings.stream().anyMatch(binding -> role.equals(binding.get("role"))), role);
            }
        }
    }

    @Test
    void observedPredicateRequiresTheCurrentGapOperationAndFinalInputReceipt() throws Exception {
        Fixture fixture = coreFixture("    return session.execute(select(orders).where(orders.c.id == order_id, predicate(principal)))\n"
                + "\ndef predicate(user):\n    return orders.c.owner_id == user.id\n", "READ");
        AuditAuthorizationAnalysis initial = fixture.analysis();
        AssessmentValidator.ValidationContext context = new AssessmentValidator.ValidationContext();
        AuditRunContext run = org.mockito.Mockito.mock(AuditRunContext.class);
        org.mockito.Mockito.when(run.fingerprint()).thenReturn("run");
        org.mockito.Mockito.when(run.getArtifactRef()).thenReturn("archive");
        context.setRunContext(run);
        context.setScope(fixture.scope.unitKey());
        context.setAuthorizationAnalysis(initial);
        AuditUnitAssessment proposal = new AuditUnitAssessment();
        proposal.setRunFingerprint("run");
        proposal.setScope(context.getScope());
        AuditUnitAssessment.CodeObservation observation = new AuditUnitAssessment.CodeObservation();
        proposal.setCodeObservation(observation);
        observation.setKind("CODE_OBSERVATION");
        observation.setSymbol("predicate");
        observation.setGapId(initial.getGaps().stream().filter(g -> "CORE_PREDICATE_SOURCE_REQUIRED:predicate".equals(g.getMissingFact()))
                .findFirst().get().getGapId());
        try (ProjectArchiveSession session = fixture.session()) {
            String source = session.readEntryText("app.py", 131072);
            SourceEvidenceBundle receipt = SourceEvidenceBundle.fromSource("archive", "app.py",
                    source.getBytes(StandardCharsets.UTF_8), 1, 1, Integer.MAX_VALUE, 131072);
            receipt.setSnapshotId(fixture.scope.getSnapshotId());
            observation.setReceiptId(receipt.getDeliveryReceiptId());
            context.getTrustedReceipts().put(observation.getReceiptId(), receipt);
            AuditAuthorizationSemanticVerifier verifier = new AuditAuthorizationSemanticVerifier();
            observation.setOperationRef(initial.getOperationRef());
            assertSame(initial, verifier.refine(fixture.scope, session, fixture.policy, context, proposal));
            context.getFinalInputReceiptIds().add(observation.getReceiptId());
            observation.setOperationRef("other");
            assertSame(initial, verifier.refine(fixture.scope, session, fixture.policy, context, proposal));
            observation.setOperationRef(initial.getOperationRef());
            AuditAuthorizationAnalysis refined = verifier.refine(fixture.scope, session, fixture.policy, context, proposal);
            assertEquals("SATISFIED", refined.verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
            assertTrue(refined.getDimensionGuards().get("OBJECT").getConditionRefs().contains("receipt:" + observation.getReceiptId()));
        }
    }

    @Test
    void realWorkerCoreOrAndUnknownCallsRemainUnresolved() throws Exception {
        for (String body : Arrays.asList(
                "    return session.execute(select(orders).where(orders.c.id == order_id, or_(orders.c.owner_id == principal.id, orders.c.tenant_id == principal.tenant_id)))\n",
                "    mutate(principal)\n    return session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == principal.id))\n")) {
            Fixture fixture = coreFixture(body, "READ");
            assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
            assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.TENANT));
            assertEquals("UNRESOLVED", fixture.facts().get("status"));
        }
    }

    @Test
    void javaParserIfThrowVulnerableFixedAndReplacementAreRealSourceContrasts() throws Exception {
        Fixture vulnerable = fixture(java("    repository.delete(order);\n"), "java", "repository.delete(order)");
        String guard = "    if (order.ownerId != principal.id || order.tenantId != principal.tenantId) { throw new SecurityException(); }\n";
        Fixture fixed = fixture(java(guard + "    repository.delete(order);\n"), "java", "repository.delete(order)");
        Fixture replaced = fixture(java(guard + "    order = other;\n    repository.delete(order);\n"), "java", "repository.delete(order)");
        assertEquals("VIOLATED", vulnerable.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertEquals("SATISFIED", fixed.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertEquals("SATISFIED", fixed.analysis().verifiedResult(AuditUnitAssessment.Dimension.TENANT));
        assertEquals("VIOLATED", replaced.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertEquals("VIOLATED", replaced.analysis().verifiedResult(AuditUnitAssessment.Dimension.TENANT));
    }

    @Test
    void javaReturnGuardAndSameObjectAliasAreSupported() throws Exception {
        Fixture fixture = fixture(java("    Order alias = order;\n    if (alias.ownerId != principal.id) { return; }\n"
                + "    repository.delete(order);\n"), "java", "repository.delete(order)");
        assertEquals("SATISFIED", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertEquals("VIOLATED", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.TENANT));
    }

    @Test
    void javaFloatEqualityCannotCreateTransitiveIntegerIdentityProof() throws Exception {
        String source = java("    if (order.ownerId != rounded) { return; }\n"
                + "    if (principal.id != rounded) { return; }\n    repository.delete(order);\n")
                .replace("Repository repository,", "Repository repository, float rounded,");
        Fixture fixture = fixture(source, "java", "repository.delete(order)");
        assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertTrue(((List<?>) fixture.facts().get("unresolvedReasons")).contains(
                "JAVA_EQUALITY_REQUIRES_SOURCE_VERIFIED_SAME_INTEGER_TYPE"));
    }

    @Test
    void nullFieldAccessNeverCreatesAReachableViolationWitness() throws Exception {
        Fixture python = fixture(python("    order = None\n    if order.owner_id != principal.id:\n"
                + "        return\n    repository.delete(other)\n"), "python", "repository.delete(other)");
        Fixture java = fixture(java("    order = null;\n    if (order.ownerId != principal.id) { return; }\n"
                + "    repository.delete(other);\n"), "java", "repository.delete(other)");
        assertEquals("UNKNOWN", python.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertEquals("UNKNOWN", java.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
    }

    @Test
    void javaNamesWithoutFrameworkAnnotationCannotProveIdentity() throws Exception {
        Fixture fixture = fixture(java("    repository.delete(order);\n").replace("@AuthenticationPrincipal ", ""),
                "java", "repository.delete(order)");
        AuditAuthorizationAnalysis analysis = fixture.analysis();
        assertEquals("UNKNOWN", analysis.verifiedResult(AuditUnitAssessment.Dimension.IDENTITY));
        assertEquals("UNKNOWN", analysis.verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertTrue(analysis.getIdentityBindings().get(0).getReasonCode().contains("SPRING_PRINCIPAL_ANNOTATION"));
    }

    @Test
    void javaIgnoredCallsAndCaughtExceptionsRemainSpecificallyUnresolved() throws Exception {
        for (String body : Arrays.asList("    repository.allowed(order);\n    repository.delete(order);\n",
                "    try { if (order.ownerId != principal.id) { throw new SecurityException(); } } catch (SecurityException ignored) {}\n"
                        + "    repository.delete(order);\n")) {
            Fixture fixture = fixture(java(body), "java", "repository.delete(order)");
            assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
            assertFalse(((List<?>) fixture.facts().get("unresolvedReasons")).isEmpty());
        }
    }

    @Test
    void ordinaryPolicyTextNeverCreatesTrustedSubjectOrBusinessProof() throws Exception {
        Fixture fixture = fixture(python("    repository.delete(order)\n"), "python", "repository.delete(order)");
        fixture.policy.getStatements().get(0).getSemanticRules().clear();
        fixture.rebindPolicy();
        assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.IDENTITY));
        assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertEquals("POLICY_MACHINE_TRUST_RULE_UNAVAILABLE", fixture.facts().get("reasonCode"));
    }

    @Test
    void externalTrustRequiresProviderShaEntryAndApplicationBindings() throws Exception {
        for (String field : Arrays.asList("providerSha256", "entryKey", "artifactSha256", "trustOrigin")) {
            Fixture fixture = fixture(python("    repository.delete(order)\n"), "python", "repository.delete(order)");
            Map<String, Object> rule = fixture.rule();
            if ("entryKey".equals(field)) rule.put(field, "other-entry");
            else if ("artifactSha256".equals(field)) rule.put(field, String.join("", Collections.nCopies(64, "b")));
            else if ("providerSha256".equals(field)) ((Map<String, Object>) rule.get("subject")).put(field, String.join("", Collections.nCopies(64, "b")));
            else ((Map<String, Object>) rule.get("subject")).remove(field);
            fixture.rebindPolicy();
            assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.IDENTITY), field);
            assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT), field);
        }
    }

    @Test
    void conflictingDenyOrUnparsedApplicableStatementCannotBeSkipped() throws Exception {
        Fixture fixture = fixture(python("    if order.owner_id != principal.id:\n        return\n    repository.delete(order)\n"),
                "python", "repository.delete(order)");
        AuthorizationPolicyPack.PolicyStatement deny = new AuthorizationPolicyPack.PolicyStatement();
        deny.setId("deny"); deny.setActions(Collections.singletonList("DELETE")); deny.setEffect("deny");
        fixture.policy.getStatements().add(deny);
        fixture.rebindPolicy();
        assertEquals("POLICY_COMBINATION_SEMANTICS_UNRESOLVED", fixture.facts().get("reasonCode"));
        assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
    }

    @Test
    void factsAreDeeplyImmutableInputBoundAndCannotBeRoundTrippedByModel() throws Exception {
        Fixture fixture = fixture(python("    repository.delete(order)\n"), "python", "repository.delete(order)");
        Map<String, Object> facts = fixture.facts();
        assertThrows(UnsupportedOperationException.class, () -> facts.put("status", "VERIFIED"));
        assertThrows(UnsupportedOperationException.class, () -> ((Map<String, Object>) facts.get("dimensionGuards")).clear());
        AuditAuthorizationAnalysis analysis = AuditAuthorizationAnalysis.derive(fixture.scope, fixture.policy, facts);
        analysis.validate(fixture.scope, fixture.policy, facts);
        Map<String, Object> unsealed = MAPPER.convertValue(facts, Map.class);
        assertEquals("UNKNOWN", AuditAuthorizationAnalysis.derive(fixture.scope, fixture.policy, unsealed)
                .verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        fixture.policy.setPolicyVersion("changed");
        assertEquals("UNKNOWN", AuditAuthorizationAnalysis.derive(fixture.scope, fixture.policy, facts)
                .verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertThrows(IllegalArgumentException.class, () -> analysis.validate(fixture.scope, fixture.policy, facts));
        assertEquals("POLICY_CONTEXT_DIGEST_MISMATCH", fixture.facts().get("reasonCode"));
    }

    @Test
    void noPolicyKeepsBusinessAndIdentityClaimsUnknown() throws Exception {
        Fixture fixture = fixture(python("    repository.delete(order)\n"), "python", "repository.delete(order)");
        try (ProjectArchiveSession session = fixture.session()) {
            Map<String, Object> facts = new AuditAuthorizationSemanticVerifier().verify(fixture.scope, session, null);
            AuditAuthorizationAnalysis analysis = AuditAuthorizationAnalysis.derive(fixture.scope, null, facts);
            for (AuditUnitAssessment.Dimension dimension : AuditUnitAssessment.Dimension.values()) assertEquals("UNKNOWN", analysis.verifiedResult(dimension));
        }
    }

    @Test
    void sourceHashMismatchAndImpreciseOperationRangesDoNotGetPromoted() throws Exception {
        Fixture fixture = fixture(python("    repository.delete(order)\n"), "python", "repository.delete(order)");
        Map<String, Object> operation = (Map<String, Object>) fixture.scope.getObservations().get(0).get("pythonOperation");
        Map<String, Object> range = (Map<String, Object>) operation.get("querySource");
        range.put("byteStart", ((Number) range.get("byteStart")).intValue() + 1);
        fixture.rebindScope();
        assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertTrue(fixture.facts().get("reasonCode").toString().contains("EXACT_UNIQUE_OPERATION_SOURCE_RANGE"));
        range.put("sourceSha256", String.join("", Collections.nCopies(64, "b")));
        fixture.rebindScope();
        assertEquals("FROZEN_SOURCE_SHA_OR_RANGE_MISMATCH", fixture.facts().get("reasonCode"));
    }

    @Test
    void sameLineJavaOperationsBindExactBytesAndDoNotReuseFirstProof() throws Exception {
        String source = java("    if (order.ownerId != principal.id) { return; }\n"
                + "    repository.delete(order); repository.delete(other);\n");
        Fixture first = fixture(source, "java", "repository.delete(order)");
        Fixture second = fixture(source, "java", "repository.delete(other)");
        assertEquals("SATISFIED", first.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        assertEquals("UNKNOWN", second.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
        List<Map<String, Object>> bindings = (List<Map<String, Object>>) second.facts().get("sourceBindings");
        Map<String, Object> binding = bindings.stream().filter(item -> "operation".equals(item.get("role"))).findFirst().get();
        int start = ((Number) binding.get("byteStart")).intValue();
        int end = ((Number) binding.get("byteEndExclusive")).intValue();
        assertEquals("repository.delete(other)", new String(Arrays.copyOfRange(source.getBytes(StandardCharsets.UTF_8), start, end), StandardCharsets.UTF_8));
    }

    @Test
    void emptySemanticRulesPreserveLegacyJsonAndPolicyDigest() throws Exception {
        AuthorizationPolicyPack pack = AuthorizationPolicyPackTest.validPack();
        Map<String, Object> legacy = MAPPER.convertValue(pack, Map.class);
        for (Map<String, Object> statement : (List<Map<String, Object>>) legacy.get("statements")) assertFalse(statement.containsKey("semanticRules"));
        assertEquals(SourceEvidenceBundle.sha256(MAPPER.writeValueAsBytes(legacy)), pack.digest());
        AuthorizationPolicyPack restored = MAPPER.readValue(MAPPER.writeValueAsBytes(legacy), AuthorizationPolicyPack.class);
        assertEquals(pack.digest(), restored.digest());
        assertTrue(restored.getStatements().get(0).getSemanticRules().isEmpty());
    }

    @Test
    void machineRulesRequireCompleteTypedContractsAndAreDigestInputs() throws Exception {
        Fixture fixture = fixture(python("    repository.delete(order)\n"), "python", "repository.delete(order)");
        assertDoesNotThrow(fixture.policy::validate);
        String digest = fixture.policy.digest();
        ((Map<String, Object>) fixture.rule().get("operation")).put("targetArgument", -1);
        assertNotEquals(digest, fixture.policy.digest());
        assertThrows(IllegalArgumentException.class, fixture.policy::validate);
    }

    @Test
    void pythonImmutabilityWithoutBuiltinScalarFieldContractRemainsUnknown() throws Exception {
        Fixture fixture = fixture(python("    if order.owner_id != principal.id:\n        return\n    repository.delete(order)\n"),
                "python", "repository.delete(order)");
        fixture.rule().remove("valueContract"); fixture.rebindPolicy();
        assertThrows(IllegalArgumentException.class, fixture.policy::validate);
        assertEquals("UNKNOWN", fixture.analysis().verifiedResult(AuditUnitAssessment.Dimension.OBJECT));
    }

    private Fixture fixture(String source, String language, String operationText) throws Exception {
        return fixture(source, language, operationText, "java".equals(language) ? JAVA_PROVIDER : PYTHON_PROVIDER);
    }

    private Fixture fixture(String source, String language, String operationText, String provider) throws Exception {
        Fixture fixture = new Fixture();
        fixture.archive = temporary.resolve("semantic-" + ++sequence + ".zip");
        String file = "java".equals(language) ? "Endpoint.java" : "app.py";
        String providerFile = "java".equals(language) ? "SecurityConfig.java" : "security.py";
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(fixture.archive))) {
            for (Map.Entry<String, String> entry : map(file, source, providerFile, provider).entrySet()) {
                zip.putNextEntry(new ZipEntry(entry.getKey())); zip.write(entry.getValue().getBytes(StandardCharsets.UTF_8)); zip.closeEntry();
            }
        }
        int start = source.indexOf(operationText);
        int line = 1 + (int) source.substring(0, start).chars().filter(character -> character == '\n').count();
        Map<String, Object> range = new LinkedHashMap<String, Object>();
        range.put("file", file); range.put("line", line); range.put("endLine", line);
        range.put("sourceSha256", SourceEvidenceBundle.sha256(source.getBytes(StandardCharsets.UTF_8)));
        range.put("byteStart", source.substring(0, start).getBytes(StandardCharsets.UTF_8).length);
        range.put("byteEndExclusive", source.substring(0, start + operationText.length()).getBytes(StandardCharsets.UTF_8).length);
        Map<String, Object> operation = new LinkedHashMap<String, Object>();
        operation.put("operationId", "test-operation:" + start); operation.put("resourceId", "res-orders");
        operation.put("java".equals(language) ? "methodName" : "handlerName", "endpoint");
        operation.put("java".equals(language) ? "source" : "querySource", range);
        operation.put("java".equals(language) ? "kind" : "api", "DELETE");
        Map<String, Object> observation = new LinkedHashMap<String, Object>();
        observation.put("entryKey", ENTRY); observation.put("file", file); observation.put("line", line);
        observation.put("sourceContract", "test-frozen-semantics/1");
        observation.put("java".equals(language) ? "operation" : "pythonOperation", operation);
        fixture.scope = new AuditScopeDefinition();
        fixture.scope.setVersion(AuditScopeDefinition.AUTHZ_VERSION); fixture.scope.setSnapshotId(7L);
        fixture.scope.setKind("AUTHORIZATION_OPERATION"); fixture.scope.setEntryKeys(Collections.singletonList(ENTRY));
        fixture.scope.getObservations().add(observation);
        fixture.scope.setAuthorizationOperation(AuditAuthorizationOperationScope.fromObservation(observation));
        fixture.policy = AuthorizationPolicyPackTest.validPack();
        AuthorizationPolicyPack.PolicyStatement statement = fixture.policy.getStatements().get(0);
        statement.setActions(Collections.singletonList("DELETE")); statement.setObjectKeyCondition("res-orders");
        Map<String, Object> subject = new LinkedHashMap<String, Object>();
        subject.put("parameter", "principal"); subject.put("idField", "id");
        subject.put("tenantField", "java".equals(language) ? "tenantId" : "tenant_id");
        subject.put("contract", "java".equals(language) ? "SPRING_AUTHENTICATED_PRINCIPAL" : "FASTAPI_AUTHENTICATED_DEPENDENCY");
        subject.put("trustOrigin", "APPROVED_EXTERNAL_IDENTITY_CONTRACT"); subject.put("credentialValidation", "EXTERNALLY_ATTESTED");
        subject.put("providerFile", providerFile); subject.put("providerSha256", SourceEvidenceBundle.sha256(provider.getBytes(StandardCharsets.UTF_8)));
        if (!"java".equals(language)) subject.put("dependency", "security.authenticated");
        Map<String, Object> object = new LinkedHashMap<String, Object>();
        object.put("ownerField", "java".equals(language) ? "ownerId" : "owner_id");
        object.put("tenantField", "java".equals(language) ? "tenantId" : "tenant_id");
        object.put("fieldContract", "java".equals(language) ? "IMMUTABLE_PRIMITIVE_RECORD_FIELDS" : "IMMUTABLE_RECORD_FIELDS");
        Map<String, Object> operationRule = new LinkedHashMap<String, Object>();
        operationRule.put("kind", "CALL"); operationRule.put("callee", "repository.delete");
        operationRule.put("targetArgument", 0); operationRule.put("action", "DELETE"); operationRule.put("contract", "SINGLE_OBJECT_OPERATION");
        Map<String, Object> rule = new LinkedHashMap<String, Object>();
        rule.put("version", AuditAuthorizationSemanticVerifier.RULE_VERSION); rule.put("policyContract", "OWNER_TENANT_ALLOW_CONJUNCTION");
        if ("python".equals(language)) rule.put("valueContract", "BUILTIN_SCALAR_FIELDS");
        rule.put("entryKey", ENTRY); rule.put("artifactSha256", SourceEvidenceBundle.sha256(Files.readAllBytes(fixture.archive)));
        rule.put("language", language); rule.put("file", file); rule.put("function", "endpoint");
        rule.put("subject", subject); rule.put("object", object); rule.put("operation", operationRule);
        statement.getSemanticRules().add(rule); fixture.rebindPolicy(); fixture.scope.validate(7L);
        return fixture;
    }

    private Fixture coreFixture(String body, String action) throws Exception {
        String source = "from fastapi import FastAPI, Depends\n"
                + "from sqlalchemy import Table, Column, Integer, String, MetaData, select, update, delete, and_, or_\n"
                + "from sqlalchemy.orm import Session\nfrom security import authenticated, get_session\n"
                + "app = FastAPI()\nmetadata = MetaData()\n"
                + "orders = Table('orders', metadata, Column('id', Integer, primary_key=True), Column('owner_id', Integer), Column('tenant_id', Integer), Column('note', String))\n"
                + "@app.get('/orders/{order_id}')\n"
                + "def endpoint(order_id: int, session: Session = Depends(get_session), principal = Depends(authenticated)):\n" + body;
        Fixture fixture = fixture(source, "python", "session.execute", CORE_PROVIDER);
        Path project = temporary.resolve("worker-" + sequence); Files.createDirectories(project);
        Files.write(project.resolve("app.py"), source.getBytes(StandardCharsets.UTF_8));
        Files.write(project.resolve("security.py"), CORE_PROVIDER.getBytes(StandardCharsets.UTF_8));
        Path cursor = java.nio.file.Paths.get(System.getProperty("user.dir")).toAbsolutePath();
        Path worker = null;
        while (cursor != null && worker == null) {
            for (Path candidate : Arrays.asList(cursor.resolve("python-analysis-worker/bin/python-analyze"),
                    cursor.resolve("AICodeaudit/python-analysis-worker/bin/python-analyze"))) {
                if (Files.isRegularFile(candidate)) { worker = candidate; break; }
            }
            cursor = cursor.getParent();
        }
        assertNotNull(worker, "real Python worker must be available; do not substitute hand-made operation facts");
        Path output = project.resolve("facts.json"); Path log = project.resolve("worker.log");
        Process process = new ProcessBuilder("python3", "-B", worker.toString(), "--project", project.toString(), "--output", output.toString())
                .redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            assertTrue(process.waitFor(20, java.util.concurrent.TimeUnit.SECONDS), "worker timeout");
            assertEquals(0, process.exitValue(), new String(Files.readAllBytes(log), StandardCharsets.UTF_8));
        } finally { process.destroyForcibly(); }
        Map<String, Object> envelope = MAPPER.readValue(output.toFile(), Map.class);
        Map<String, Object> facts = (Map<String, Object>) envelope.get("businessRelationFacts");
        List<Map<String, Object>> operations = (List<Map<String, Object>>) facts.get("operations");
        assertEquals(1, operations.size(), String.valueOf(facts.get("discoveryDebts")));
        Map<String, Object> observation = new LinkedHashMap<String, Object>();
        observation.put("entryKey", ENTRY); observation.put("file", "app.py");
        observation.put("line", operations.get(0).get("handlerLine"));
        observation.put("sourceContract", facts.get("schemaVersion"));
        observation.put("pythonOperation", operations.get(0));
        observation.put("pythonResource", ((List<?>) facts.get("resources")).get(0));
        observation.put("pythonRoute", ((List<?>) facts.get("routes")).get(0));
        fixture.scope.getObservations().clear(); fixture.scope.getObservations().add(observation);
        fixture.policy.getStatements().get(0).setActions(Collections.singletonList(action));
        fixture.policy.getStatements().get(0).setObjectKeyCondition((String) operations.get(0).get("resourceId"));
        Map<String, Object> rule = fixture.rule();
        rule.put("route", new LinkedHashMap<String, Object>());
        ((Map<String, Object>) rule.get("route")).put("app", "app");
        ((Map<String, Object>) rule.get("route")).put("path", "/orders/{order_id}");
        ((Map<String, Object>) rule.get("route")).put("method", "GET");
        Map<String, Object> subject = (Map<String, Object>) rule.get("subject");
        Map<String, Object> scalarTypes = new LinkedHashMap<String, Object>();
        scalarTypes.put("id", "INTEGER"); scalarTypes.put("tenant_id", "INTEGER"); subject.put("scalarTypes", scalarTypes);
        Map<String, Object> session = new LinkedHashMap<String, Object>();
        session.put("contract", "SQLALCHEMY_SESSION_DEPENDENCY"); session.put("parameter", "session");
        session.put("dependency", "security.get_session"); session.put("providerFile", "security.py");
        session.put("providerSha256", SourceEvidenceBundle.sha256(CORE_PROVIDER.getBytes(StandardCharsets.UTF_8))); rule.put("session", session);
        Map<String, Object> object = (Map<String, Object>) rule.get("object");
        object.put("table", "orders"); object.put("idField", "id"); object.put("idParameter", "order_id");
        Map<String, Object> operation = (Map<String, Object>) rule.get("operation");
        operation.clear(); operation.put("kind", "SQLALCHEMY_CORE_QUERY"); operation.put("contract", "SQLALCHEMY_CORE_QUERY"); operation.put("action", action);
        fixture.rebindScope(); fixture.scope.validate(7L); fixture.policy.validate();
        return fixture;
    }

    private static String python(String body) {
        return "from fastapi import Depends\nfrom security import authenticated\n"
                + "def endpoint(order, other, repository, principal=Depends(authenticated)):\n" + body;
    }

    private static String java(String body) {
        return "import org.springframework.security.core.annotation.AuthenticationPrincipal;\nclass Endpoint {\n"
                + "  void endpoint(Order order, Order other, Repository repository, @AuthenticationPrincipal User principal) {\n"
                + body + "  }\n}\nclass Order { long ownerId; long tenantId; }\nclass User { long id; long tenantId; }\n";
    }

    private static Map<String, String> map(String firstKey, String firstValue, String secondKey, String secondValue) {
        Map<String, String> result = new LinkedHashMap<String, String>();
        result.put(firstKey, firstValue); result.put(secondKey, secondValue); return result;
    }

    private class Fixture {
        Path archive;
        AuditScopeDefinition scope;
        AuthorizationPolicyPack policy;
        ProjectArchiveSession session() { return ProjectArchiveSession.open(archive.getParent().toString(), archive.getFileName().toString(), new DefaultCodeParser()); }
        Map<String, Object> facts() throws Exception {
            try (ProjectArchiveSession session = session()) { return new AuditAuthorizationSemanticVerifier().verify(scope, session, policy); }
        }
        AuditAuthorizationAnalysis analysis() throws Exception { return AuditAuthorizationAnalysis.derive(scope, policy, facts()); }
        Map<String, Object> rule() { return policy.getStatements().get(0).getSemanticRules().get(0); }
        void rebindPolicy() { scope.getAuthorizationOperation().setPolicyContextDigest(policy.digest()); }
        void rebindScope() { scope.setAuthorizationOperation(AuditAuthorizationOperationScope.fromObservation(scope.getObservations().get(0))); rebindPolicy(); }
    }
}
