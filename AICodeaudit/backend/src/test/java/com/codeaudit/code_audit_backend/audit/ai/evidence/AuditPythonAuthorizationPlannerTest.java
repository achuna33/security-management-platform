package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.python.PythonFactMapper;
import com.codeaudit.code_audit_backend.analysis.plan.*;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.engine.*;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.mockito.ArgumentCaptor;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.atomic.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

@EnabledIfSystemProperty(named = "authz.python.fixtureDir", matches = ".+")
class AuditPythonAuthorizationPlannerTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    @EnabledIfSystemProperty(named = "authz.python.origins.fixtureDir", matches = ".+")
    void actualValueOriginsKeepEveryOperationAndIntermediateSourceThroughFrozenRecovery() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.origins.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(26, variants.size());
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                assertEquals(1, scope.getObservations().size(), variant.toString());
                assertEquals(pythonContract(fixture.business()), scope.getObservations().get(0).get("sourceContract"));
                assertTrue(AuditPythonAuthorizationPlanner.executableDiscovery(scope));
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
                assertEquals(scope.unitKey(), restored.unitKey()); restored.validate(3L);
                AssessmentValidator.ValidationContext validation = validation(restored);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
                assertFalse(validation.getSourceRequirements().isEmpty());
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.toString());
                PythonAuthorizationFacts.Operation operation = fixture.business().getOperations().get(0);
                for (PythonAuthorizationFacts.ValueUse use : operation.getValueUses()) for (BusinessRelationFacts.Source source : AuditPythonValueOrigins.sources(use))
                    assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> source.getFile().equals(target.getFile())
                            && AuditBusinessSourceRequirements.contains(target.getRequiredRange(), AuditBusinessRelationGraph.range(source))), variant + " " + source);
                assertTrue(scope.getDiscoveryDebts().contains("PY_AUTHZ_VALUE_ORIGINS_WORKER_REPORTED_NOT_INDEPENDENT_SCOPE_HEAP_IDENTITY_OR_POLICY_PROOF"));
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), restored);
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.origins.fixtureDir", matches = ".+")
    void selfConsistentChangedAliasPathsCannotPassWithRecomputedDerivedDigests() throws Exception {
        Fixture fixture = fixture("chain", System.getProperty("authz.python.origins.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("PATH", "INPUT", "PARAMETER", "SWAP", "SOURCE_HASH", "SOURCE_REBOUND", "CHAIN_REMOVE", "RECHECK_REMOVE", "VERSION_DOWNGRADE", "FRACTIONAL", "UNKNOWN", "TOO_MANY", "NULL_ORIGIN", "FALSE_PROOF", "NON_STRING")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observed = changed.getObservations().get(0); Map<String, Object> operation = map(observed.get("pythonOperation"));
                List<Map<String, Object>> uses = rows(operation, "valueUses"); Map<String, Object> use = uses.get(uses.size() - 1);
                Map<String, Object> origin = map(use.get("valueOrigin")); List<Map<String, Object>> bindings = rows(origin, "bindings");
                if ("PATH".equals(mutation)) { bindings.get(0).put("inputPath", Collections.singletonList("tenant_id")); origin.put("parameterPath", Collections.singletonList("tenant_id")); }
                if ("INPUT".equals(mutation)) bindings.get(0).put("inputName", "user");
                if ("PARAMETER".equals(mutation)) origin.put("parameterName", "order_id");
                if ("SWAP".equals(mutation)) Collections.reverse(bindings);
                if ("SOURCE_HASH".equals(mutation)) map(bindings.get(0).get("source")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                if ("SOURCE_REBOUND".equals(mutation)) bindings.get(0).put("valueSource", use.get("source"));
                if ("CHAIN_REMOVE".equals(mutation)) bindings.remove(0);
                if ("FRACTIONAL".equals(mutation)) map(bindings.get(0).get("source")).put("byteStart", 1.5);
                if ("UNKNOWN".equals(mutation)) origin.put("trustedIdentity", true);
                if ("TOO_MANY".equals(mutation)) origin.put("bindings", Collections.nCopies(17, bindings.get(0)));
                if ("NULL_ORIGIN".equals(mutation)) use.put("valueOrigin", null);
                if ("FALSE_PROOF".equals(mutation)) origin.put("relationship", "IDENTITY_PROVEN");
                if ("NON_STRING".equals(mutation)) origin.put("rootName", 1);
                if (!Arrays.asList("NON_STRING", "UNKNOWN").contains(mutation)) observed.put("pythonValueOriginRecheck", AuditPythonValueOrigins.recheck(mapper.convertValue(operation, PythonAuthorizationFacts.Operation.class)));
                if ("RECHECK_REMOVE".equals(mutation)) observed.remove("pythonValueOriginRecheck");
                if ("VERSION_DOWNGRADE".equals(mutation)) observed.put("sourceContract", AuditPythonAuthorizationPlanner.LEGACY_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed); AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    void v1AndV2FactsKeepTheirOwnConsumerAndSourceRequirementIdentity() throws Exception {
        Fixture fixture = fixture("base");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session);
            boolean legacy = PythonAuthorizationFacts.SCHEMA.equals(fixture.business().getSchemaVersion());
            String contract = pythonContract(fixture.business());
            assertTrue(scope.getObservations().stream().allMatch(observed -> contract.equals(observed.get("sourceContract")) && observed.containsKey("pythonValueOriginRecheck") != legacy));
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
            assertEquals(scope.unitKey(), restored.unitKey());
            AssessmentValidator.ValidationContext validation = validation(restored); AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            assertEquals(!legacy, mapper.writeValueAsString(restored).contains("valueOrigin"));
        }
    }

    @Test
    void actualProductionMapperPreservesFactsAndMountVariantsThroughFrozenSourceBindings() throws Exception {
        Fixture fixture = fixture("base");
        assertEquals(4, fixture.entries.size()); assertEquals(1, fixture.business().getResources().size());
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); assertEquals("FLOW", scope.getKind());
            assertEquals(4, scope.getEntryKeys().size()); assertEquals(4, scope.getObservations().size());
            assertTrue(scope.getDiscoveryDebts().contains("PY_AUTHZ_RUNTIME_INSTANCE_SUBJECT_TENANT_POLICY_AND_CONTROL_EFFECT_UNRESOLVED"));
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class); restored.validate(3L);
            assertEquals(scope.unitKey(), restored.unitKey());
            AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
            if (PythonAuthorizationFacts.SCHEMA_V4.equals(fixture.business().getSchemaVersion())) assertEquals(7, validation.getSourceRequirements().size());
            else assertTrue(validation.getSourceRequirements().size() >= 10);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            SourceEvidenceBundle complete = session.readEntryRange("orders.py", 1, 1, Integer.MAX_VALUE, 24000);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> target.coveredBy(complete)));
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-flow-scope.json").toFile(), restored);
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            assertFalse(mapper.writeValueAsString(scope).contains("AST_RECHECKED"));
        }
    }

    @Test
    void realUnicodeAsyncAndMultipleTableDeclarationsKeepSeparateSourceCandidates() throws Exception {
        for (String variant : Arrays.asList("coordinates", "async", "multiple-tables")) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                List<AuditScopeDefinition> scopes = scopes(fixture, session);
                assertEquals("multiple-tables".equals(variant) ? 2 : 1, scopes.size(), variant);
                for (AuditScopeDefinition scope : scopes) {
                    AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
                    assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant);
                }
            }
        }
    }

    @Test
    void actualWrongImportsRewrittenBindingsAndDynamicRegistrationsDoNotProduceFalseResourceScopes() throws Exception {
        for (String variant : Arrays.asList("wrong-import", "rewritten", "dynamic", "nested-execution")) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                assertTrue(scopes(fixture, session).isEmpty(), variant);
                assertTrue(AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts).stream()
                        .map(AuditPlanUnit::getScopeDefinition).flatMap(scope -> scope.getDiscoveryDebts().stream()).anyMatch(debt -> debt.startsWith("PY_AUTHZ_")), variant);
            }
        }
    }

    @Test
    void strictWireRejectsUnknownFieldsCoercedCoordinatesMissingFieldsAndInvalidEnums() throws Exception {
        for (String mutation : Arrays.asList("UNKNOWN", "FLOAT", "STRING_BOOLEAN", "MISSING", "ENUM", "LIMIT")) {
            Fixture fixture = fixture("base"); Map<String, Object> raw = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
            if ("UNKNOWN".equals(mutation)) raw.put("unexpected", true);
            if ("FLOAT".equals(mutation)) map(rows(raw, "operations").get(0).get("source")).put("byteStart", 1.0);
            if ("STRING_BOOLEAN".equals(mutation)) rows(raw, "operations").get(0).put("awaited", "true");
            if ("MISSING".equals(mutation)) rows(raw, "operations").get(0).remove("whereSource");
            if ("ENUM".equals(mutation)) raw.put("completeness", "COMPLETE");
            if ("LIMIT".equals(mutation)) raw.put("routes", Collections.nCopies(5001, rows(raw, "routes").get(0)));
            try (ProjectArchiveSession session = fixture.open()) {
                Set<String> debts = new TreeSet<String>();
                assertTrue(AuditPythonAuthorizationPlanner.plan(fixture.context, fixture.facts, session, fixture.entries, debts).isEmpty(), mutation);
                assertTrue(debts.contains("PY_AUTHZ_FACTS_CONTRACT_INVALID"), mutation);
            }
        }
    }

    @Test
    void actualObservationCannotLoseSourceBindingThroughMutatedHashesRangesScopesOrReceiver() throws Exception {
        Fixture fixture = fixture("base");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("HASH", "RANGE", "OWNER", "RESOURCE", "VERSION", "FLOAT")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observed = changed.getObservations().get(0); Map<String, Object> operation = map(observed.get("pythonOperation"));
                if ("HASH".equals(mutation)) map(operation.get("source")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                if ("RANGE".equals(mutation)) map(operation.get("querySource")).put("endColumnExclusive", 9999);
                if ("OWNER".equals(mutation)) map(observed.get("pythonRoute")).put("path", "/different");
                if ("RESOURCE".equals(mutation)) operation.put("resourceId", "python-sa:" + String.join("", Collections.nCopies(64, "0")));
                if ("VERSION".equals(mutation)) observed.put("sourceContract", "unsupported/1");
                if ("FLOAT".equals(mutation)) operation.put("handlerLine", 1.0);
                AssessmentValidator.ValidationContext validation = validation(changed); AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    void sourceArtifactAndHandlerAmbiguityCannotCreateTrustedScopes() throws Exception {
        for (String mutation : Arrays.asList("UNBOUND", "DUPLICATE_HANDLER", "BOUNDARY_HASH")) {
            Fixture fixture = fixture("base");
            if ("UNBOUND".equals(mutation)) fixture.facts.remove("_snapshotSourceBinding");
            if ("DUPLICATE_HANDLER".equals(mutation)) rows(fixture.facts, "nodes").add(new LinkedHashMap<String, Object>(rows(fixture.facts, "nodes").stream().filter(node -> "read".equals(node.get("name"))).findFirst().get()));
            if ("BOUNDARY_HASH".equals(mutation)) for (Map<String, Object> node : rows(fixture.facts, "nodes")) if (node.get("sourceBoundary") instanceof Map) map(node.get("sourceBoundary")).put("sourceSha256", "wrong");
            try (ProjectArchiveSession session = fixture.open()) {
                List<AuditScopeDefinition> scopes = scopes(fixture, session);
                if ("DUPLICATE_HANDLER".equals(mutation)) assertTrue(scopes.stream().flatMap(scope -> scope.getObservations().stream()).noneMatch(observed -> "read".equals(observed.get("methodName"))));
                else assertTrue(scopes.isEmpty(), mutation);
            }
        }
    }

    @Test
    void actualMultiAndSingleEntryReachTheRealAgentLoopWithReceiptsWithoutClosingSemanticDebt() throws Exception {
        for (String variant : Arrays.asList("base", "single", "async")) execute(variant);
    }

    @Test
    void predicateTopologyForeignValueOriginsAndProviderHashesCannotBeAcceptedAsValidEvidence() throws Exception {
        Fixture fixture = fixture("or-predicate");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("FORWARD_CHILD", "UNREACHABLE", "FOREIGN_PARAMETER", "PROVIDER_HASH")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> operation = changed.getObservations().stream().map(observed -> map(observed.get("pythonOperation")))
                        .filter(candidate -> "SELECT".equals(candidate.get("api"))).findFirst().get();
                if ("FORWARD_CHILD".equals(mutation)) rows(operation, "predicates").get(2).put("children", Arrays.asList(0, 2));
                if ("UNREACHABLE".equals(mutation)) operation.put("predicateRoots", Collections.singletonList(0));
                Map<String, Object> use = rows(operation, "valueUses").stream().filter(value -> "DEPENDENCY_RESULT".equals(value.get("resolution"))).findFirst().get();
                if ("FOREIGN_PARAMETER".equals(mutation)) use.put("parameterSource", use.get("providerSource"));
                if ("PROVIDER_HASH".equals(mutation)) map(use.get("providerSource")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                AssessmentValidator.ValidationContext validation = validation(changed); AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    void actualObjectConstraintPairChangesTheDeliveredWhereSourceWithoutPretendingSemanticClosure() throws Exception {
        Fixture before = fixture("base"); Fixture after = fixture("object-fixed");
        assertNotEquals(before.context.getArtifactSha256(), after.context.getArtifactSha256());
        for (Fixture fixture : Arrays.asList(before, after)) try (ProjectArchiveSession session = fixture.open()) {
            PythonAuthorizationFacts.Operation read = fixture.business().getOperations().stream().filter(operation -> "read".equals(operation.getHandlerName())).findFirst().get();
            BusinessRelationFacts.Source where = read.getWhereSource();
            byte[] bytes = Files.readAllBytes(fixture.directory.resolve("project/orders.py"));
            String fragment = new String(Arrays.copyOfRange(bytes, where.getByteStart(), where.getByteEndExclusive()), java.nio.charset.StandardCharsets.UTF_8);
            assertEquals(fixture == after, fragment.contains("orders.c.owner_id == user.id"));
            assertEquals(4, scope(fixture, session).getEntryKeys().size());
            assertTrue(scope(fixture, session).getDiscoveryDebts().stream().anyMatch(debt -> debt.contains("CONTROL_EFFECT_UNRESOLVED")));
        }
    }

    @Test
    void entryAndObservationLimitsPreserveExplicitUnresolvedDebt() throws Exception {
        Fixture fixture = fixture("base"); List<EntryVariant> variants = new ArrayList<EntryVariant>();
        for (int index = 0; index < 13; index++) {
            EntryRecord entry = mapper.convertValue(fixture.entries.get(0).getLegacyEntry(), EntryRecord.class);
            entry.getTransportBinding().put("host", "host-" + index); variants.add(EntryVariant.from(3L, entry));
        }
        try (ProjectArchiveSession session = fixture.open()) {
            Set<String> debts = new TreeSet<String>(); List<AuditPlanUnit> units = AuditPythonAuthorizationPlanner.plan(fixture.context, fixture.facts, session, variants, debts);
            assertEquals(2, units.size()); assertEquals(12, units.get(0).getScopeDefinition().getEntryKeys().size()); assertEquals(1, units.get(1).getScopeDefinition().getEntryKeys().size());
            Map<String, Object> raw = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS)); Map<String, Object> baseline = rows(raw, "operations").get(0);
            List<Map<String, Object>> operations = new ArrayList<Map<String, Object>>();
            for (int index = 0; index < 1000; index++) {
                Map<String, Object> operation = new LinkedHashMap<String, Object>(baseline); operation.put("operationId", "python-sa-op:" + AuditRunContext.digest(index)); operations.add(operation);
            }
            raw.put("operations", operations);
            units = AuditPythonAuthorizationPlanner.plan(fixture.context, fixture.facts, session, fixture.entries, new TreeSet<String>());
            assertEquals(960, units.get(0).getScopeDefinition().getObservations().size());
            assertTrue(units.get(0).getScopeDefinition().getDiscoveryDebts().contains("PY_AUTHZ_OBSERVATION_LIMIT"));
        }
    }

    private void execute(String variant) throws Exception {
        Fixture fixture = fixture(variant); AuditScopeDefinition flow;
        try (ProjectArchiveSession session = fixture.open()) { flow = scope(fixture, session); }
        if (flow.getEntryKeys().size() == 1) assertTrue(AuditPythonAuthorizationPlanner.executableDiscovery(flow));
        EvidenceSnapshotBuilder snapshots = mock(EvidenceSnapshotBuilder.class); AuditPlanService plans = mock(AuditPlanService.class);
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot(); snapshot.setId(3L); snapshot.setProjectId(7L); snapshot.setState("READY"); snapshot.setArtifactRef(fixture.context.getArtifactRef()); snapshot.setArtifactSha256(fixture.context.getArtifactSha256());
        snapshot.setFactsJson(mapper.writeValueAsString(fixture.facts)); snapshot.setFactsDigest(AuditRunContext.digest(fixture.facts)); snapshot.setEntriesJson(mapper.writeValueAsString(fixture.entries));
        when(snapshots.requireReady(7L, 3L)).thenReturn(snapshot);
        SkillEngineConfigService configurations = mock(SkillEngineConfigService.class); SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SkillEngineConfig configuration = new SkillEngineConfig(); configuration.setSkillMaxTokens(1000); when(configurations.get()).thenReturn(configuration);
        SharedModelConfig model = new SharedModelConfig(); model.setOk(true); model.setProtocol(LlmProtocol.OPENAI_COMPATIBLE); model.setModel("python-scripted"); when(resolver.resolve(null, null, null)).thenReturn(model);
        SkillEngineInvoker invoker = new SkillEngineInvoker(configurations, null, resolver); SkillEngineInvoker.FrozenAuditModel frozen = invoker.freezeAuditModel(null, null, null);
        AuditUnitExecutionService service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), invoker, mapper, mock(AuditBudgetService.class));
        AuditUnitExecutionService.ExecutionPolicy policy = new AuditUnitExecutionService.ExecutionPolicy(); policy.setMaxTurns(3);
        AuditRunContext context = service.prepareContext(7L, "ENTRY_PATROL", 11L, 3L, frozen, policy); context.setPlanId(17L);
        AuditUnitLease lease = new AuditUnitLease(); lease.setProjectId(7L); lease.setPlanId(17L); lease.setPlanUnitId(21L); lease.setAttemptNo(1); lease.setUnitKey(flow.unitKey()); lease.setRunFingerprint(context.fingerprint()); lease.setLeaseOwner("python-test"); lease.setLeaseEpoch(1);
        when(plans.frozenScope(context, 21L, flow.unitKey())).thenReturn(flow); when(plans.finish(eq(context), eq(lease), any(AuditUnitAssessment.class))).thenReturn(55L);
        AtomicInteger turns = new AtomicInteger(); String filename = "orders.py";
        service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(), (messages, definitions) -> {
            try {
                JsonNode input = mapper.readTree(messages.get(1).getContent()); assertTrue(input.path("flow").toString().contains(AuditPythonAuthorizationPlanner.KIND));
                assertTrue(input.path("sourceRequirements").size() > 3);
                AuditLlmResult response = new AuditLlmResult();
                if (turns.incrementAndGet() == 1) response.setToolCalls(Collections.singletonList(new AuditLlmToolCall("python-read", "read_source_file", "{\"path\":\"" + filename + "\"}")));
                else {
                    List<String> receipts = new ArrayList<String>();
                    for (AuditLlmMessage message : messages) if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) receipts.add(mapper.readTree(message.getContent()).path("deliveryReceiptId").asText());
                    assertFalse(receipts.isEmpty()); assertTrue(receipts.stream().allMatch(receipt -> !receipt.isEmpty()));
                    AuditUnitAssessment proposal = new AuditUnitAssessment(); proposal.setScope(flow.unitKey()); proposal.setRunFingerprint(context.fingerprint());
                    for (JsonNode row : input.path("requiredClaims")) { AuditUnitAssessment.Claim claim = mapper.treeToValue(row, AuditUnitAssessment.Claim.class); claim.setResult(AuditUnitAssessment.ClaimResult.SATISFIED); claim.setReason("Scripted source-read test assertion, not a semantic oracle"); claim.getEvidenceRefs().addAll(receipts); proposal.getClaims().add(claim); }
                    response.setFullAnswer(mapper.writeValueAsString(proposal));
                }
                return response;
            } catch (java.io.IOException exception) { throw new IllegalStateException(exception); }
        });
        ArgumentCaptor<AuditUnitAssessment> captured = ArgumentCaptor.forClass(AuditUnitAssessment.class); verify(plans).finish(eq(context), eq(lease), captured.capture());
        AuditUnitAssessment assessment = captured.getValue(); assertEquals(2, turns.get(), variant); assertFalse(assessment.getReceipts().isEmpty());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, assessment.getSemanticCoverage());
        assertTrue(assessment.getDebts().stream().anyMatch(debt -> debt.getKind().startsWith("PY_AUTHZ_")));
        mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("actual-assessment.json").toFile(), assessment);
    }

    private Fixture fixture(String variant) throws Exception {
        return fixture(variant, System.getProperty("authz.python.fixtureDir"));
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.dependencies.fixtureDir", matches = ".+")
    void actualDependencyProviderAndExitSourcesReachFrozenRequirementsAndRecoverWithoutTrustUpgrade() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.dependencies.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(30, variants.size());
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                assertEquals(1, scope.getObservations().size(), variant.toString());
                Map<String, Object> observed = scope.getObservations().get(0);
                assertEquals(pythonContract(fixture.business()), observed.get("sourceContract"));
                assertTrue(scope.getDiscoveryDebts().contains("PY_AUTHZ_DEPENDENCY_AND_EXIT_SOURCES_NOT_IDENTITY_OR_CONTROL_EFFECT_PROOF"));
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class); restored.validate(3L);
                assertEquals(scope.unitKey(), restored.unitKey());
                AssessmentValidator.ValidationContext validation = validation(restored); AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.toString());
                PythonAuthorizationFacts.Operation operation = fixture.business().getOperations().get(0);
                assertEquals(AuditPythonDependencyBindings.recheck(operation), observed.get("pythonDependencyRecheck"));
                for (BusinessRelationFacts.Source source : AuditPythonDependencyBindings.sources(operation.getDependencyGraph()))
                    assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> source.getFile().equals(target.getFile())
                            && AuditBusinessSourceRequirements.contains(target.getRequiredRange(), AuditBusinessRelationGraph.range(source))), variant + " " + source);
                assertFalse(mapper.writeValueAsString(scope).contains("IDENTITY_PROVEN"));
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), restored);
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.dependencies.fixtureDir", matches = ".+")
    void alteredProviderExitAndQueryRootCannotBeAcceptedByOnlyRecomputingGraphDigest() throws Exception {
        Fixture fixture = fixture("annotated-security", System.getProperty("authz.python.dependencies.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("MISSING_GRAPH", "UNKNOWN", "HASH", "ROOT_SWAP", "PARAMETER", "PROVIDER", "CHILD", "EXIT", "GUARD", "GUARD_ENUM", "FLOW_REASON", "MISSING_DERIVED", "TOO_MANY", "FLOAT", "DOWNGRADE", "TRUST", "JOIN")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observed = changed.getObservations().get(0); Map<String, Object> operation = map(observed.get("pythonOperation"));
                Map<String, Object> graph = map(operation.get("dependencyGraph")); List<Map<String, Object>> roots = rows(graph, "roots"); List<Map<String, Object>> bindings = rows(graph, "bindings");
                Map<String, Object> user = bindings.stream().filter(binding -> "user".equals(binding.get("parameterName"))).findFirst().get();
                Map<String, Object> flow = map(user.get("providerFlow")); Map<String, Object> exit = rows(flow, "exits").get(0);
                if ("MISSING_GRAPH".equals(mutation)) operation.remove("dependencyGraph");
                if ("UNKNOWN".equals(mutation)) graph.put("trustedIdentity", true);
                if ("HASH".equals(mutation)) map(user.get("providerSource")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                if ("ROOT_SWAP".equals(mutation)) roots.get(1).put("bindingRef", roots.get(0).get("bindingRef"));
                if ("PARAMETER".equals(mutation)) user.put("parameterName", "order_id");
                if ("PROVIDER".equals(mutation)) user.put("providerSource", bindings.get(0).get("providerSource"));
                if ("CHILD".equals(mutation)) user.put("dependencyRefs", Collections.singletonList(roots.get(0).get("bindingRef")));
                if ("EXIT".equals(mutation)) exit.put("source", user.get("dependencySource"));
                if ("GUARD".equals(mutation)) rows(exit, "guards").get(0).put("testSource", operation.get("source"));
                if ("GUARD_ENUM".equals(mutation)) rows(exit, "guards").get(0).put("branch", "ALWAYS");
                if ("FLOW_REASON".equals(mutation)) flow.put("reasonCode", "PROVIDER_FLOW_LIMIT");
                if ("TOO_MANY".equals(mutation)) graph.put("bindings", Collections.nCopies(65, user));
                if ("FLOAT".equals(mutation)) map(user.get("parameterSource")).put("byteStart", 1.5);
                if ("TRUST".equals(mutation)) graph.put("relationship", "IDENTITY_PROVEN");
                if (!"MISSING_GRAPH".equals(mutation)) observed.put("pythonDependencyRecheck", AuditPythonDependencyBindings.recheck(mapper.convertValue(operation, PythonAuthorizationFacts.Operation.class)));
                if ("MISSING_DERIVED".equals(mutation)) observed.remove("pythonDependencyRecheck");
                if ("DOWNGRADE".equals(mutation)) observed.put("sourceContract", AuditPythonAuthorizationPlanner.VALUE_VERSION);
                if ("JOIN".equals(mutation)) rows(map(observed.get("pythonDependencyRecheck")), "valueUseBindings").get(0).put("bindingRef", roots.get(0).get("bindingRef"));
                AssessmentValidator.ValidationContext validation = validation(changed); AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.dependencies.fixtureDir", matches = ".+")
    void repeatedDependencyGraphSourceReferencesCannotBypassGlobalConsumerBudget() throws Exception {
        Fixture fixture = fixture("annotated-security", System.getProperty("authz.python.dependencies.fixtureDir"));
        Map<String, Object> raw = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
        Map<String, Object> operation = rows(raw, "operations").get(0);
        assertTrue(AuditPythonDependencyBindings.wire(operation.get("dependencyGraph")) > 20);
        raw.put("operations", Collections.nCopies(2000, operation));
        assertThrows(IllegalArgumentException.class, () -> AuditPythonAuthorizationPlanner.decode(raw));
        try (ProjectArchiveSession session = fixture.open()) {
            Set<String> debts = new TreeSet<String>();
            assertTrue(AuditPythonAuthorizationPlanner.plan(fixture.context, fixture.facts, session, fixture.entries, debts).isEmpty());
            assertTrue(debts.contains("PY_AUTHZ_FACTS_CONTRACT_INVALID"));
        }
    }
    @Test
    @EnabledIfSystemProperty(named = "authz.python.writes.fixtureDir", matches = ".+")
    void actualWriteCallsFieldsAndValueOriginsReachFrozenRequirementsAndRecovery() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.writes.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(22, variants.size());
        int independentMatches = 0;
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                Map<String, Object> observed = scope.getObservations().get(0);
                assertEquals(pythonContract(fixture.business()), observed.get("sourceContract"));
                PythonAuthorizationFacts.Operation operation = fixture.business().getOperations().get(0);
                assertEquals(AuditPythonWriteBindings.recheck(operation), observed.get("pythonWriteRecheck"));
                Map<String, Object> ast = map(observed.get("pythonWriteAstRecheck"));
                assertEquals(AuditPythonIndependentWriteAst.VERSION, ast.get("version"));
                if ("SOURCE_BOUND_WRITE_CANDIDATES".equals(operation.getWriteBindings().get("resolution"))) {
                    assertEquals(AuditPythonIndependentWriteAst.MATCHED, ast.get("status"), variant.toString()); independentMatches++;
                } else {
                    assertEquals("UNRESOLVED", ast.get("status"), variant.toString());
                    assertTrue(scope.getDiscoveryDebts().stream().anyMatch(debt -> debt.startsWith("PY_AUTHZ_INDEPENDENT_WRITE_AST_UNRESOLVED:")));
                }
                assertTrue(scope.getDiscoveryDebts().contains("PY_AUTHZ_WRITE_SOURCES_NOT_EFFECTIVE_SQL_TRANSACTION_COMMIT_OR_FIELD_POLICY_PROOF"));
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
                assertEquals(scope.unitKey(), restored.unitKey()); restored.validate(3L);
                AssessmentValidator.ValidationContext validation = validation(restored);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.toString());
                for (BusinessRelationFacts.Source source : AuditPythonWriteBindings.sources(operation.getWriteBindings()))
                    assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> source.getFile().equals(target.getFile())
                            && AuditBusinessSourceRequirements.contains(target.getRequiredRange(), AuditBusinessRelationGraph.range(source))), variant.toString());
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), restored);
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            }
        }
        assertEquals(10, independentMatches);
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.writes.fixtureDir", matches = ".+")
    void writeSourceMutationOrDowngradeCannotPromoteRecomputedWorkerClaims() throws Exception {
        Fixture fixture = fixture("overwritten-write", System.getProperty("authz.python.writes.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("MISSING", "UNKNOWN", "FLOAT", "HASH", "CALL_REF", "USE_REF", "FIELD", "CALL_ORDER", "WRITES_ORDER", "TRUST", "DERIVED", "DOWNGRADE")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observed = changed.getObservations().get(0);
                Map<String, Object> operation = map(observed.get("pythonOperation")); Map<String, Object> graph = map(operation.get("writeBindings"));
                Map<String, Object> write = rows(graph, "writes").get(0);
                if ("MISSING".equals(mutation)) operation.remove("writeBindings");
                if ("UNKNOWN".equals(mutation)) graph.put("authorizedFields", true);
                if ("FLOAT".equals(mutation)) write.put("callIndex", 0.5);
                if ("HASH".equals(mutation)) map(write.get("fieldSource")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                if ("CALL_REF".equals(mutation)) write.put("callIndex", 15);
                if ("USE_REF".equals(mutation)) write.put("valueUseIndex", 255);
                if ("FIELD".equals(mutation)) write.put("fieldName", "tenant_id");
                if ("CALL_ORDER".equals(mutation)) Collections.reverse(rows(graph, "calls"));
                if ("WRITES_ORDER".equals(mutation)) Collections.reverse(rows(graph, "writes"));
                if ("TRUST".equals(mutation)) graph.put("relationship", "WRITES_AUTHORIZED");
                if (!"MISSING".equals(mutation)) observed.put("pythonWriteRecheck", AuditPythonWriteBindings.recheck(mapper.convertValue(operation, PythonAuthorizationFacts.Operation.class)));
                if ("DERIVED".equals(mutation)) observed.remove("pythonWriteRecheck");
                if ("DOWNGRADE".equals(mutation)) observed.put("sourceContract", AuditPythonAuthorizationPlanner.DEPENDENCY_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.writes.fixtureDir", matches = ".+")
    void independentAstRejectsSelfConsistentLiteralDictionaryFieldOmissionsAndMisbindings() throws Exception {
        Fixture fixture = fixture("dict-write", System.getProperty("authz.python.writes.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("DELETE_FIELD", "RENAME_LITERAL", "SWAP_VALUES", "FORGED_AST", "MISSING_AST", "DOWNGRADE_WITH_NEW_PROOF")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> operation = map(observation.get("pythonOperation"));
                Map<String, Object> graph = map(operation.get("writeBindings")); List<Map<String, Object>> writes = rows(graph, "writes");
                if ("DELETE_FIELD".equals(mutation)) writes.remove(1);
                if ("RENAME_LITERAL".equals(mutation)) writes.get(0).put("fieldName", "tenant_id");
                if ("SWAP_VALUES".equals(mutation)) {
                    Object value = writes.get(0).get("valueSource"); Object reference = writes.get(0).get("valueUseIndex");
                    writes.get(0).put("valueSource", writes.get(1).get("valueSource")); writes.get(0).put("valueUseIndex", writes.get(1).get("valueUseIndex"));
                    writes.get(1).put("valueSource", value); writes.get(1).put("valueUseIndex", reference);
                }
                observation.put("pythonWriteRecheck", AuditPythonWriteBindings.recheck(mapper.convertValue(operation, PythonAuthorizationFacts.Operation.class)));
                if ("FORGED_AST".equals(mutation)) map(observation.get("pythonWriteAstRecheck")).put("scriptSha256", String.join("", Collections.nCopies(64, "0")));
                if ("MISSING_AST".equals(mutation)) observation.remove("pythonWriteAstRecheck");
                if ("DOWNGRADE_WITH_NEW_PROOF".equals(mutation)) observation.put("sourceContract", AuditPythonAuthorizationPlanner.WRITE_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.writes.fixtureDir", matches = ".+")
    void mismatchedWorkerEnumerationRetainsOperationAndExplicitDebtRatherThanDroppingCandidate() throws Exception {
        Fixture fixture = fixture("dict-write", System.getProperty("authz.python.writes.fixtureDir"));
        Map<String, Object> raw = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
        rows(map(rows(raw, "operations").get(0).get("writeBindings")), "writes").remove(1);
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session);
            assertEquals(1, scope.getObservations().size());
            assertEquals(AuditPythonIndependentWriteAst.MISMATCH, map(scope.getObservations().get(0).get("pythonWriteAstRecheck")).get("status"));
            assertTrue(scope.getDiscoveryDebts().stream().anyMatch(debt -> debt.startsWith("PY_AUTHZ_INDEPENDENT_WRITE_AST_" + AuditPythonIndependentWriteAst.MISMATCH)));
            AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.writes.fixtureDir", matches = ".+")
    void legacyWriteConsumerRestoresWithoutAcquiringIndependentAstProof() throws Exception {
        Fixture fixture = fixture("overwritten-write", System.getProperty("authz.python.writes.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session);
            Map<String, Object> observation = scope.getObservations().get(0);
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.WRITE_VERSION); observation.remove("pythonWriteAstRecheck"); observation.remove("pythonOperationControlRecheck");
            observation.remove("pythonModuleDependencyRecheck");
            observation.remove("pythonDependencyOverrideRecheck");
            observation.remove("pythonApplicationAssemblyRecheck");
            AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            assertFalse(observation.containsKey("pythonWriteAstRecheck"));
            PythonAuthorizationFacts.Operation operation = fixture.business().getOperations().get(0);
            String expected = AuditRunContext.digest(Arrays.asList(AuditPythonAuthorizationPlanner.WRITE_VERSION, operation.getQuerySource()));
            assertTrue(new AuditPythonAuthorizationPlanner(session).requirements(observation, fixture.entries.get(0)).stream().anyMatch(target -> expected.equals(target.getTargetId())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.control.fixtureDir", matches = ".+")
    void independentHandlerConditionsAndCheckUseVersionsReachFrozenRecovery() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.control.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(18, variants.size()); int complete = 0; int partial = 0; int unresolved = 0; int unreachable = 0;
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                assertEquals(1, scope.getObservations().size());
                Map<String, Object> control = map(scope.getObservations().get(0).get("pythonOperationControlRecheck"));
                assertEquals(AuditPythonOperationControl.VERSION, control.get("version"));
                assertEquals(AuditPythonOperationControl.BOUNDARY, control.get("boundary"));
                if ("FINITE_HANDLER_PATH_RELATIONS".equals(control.get("status"))) complete++;
                else if ("PARTIAL".equals(control.get("status"))) partial++;
                else { assertEquals("UNRESOLVED", control.get("status")); unresolved++; }
                if ("UNREACHABLE_IN_FINITE_HANDLER_FLOW".equals(control.get("pathStatus"))) unreachable++;
                if (Arrays.asList("ignored-result", "assigned-result", "swallowed-raise", "try-finally").contains(variant.getFileName().toString())) assertTrue(rows(control, "necessaryConditions").isEmpty());
                if (Arrays.asList("check-then-change", "query-before-change").contains(variant.getFileName().toString())) {
                    String expected = "check-then-change".equals(variant.getFileName().toString()) ? "next_id" : "order_id";
                    assertTrue(rows(control, "operationInputs").stream().anyMatch(input -> "SELECTOR".equals(input.get("role")) && expected.equals(map(input.get("origin")).get("parameterName"))));
                }
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
                assertEquals(scope.unitKey(), restored.unitKey());
                AssessmentValidator.ValidationContext validation = validation(restored);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.toString());
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), restored);
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            }
        }
        assertEquals(13, complete); assertEquals(4, partial); assertEquals(1, unresolved); assertEquals(2, unreachable);
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.control.fixtureDir", matches = ".+")
    void controlConditionsOrInputVersionsCannotBeForgedByRecomputingWorkerDigests() throws Exception {
        Fixture fixture = fixture("check-then-change", System.getProperty("authz.python.control.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("DROP_CONDITION", "FLIP_OUTCOME", "INPUT", "RELATION", "PATH", "SCRIPT", "MISSING", "DOWNGRADE")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> control = map(observation.get("pythonOperationControlRecheck"));
                if ("DROP_CONDITION".equals(mutation)) rows(control, "necessaryConditions").clear();
                if ("FLIP_OUTCOME".equals(mutation)) rows(control, "necessaryConditions").get(0).put("requiredOutcome", true);
                if ("INPUT".equals(mutation)) map(rows(control, "operationInputs").get(1).get("origin")).put("parameterName", "order_id");
                if ("RELATION".equals(mutation)) rows(control, "checkUseRelations").get(0).put("relation", "SAME_BINDING_AND_PARAMETER_PATH_SYNTAX");
                if ("PATH".equals(mutation)) control.put("pathStatus", "UNREACHABLE_IN_FINITE_HANDLER_FLOW");
                if ("SCRIPT".equals(mutation)) control.put("scriptSha256", String.join("", Collections.nCopies(64, "0")));
                if ("MISSING".equals(mutation)) observation.remove("pythonOperationControlRecheck");
                if ("DOWNGRADE".equals(mutation)) observation.put("sourceContract", AuditPythonAuthorizationPlanner.INDEPENDENT_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.writes.fixtureDir", matches = ".+")
    void previousIndependentWriteConsumerRetainsItsOwnIdentityWithoutControlQualification() throws Exception {
        Fixture fixture = fixture("overwritten-write", System.getProperty("authz.python.writes.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); Map<String, Object> observation = scope.getObservations().get(0);
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.INDEPENDENT_VERSION); observation.remove("pythonOperationControlRecheck");
            observation.remove("pythonModuleDependencyRecheck");
            observation.remove("pythonDependencyOverrideRecheck");
            observation.remove("pythonApplicationAssemblyRecheck");
            AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            assertEquals(AuditPythonIndependentWriteAst.MATCHED, map(observation.get("pythonWriteAstRecheck")).get("status"));
            String expected = AuditRunContext.digest(Arrays.asList(AuditPythonAuthorizationPlanner.INDEPENDENT_VERSION, fixture.business().getOperations().get(0).getQuerySource()));
            assertTrue(new AuditPythonAuthorizationPlanner(session).requirements(observation, fixture.entries.get(0)).stream().anyMatch(target -> expected.equals(target.getTargetId())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.exceptions.fixtureDir", matches = ".+")
    void exceptionAwarePathsAndPendingExitsReachFrozenSourceRecovery() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.exceptions.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(12, variants.size()); int unreachable = 0;
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                Map<String, Object> observation = scope.getObservations().get(0);
                Map<String, Object> control = map(observation.get("pythonOperationControlRecheck"));
                assertEquals(pythonContract(fixture.business()), observation.get("sourceContract"));
                assertEquals(AuditPythonOperationControl.VERSION, control.get("version"));
                assertTrue(Arrays.asList("FINITE_HANDLER_PATH_RELATIONS", "PARTIAL").contains(control.get("status")), variant.toString());
                if ("UNREACHABLE_IN_FINITE_HANDLER_FLOW".equals(control.get("pathStatus"))) unreachable++;
                if ("call-before-guard".equals(variant.getFileName().toString())) assertTrue(rows(control, "necessaryConditions").isEmpty());
                if ("finally-effect-pending-raise".equals(variant.getFileName().toString())) {
                    assertEquals(1, rows(control, "necessaryConditions").size());
                    assertTrue(rows(control, "executionPaths").stream().anyMatch(path -> rows(path, "finallyContext").stream().anyMatch(context -> "RAISE".equals(context.get("pendingCompletion")))));
                }
                AssessmentValidator.ValidationContext validation = validation(scope);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.toString());
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
                assertEquals(scope.unitKey(), restored.unitKey());
                AssessmentValidator.ValidationContext recovered = validation(restored);
                AuditClaimSourceRequirements.bind(recovered, fixture.entries, restored, session);
                assertTrue(recovered.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), restored);
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            }
        }
        assertEquals(4, unreachable);
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.exceptions.fixtureDir", matches = ".+")
    void exceptionPathsCannotBeForgedOrDowngradedToThePreviousControlConsumer() throws Exception {
        Fixture fixture = fixture("finally-effect-pending-raise", System.getProperty("authz.python.exceptions.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("EDGES", "PENDING", "PATH_COUNT", "PATH_INPUT", "DOWNGRADE")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> control = map(observation.get("pythonOperationControlRecheck"));
                if ("EDGES".equals(mutation)) rows(control, "exceptionalEdges").clear();
                if ("PENDING".equals(mutation)) rows(rows(control, "executionPaths").get(0), "finallyContext").get(0).put("pendingCompletion", "NORMAL");
                if ("PATH_COUNT".equals(mutation)) control.put("executionPathAlternatives", 0);
                if ("PATH_INPUT".equals(mutation)) rows(rows(control, "executionPaths").get(0), "operationInputs").clear();
                if ("DOWNGRADE".equals(mutation)) observation.put("sourceContract", AuditPythonAuthorizationPlanner.CONTROL_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.control.previousFixtureDir", matches = ".+")
    void actualPreviousControlObservationRestoresWithoutExceptionFlowUpgrade() throws Exception {
        Fixture fixture = fixture("check-then-change", System.getProperty("authz.python.control.previousFixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
            Map<String, Object> observation = previous.getObservations().get(0);
            Map<String, Object> control = map(observation.get("pythonOperationControlRecheck"));
            assertEquals(AuditPythonAuthorizationPlanner.CONTROL_VERSION, observation.get("sourceContract"));
            assertEquals(AuditPythonOperationControl.LEGACY_VERSION, control.get("version"));
            assertFalse(control.containsKey("exceptionalEdges"));
            AssessmentValidator.ValidationContext validation = validation(previous);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            String expected = AuditRunContext.digest(Arrays.asList(AuditPythonAuthorizationPlanner.CONTROL_VERSION, fixture.business().getOperations().get(0).getQuerySource()));
            assertTrue(new AuditPythonAuthorizationPlanner(session).requirements(observation, fixture.entries.get(0)).stream().anyMatch(target -> expected.equals(target.getTargetId())));
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
            AssessmentValidator.ValidationContext upgraded = validation(previous);
            AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
            assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.async.fixtureDir", matches = ".+")
    void actualAsyncSessionCallsAndDirectAwaitSyntaxReachIndependentRecovery() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.async.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(8, variants.size());
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                Map<String, Object> observation = scope.getObservations().get(0);
                Map<String, Object> control = map(observation.get("pythonOperationControlRecheck"));
                assertEquals(pythonContract(fixture.business()), observation.get("sourceContract"));
                assertEquals(AuditPythonOperationControl.VERSION, control.get("version"));
                assertEquals("PARTIAL", control.get("status"));
                assertEquals("CONDITIONAL_HANDLER_PATH", control.get("pathStatus"));
                String expected = "unawaited-call".equals(variant.getFileName().toString()) ? "CALL_WITHOUT_DIRECT_AWAIT_SYNTAX" : "DIRECT_AWAIT_SYNTAX";
                assertEquals(expected, map(control.get("executionEvaluation")).get("kind"));
                if ("await-caught-check".equals(variant.getFileName().toString())) assertTrue(rows(control, "necessaryConditions").isEmpty());
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
                AssessmentValidator.ValidationContext validation = validation(restored);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.toString());
                assertEquals(scope.unitKey(), restored.unitKey());
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), restored);
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.async.fixtureDir", matches = ".+")
    void directAwaitQualificationAndCrossVersionDowngradeCannotBeForged() throws Exception {
        Fixture fixture = fixture("unawaited-call", System.getProperty("authz.python.async.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("AWAIT_KIND", "AWAIT_SOURCE", "MISSING_EVALUATION", "DOWNGRADE")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> control = map(observation.get("pythonOperationControlRecheck"));
                if ("AWAIT_KIND".equals(mutation)) map(control.get("executionEvaluation")).put("kind", "DIRECT_AWAIT_SYNTAX");
                if ("AWAIT_SOURCE".equals(mutation)) map(control.get("executionEvaluation")).put("awaitSource", map(control.get("executionReceiver")).get("source"));
                if ("MISSING_EVALUATION".equals(mutation)) control.remove("executionEvaluation");
                if ("DOWNGRADE".equals(mutation)) observation.put("sourceContract", AuditPythonAuthorizationPlanner.EXCEPTION_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.exceptions.previousFixtureDir", matches = ".+")
    void actualPreviousExceptionConsumerKeepsControl2WithoutAsyncUpgrade() throws Exception {
        Fixture fixture = fixture("finally-effect-pending-raise", System.getProperty("authz.python.exceptions.previousFixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
            Map<String, Object> observation = previous.getObservations().get(0);
            assertEquals(AuditPythonAuthorizationPlanner.EXCEPTION_VERSION, observation.get("sourceContract"));
            Map<String, Object> control = map(observation.get("pythonOperationControlRecheck"));
            assertEquals(AuditPythonOperationControl.EXCEPTION_VERSION, control.get("version"));
            assertFalse(control.containsKey("executionEvaluation"));
            AssessmentValidator.ValidationContext validation = validation(previous);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
            AssessmentValidator.ValidationContext upgraded = validation(previous);
            AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
            assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.modules.fixtureDir", matches = ".+")
    void frozenImportedProvidersDeliverFullModuleSourcesWithoutChangingWorkerUnresolvedMeaning() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.modules.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(13, variants.size());
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                Map<String, Object> observation = scope.getObservations().get(0);
                assertEquals(pythonContract(fixture.business()), observation.get("sourceContract"));
                Map<String, Object> modules = map(observation.get("pythonModuleDependencyRecheck"));
                assertEquals("PARTIAL", modules.get("status"), variant.toString());
                assertEquals(AuditPythonModuleDependencies.BOUNDARY, modules.get("boundary"));
                assertTrue(((List<?>) modules.get("reasonCodes")).contains("MODULE_INITIALIZATION_IMPORT_ROOT_OVERRIDE_AND_PROVIDER_IDENTITY_UNRESOLVED"));
                Map<String, Object> operation = mapper.convertValue(observation.get("pythonOperation"), Map.class);
                assertEquals(mapper.valueToTree(fixture.business().getOperations().get(0).getDependencyGraph()), mapper.valueToTree(operation.get("dependencyGraph")));
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
                AssessmentValidator.ValidationContext validation = validation(restored);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.toString());
                for (Map<String, Object> raw : rows(modules, "moduleSources")) {
                    BusinessRelationFacts.Source source = mapper.convertValue(raw, BusinessRelationFacts.Source.class);
                    String expected = AuditRunContext.digest(Arrays.asList(pythonContract(fixture.business()), source));
                    assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> expected.equals(target.getTargetId()) && source.getFile().equals(target.getFile()) && AuditBusinessRelationGraph.range(source).equals(target.getRequiredRange())), variant.toString());
                }
                assertEquals(scope.unitKey(), restored.unitKey());
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), restored);
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.modules.fixtureDir", matches = ".+")
    void importedProviderSourceRemovalQualificationForgeryAndDowngradeAreRejected() throws Exception {
        Fixture fixture = fixture("nested-module", System.getProperty("authz.python.modules.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("MISSING", "SOURCE_REMOVED", "SOURCE_DIGEST", "PROVIDER_RANGE", "PROVIDER_NAME", "CATALOGUE", "DOWNGRADE")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> modules = map(observation.get("pythonModuleDependencyRecheck"));
                if ("MISSING".equals(mutation)) observation.remove("pythonModuleDependencyRecheck");
                if ("SOURCE_REMOVED".equals(mutation)) rows(modules, "moduleSources").remove(0);
                if ("SOURCE_DIGEST".equals(mutation)) rows(modules, "moduleSources").get(0).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                if ("PROVIDER_RANGE".equals(mutation)) map(rows(modules, "bindings").get(1).get("providerSource")).put("byteStart", 0);
                if ("PROVIDER_NAME".equals(mutation)) rows(modules, "bindings").get(1).put("providerName", "other");
                if ("CATALOGUE".equals(mutation)) modules.put("catalogueDigest", "forged");
                if ("DOWNGRADE".equals(mutation)) observation.put("sourceContract", AuditPythonAuthorizationPlanner.ASYNC_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.async.previousFixtureDir", matches = ".+")
    void actualPreviousAsyncConsumerRestoresWithoutAcquiringModuleQualification() throws Exception {
        Fixture fixture = fixture("await-guard", System.getProperty("authz.python.async.previousFixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
            Map<String, Object> observation = previous.getObservations().get(0);
            assertEquals(AuditPythonAuthorizationPlanner.ASYNC_VERSION, observation.get("sourceContract"));
            assertFalse(observation.containsKey("pythonModuleDependencyRecheck"));
            assertEquals(AuditPythonOperationControl.VERSION, map(observation.get("pythonOperationControlRecheck")).get("version"));
            AssessmentValidator.ValidationContext validation = validation(previous);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
            AssessmentValidator.ValidationContext changed = validation(previous);
            AuditClaimSourceRequirements.bind(changed, fixture.entries, previous, session);
            assertTrue(changed.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.overrides.fixtureDir", matches = ".+")
    void actualOverrideDictionaryTransformsAndCompleteConfigurationSourcesReachFrozenRecovery() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.overrides.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(17, variants.size());
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                Map<String, Object> observation = scope.getObservations().get(0);
                Map<String, Object> overrides = map(observation.get("pythonDependencyOverrideRecheck"));
                String name = variant.getFileName().toString();
                assertEquals(pythonContract(fixture.business()), observation.get("sourceContract"));
                assertEquals("no-override".equals(name) ? "NO_STATIC_OVERRIDE_REFERENCE" : "PARTIAL", overrides.get("status"), name);
                assertEquals(AuditPythonDependencyOverrides.BOUNDARY, overrides.get("boundary"));
                if (!"no-override".equals(name)) {
                    assertEquals("bootstrap-module".equals(name) ? 5 : 4, rows(overrides, "moduleSources").size(), name);
                    Map<String, Object> transform = rows(overrides, "sourceOrderTransforms").get(0);
                    boolean unresolved = name.startsWith("conditional-") || name.startsWith("deferred-") || Arrays.asList("dynamic-update", "decorated-replacement").contains(name);
                    assertEquals(unresolved ? "UNRESOLVED" : "FINITE_SOURCE_ORDER_DICTIONARY_TRANSFORM", transform.get("resolution"), name);
                    if (unresolved || Arrays.asList("clear-after-set", "delete-after-set", "reset-empty").contains(name)) assertTrue(rows(transform, "entries").isEmpty(), name);
                    else assertEquals("last-write".equals(name) ? "get_subject" : "checked-replacement".equals(name) ? "checked_replacement" : "replacement", map(rows(transform, "entries").get(0).get("replacement")).get("name"), name);
                    assertEquals("other-application".equals(name) ? "OTHER_OR_UNMOUNTED_DECLARED_RECEIVER" : "SAME_FROZEN_CONSTRUCTOR_DECLARATION", rows(overrides, "mutations").get(0).get("handlerReceiverRelation"), name);
                    if ("checked-replacement".equals(name)) assertEquals("tokens.py", map(map(rows(overrides, "replacementDependencies").get(0).get("provider")).get("source")).get("file"));
                }
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
                AssessmentValidator.ValidationContext validation = validation(restored);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), name);
                for (Map<String, Object> raw : rows(overrides, "moduleSources")) {
                    BusinessRelationFacts.Source source = mapper.convertValue(raw, BusinessRelationFacts.Source.class);
                    assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> source.getFile().equals(target.getFile()) && source.getSourceSha256().equals(target.getSourceSha256()) && AuditBusinessRelationGraph.range(source).equals(target.getRequiredRange())), name);
                }
                assertEquals(scope.unitKey(), restored.unitKey());
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), restored);
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.overrides.fixtureDir", matches = ".+")
    void overrideMutationReceiverTransformAndReplacementDependencyForgeryAreRejected() throws Exception {
        Fixture fixture = fixture("checked-replacement", System.getProperty("authz.python.overrides.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("MISSING", "MUTATION_REMOVED", "LAST_REPLACEMENT", "TRANSFORM_REMOVED", "RECEIVER", "DEPENDENCY", "SOURCE_REMOVED", "SOURCE_DIGEST", "CATALOGUE", "DOWNGRADE")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> overrides = map(observation.get("pythonDependencyOverrideRecheck"));
                if ("MISSING".equals(mutation)) observation.remove("pythonDependencyOverrideRecheck");
                if ("MUTATION_REMOVED".equals(mutation)) rows(overrides, "mutations").clear();
                if ("LAST_REPLACEMENT".equals(mutation)) map(rows(rows(overrides, "sourceOrderTransforms").get(0), "entries").get(0).get("replacement")).put("name", "original");
                if ("TRANSFORM_REMOVED".equals(mutation)) rows(overrides, "sourceOrderTransforms").clear();
                if ("RECEIVER".equals(mutation)) map(rows(overrides, "mutations").get(0).get("receiver")).put("name", "other");
                if ("DEPENDENCY".equals(mutation)) rows(overrides, "replacementDependencies").clear();
                if ("SOURCE_REMOVED".equals(mutation)) rows(overrides, "moduleSources").remove(0);
                if ("SOURCE_DIGEST".equals(mutation)) rows(overrides, "moduleSources").get(0).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                if ("CATALOGUE".equals(mutation)) overrides.put("catalogueDigest", "forged");
                if ("DOWNGRADE".equals(mutation)) observation.put("sourceContract", AuditPythonAuthorizationPlanner.MODULE_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.modules.previousFixtureDir", matches = ".+")
    void actualPreviousModuleConsumerRestoresWithoutBorrowingConfigurationTransformQualification() throws Exception {
        Fixture fixture = fixture("nested-module", System.getProperty("authz.python.modules.previousFixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
            Map<String, Object> observation = previous.getObservations().get(0);
            assertEquals(AuditPythonAuthorizationPlanner.MODULE_VERSION, observation.get("sourceContract"));
            assertFalse(observation.containsKey("pythonDependencyOverrideRecheck"));
            assertEquals(AuditPythonModuleDependencies.VERSION, map(observation.get("pythonModuleDependencyRecheck")).get("version"));
            AssessmentValidator.ValidationContext validation = validation(previous);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
            AssessmentValidator.ValidationContext upgraded = validation(previous);
            AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
            assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.assembly.fixtureDir", matches = ".+")
    void frozenAssemblyCandidatesRetainCompleteModulesAndDoNotInventEntrySnapshotDiscovery() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.assembly.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(15, variants.size());
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                Map<String, Object> observation = scope.getObservations().get(0);
                assertEquals(pythonContract(fixture.business()), observation.get("sourceContract"));
                Map<String, Object> assembly = map(observation.get("pythonApplicationAssemblyRecheck"));
                assertEquals(AuditPythonApplicationAssembly.VERSION, assembly.get("version"));
                assertEquals("PARTIAL", assembly.get("status"));
                assertEquals("SUPPLEMENTAL_HANDLER_EXPOSURES_NOT_ENTRY_SNAPSHOT_DISCOVERY", assembly.get("entryInventoryQualification"));
                assertTrue(scope.getDiscoveryDebts().contains("PY_AUTHZ_ASSEMBLY_CANDIDATES_NOT_COMPLETE_ENTRY_INVENTORY_EFFECTIVE_EXPOSURE_OR_PROVIDER_PROOF"));
                AssessmentValidator.ValidationContext validation = validation(scope);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.toString());
                for (Map<String, Object> source : rows(assembly, "moduleSources")) {
                    byte[] content = Files.readAllBytes(variant.resolve("project").resolve((String) source.get("file")));
                    assertEquals(SourceEvidenceBundle.sha256(content), source.get("sourceSha256"));
                    assertEquals(content.length, ((Number) source.get("byteEndExclusive")).intValue());
                    assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> source.get("file").equals(target.getFile())
                            && target.getRequiredRange().getStartLine() == ((Number) source.get("line")).intValue()
                            && target.getRequiredRange().getEndLine() == ((Number) source.get("endLine")).intValue()));
                }
                if ("cross-file".equals(variant.getFileName().toString())) {
                    assertEquals(1, fixture.entries.size());
                    assertTrue(rows(assembly, "routeExposures").stream().anyMatch(row -> "/external/copies/{order_id}".equals(row.get("path"))));
                }
                if ("registration-after-include".equals(variant.getFileName().toString())) {
                    assertTrue(rows(assembly, "routeExposures").stream().anyMatch(row -> "INCOMPATIBLE_IF_LEXICAL_EVENTS_EXECUTE".equals(row.get("sourceOrderCompatibility"))));
                }
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), scope);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.assembly.fixtureDir", matches = ".+")
    void assemblyMutationRemovalReceiverAndVersionDowngradeCannotBorrowQualification() throws Exception {
        Fixture fixture = fixture("cross-file", System.getProperty("authz.python.assembly.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("MISSING", "MOUNT_REMOVED", "EXPOSURE_REMOVED", "RECEIVER", "ORDER", "SOURCE_REMOVED", "SOURCE_DIGEST", "CATALOGUE", "DOWNGRADE")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> assembly = map(observation.get("pythonApplicationAssemblyRecheck"));
                if ("MISSING".equals(mutation)) observation.remove("pythonApplicationAssemblyRecheck");
                if ("MOUNT_REMOVED".equals(mutation)) rows(assembly, "mountCandidates").clear();
                if ("EXPOSURE_REMOVED".equals(mutation)) rows(assembly, "routeExposures").clear();
                if ("RECEIVER".equals(mutation)) map(rows(assembly, "mountCandidates").get(0).get("parent")).put("name", "forged");
                if ("ORDER".equals(mutation)) rows(assembly, "routeExposures").get(0).put("sourceOrderCompatibility", "EFFECTIVE");
                if ("SOURCE_REMOVED".equals(mutation)) rows(assembly, "moduleSources").remove(0);
                if ("SOURCE_DIGEST".equals(mutation)) rows(assembly, "moduleSources").get(0).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                if ("CATALOGUE".equals(mutation)) assembly.put("catalogueDigest", "forged");
                if ("DOWNGRADE".equals(mutation)) observation.put("sourceContract", AuditPythonAuthorizationPlanner.OVERRIDE_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.overrides.previousFixtureDir", matches = ".+")
    void actualPreviousOverrideConsumerRestoresWithoutAssemblyAndRejectsForcedUpgrade() throws Exception {
        Fixture fixture = fixture("bootstrap-module", System.getProperty("authz.python.overrides.previousFixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
            Map<String, Object> observation = previous.getObservations().get(0);
            assertEquals(AuditPythonAuthorizationPlanner.OVERRIDE_VERSION, observation.get("sourceContract"));
            assertFalse(observation.containsKey("pythonApplicationAssemblyRecheck"));
            AssessmentValidator.ValidationContext validation = validation(previous);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
            AssessmentValidator.ValidationContext upgraded = validation(previous);
            AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
            assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void actualV5RouterOnlyEntriesAndOperationsReachFrozenFlowPlanning() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.discovery.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(21, variants.size());
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString(), directory.toString());
            assertEquals(PythonAuthorizationFacts.SCHEMA_V5, fixture.business().getSchemaVersion());
            assertEquals(1, fixture.business().getOperations().size());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                assertEquals(fixture.entries.size(), scope.getEntryKeys().size(), variant.toString());
                assertEquals(fixture.entries.size(), scope.getObservations().size(), variant.toString());
                Set<String> identities = new HashSet<String>();
                for (EntryVariant entry : fixture.entries) assertTrue(identities.add(entry.getEntryKey()));
                for (Map<String, Object> observation : scope.getObservations()) {
                    assertEquals(AuditPythonAuthorizationPlanner.VERSION, observation.get("sourceContract"));
                    assertEquals(AuditPythonEntryDiscovery.VERSION, map(observation.get("pythonEntryDiscoveryRecheck")).get("version"));
                    Map<String, Object> route = mapper.convertValue(observation.get("pythonRoute"), Map.class);
                    Map<String, Object> binding = map(route.get("assemblyBinding"));
                    EntryVariant owner = fixture.entries.stream().filter(entry -> entry.getEntryKey().equals(observation.get("entryKey"))).findFirst().get();
                    if ("HANDLER_DECLARATION".equals(binding.get("kind"))) {
                        assertEquals("CONFIG_DECLARED", owner.getEntryKind());
                        assertNull(owner.getTransportBinding().get("httpMethod")); assertNull(owner.getTransportBinding().get("route"));
                    } else {
                        assertEquals(route.get("path"), owner.getTransportBinding().get("route"));
                        assertEquals(route.get("method"), owner.getTransportBinding().get("httpMethod"));
                    }
                }
                AssessmentValidator.ValidationContext validation = validation(scope);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant.toString());
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-flow-scope.json").toFile(), scope);
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void v5EntryIdentityAndAssemblyCannotBeSelfConsistentlyRewrittenOrDowngraded() throws Exception {
        Fixture fixture = fixture("router-only-cross-file", System.getProperty("authz.python.discovery.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("MISSING", "PATH", "APPLICATION", "KIND", "CANDIDATE_REMOVED", "MOUNT_REMOVED", "ID", "DOWNGRADE")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> route = map(observation.get("pythonRoute"));
                Map<String, Object> discovery = map(observation.get("pythonEntryDiscoveryRecheck"));
                if ("MISSING".equals(mutation)) observation.remove("pythonEntryDiscoveryRecheck");
                if ("PATH".equals(mutation)) route.put("path", "/forged");
                if ("APPLICATION".equals(mutation)) map(map(route.get("assemblyBinding")).get("applicationSource")).put("byteStart", 0);
                if ("KIND".equals(mutation)) map(route.get("assemblyBinding")).put("kind", "HANDLER_DECLARATION");
                if ("CANDIDATE_REMOVED".equals(mutation)) rows(discovery, "entryCandidates").clear();
                if ("MOUNT_REMOVED".equals(mutation)) rows(discovery, "mountCandidates").clear();
                if ("ID".equals(mutation)) route.put("routeId", "python-route:" + String.join("", Collections.nCopies(64, "0")));
                if ("DOWNGRADE".equals(mutation)) observation.put("sourceContract", AuditPythonAuthorizationPlanner.ASSEMBLY_VERSION);
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.assembly.previousFixtureDir", matches = ".+")
    void actualPreviousConsumer11RestoresWithoutV5EntryDiscoveryAndRejectsForcedUpgrade() throws Exception {
        Fixture fixture = fixture("cross-file", System.getProperty("authz.python.assembly.previousFixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
            Map<String, Object> observation = previous.getObservations().get(0);
            assertEquals(AuditPythonAuthorizationPlanner.ASSEMBLY_VERSION, observation.get("sourceContract"));
            assertFalse(observation.containsKey("pythonEntryDiscoveryRecheck"));
            AssessmentValidator.ValidationContext validation = validation(previous);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
            AssessmentValidator.ValidationContext upgraded = validation(previous);
            AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
            assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void initializationEventsAreFrozenAndCannotBeRemovedReorderedOrAssignedAnotherRoot() throws Exception {
        Fixture fixture = fixture("router-only-cross-file", System.getProperty("authz.python.discovery.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            Map<String, Object> initialization = map(baseline.getObservations().get(0).get("pythonInitializationRecheck"));
            assertEquals(AuditPythonInitialization.VERSION, initialization.get("version"));
            assertEquals("PARTIAL", initialization.get("status"));
            assertFalse(rows(initialization, "scenarios").isEmpty());
            assertFalse(rows(initialization, "moduleSources").isEmpty());
            assertTrue(baseline.getDiscoveryDebts().contains("PY_AUTHZ_INITIALIZATION_EVENT_ORDER_IS_CONDITIONAL_NOT_EFFECTIVE_STARTUP_OR_POLICY_PROOF"));
            for (String mutation : Arrays.asList("MISSING", "EVENTS", "ROOT", "SOURCE", "ASSUMPTIONS", "VERSION")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> recheck = map(observation.get("pythonInitializationRecheck"));
                if ("MISSING".equals(mutation)) observation.remove("pythonInitializationRecheck");
                if ("EVENTS".equals(mutation)) rows(recheck, "scenarios").get(0).put("events", Collections.emptyList());
                if ("ROOT".equals(mutation)) rows(recheck, "scenarios").get(0).put("rootFile", "forged.py");
                if ("SOURCE".equals(mutation)) rows(recheck, "moduleSources").clear();
                if ("ASSUMPTIONS".equals(mutation)) rows(recheck, "scenarios").get(0).put("reasonCodes", Collections.emptyList());
                if ("VERSION".equals(mutation)) recheck.put("version", "python-source-initialization-events/0");
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.initialization.previousFixtureDir", matches = ".+")
    void actualConsumer12RestoresWithoutInitializationButCannotBorrowConsumer13Qualification() throws Exception {
        Fixture fixture = fixture("router-only-cross-file", System.getProperty("authz.python.initialization.previousFixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
            Map<String, Object> observation = previous.getObservations().get(0);
            assertEquals(AuditPythonAuthorizationPlanner.DISCOVERY_VERSION, observation.get("sourceContract"));
            assertFalse(observation.containsKey("pythonInitializationRecheck"));
            AuditScopeDefinition discovery = mapper.readValue(mapper.writeValueAsBytes(previous), AuditScopeDefinition.class);
            discovery.setKind("FLOW_DISCOVERY");
            String selectedEntry = (String) observation.get("entryKey");
            discovery.setEntryKeys(Collections.singletonList(selectedEntry));
            discovery.getObservations().removeIf(candidate -> !selectedEntry.equals(candidate.get("entryKey")));
            assertTrue(AuditPythonAuthorizationPlanner.executableDiscovery(discovery));
            AssessmentValidator.ValidationContext validation = validation(previous);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
            AssessmentValidator.ValidationContext upgraded = validation(previous);
            AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
            assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void sameRootControlStateCannotLoseInstancesMountsOrUnknownStateQualification() throws Exception {
        Fixture fixture = fixture("two-applications", System.getProperty("authz.python.discovery.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            Map<String, Object> projected = map(baseline.getObservations().get(0).get("pythonInitializationControlState"));
            assertEquals(AuditPythonInitializationControlState.VERSION, projected.get("version"));
            assertEquals("PARTIAL", projected.get("status"));
            assertTrue(baseline.getDiscoveryDebts().contains("PY_AUTHZ_INITIALIZATION_CONTROL_STATE_NOT_RUNTIME_PROVIDER_OR_POLICY_PROOF"));
            for (String mutation : Arrays.asList("MISSING", "INSTANCES", "MOUNTS", "ROOT", "BINDING", "ASSUMPTIONS", "VERSION")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> state = map(observation.get("pythonInitializationControlState"));
                Map<String, Object> scenario = rows(state, "scenarios").stream().filter(row -> "bootstrap.py".equals(row.get("rootFile"))).findFirst().get();
                if ("MISSING".equals(mutation)) observation.remove("pythonInitializationControlState");
                if ("INSTANCES".equals(mutation)) rows(scenario, "candidateInstances").clear();
                if ("MOUNTS".equals(mutation)) rows(scenario, "includeCalls").clear();
                if ("ROOT".equals(mutation)) scenario.put("rootFile", "forged.py");
                if ("BINDING".equals(mutation)) state.put("routeBindingDigest", "forged");
                if ("ASSUMPTIONS".equals(mutation)) state.put("reasonCodes", Collections.emptyList());
                if ("VERSION".equals(mutation)) state.put("version", "python-initialization-control-state/0");
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.control-state.previousFixtureDir", matches = ".+")
    void actualConsumer13RestoresWithoutControlStateAndRejectsForcedUpgrade() throws Exception {
        Fixture fixture = fixture("router-only-cross-file", System.getProperty("authz.python.control-state.previousFixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
            Map<String, Object> observation = previous.getObservations().get(0);
            assertEquals(AuditPythonAuthorizationPlanner.INITIALIZATION_VERSION, observation.get("sourceContract"));
            assertTrue(observation.containsKey("pythonInitializationRecheck")); assertFalse(observation.containsKey("pythonInitializationControlState"));
            AssessmentValidator.ValidationContext validation = validation(previous);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            AuditScopeDefinition discovery = mapper.readValue(mapper.writeValueAsBytes(previous), AuditScopeDefinition.class);
            discovery.setKind("FLOW_DISCOVERY");
            String selectedEntry = (String) observation.get("entryKey"); discovery.setEntryKeys(Collections.singletonList(selectedEntry));
            discovery.getObservations().removeIf(candidate -> !selectedEntry.equals(candidate.get("entryKey")));
            assertTrue(AuditPythonAuthorizationPlanner.executableDiscovery(discovery));
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
            AssessmentValidator.ValidationContext upgraded = validation(previous);
            AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
            assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void requestDependencyProjectionCannotLoseItsSelectionOrAssumptionsOnRestore() throws Exception {
        Fixture fixture = fixture("router-only-two-applications", System.getProperty("authz.python.discovery.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            Map<String, Object> request = map(baseline.getObservations().get(0).get("pythonRequestDependencySelection"));
            assertEquals(AuditPythonRequestDependencies.DECLARATION_VERSION, request.get("version"));
            for (String mutation : Arrays.asList("MISSING", "SCENARIOS", "ASSUMPTIONS", "DIGEST", "VERSION")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> projected = map(observation.get("pythonRequestDependencySelection"));
                if ("MISSING".equals(mutation)) observation.remove("pythonRequestDependencySelection");
                if ("SCENARIOS".equals(mutation)) projected.put("scenarios", Collections.emptyList());
                if ("ASSUMPTIONS".equals(mutation)) projected.put("reasonCodes", Collections.emptyList());
                if ("DIGEST".equals(mutation)) projected.put("controlStateDigest", "forged");
                if ("VERSION".equals(mutation)) projected.put("version", "python-observed-request-dependencies/0");
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.request.previousFixtureDir", matches = ".+")
    void actualConsumer14RestoresWithoutRequestSelectionAndCannotBeStronglyUpgraded() throws Exception {
        Fixture fixture = fixture("router-only-cross-file", System.getProperty("authz.python.request.previousFixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
            Map<String, Object> observation = previous.getObservations().get(0);
            assertEquals(AuditPythonAuthorizationPlanner.CONTROL_STATE_VERSION, observation.get("sourceContract"));
            assertTrue(observation.containsKey("pythonInitializationControlState"));
            assertFalse(observation.containsKey("pythonRequestDependencySelection"));
            AssessmentValidator.ValidationContext validation = validation(previous);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            AuditScopeDefinition discovery = mapper.readValue(mapper.writeValueAsBytes(previous), AuditScopeDefinition.class);
            discovery.setKind("FLOW_DISCOVERY");
            String selectedEntry = (String) observation.get("entryKey"); discovery.setEntryKeys(Collections.singletonList(selectedEntry));
            discovery.getObservations().removeIf(candidate -> !selectedEntry.equals(candidate.get("entryKey")));
            assertTrue(AuditPythonAuthorizationPlanner.executableDiscovery(discovery));
            observation.put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
            AssessmentValidator.ValidationContext upgraded = validation(previous);
            AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
            assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    private String pythonContract(PythonAuthorizationFacts facts) {
        return PythonAuthorizationFacts.SCHEMA_V5.equals(facts.getSchemaVersion()) ? AuditPythonAuthorizationPlanner.VERSION
                : PythonAuthorizationFacts.SCHEMA_V4.equals(facts.getSchemaVersion()) ? AuditPythonAuthorizationPlanner.ASSEMBLY_VERSION
                : PythonAuthorizationFacts.SCHEMA_V3.equals(facts.getSchemaVersion()) ? AuditPythonAuthorizationPlanner.DEPENDENCY_VERSION
                : PythonAuthorizationFacts.SCHEMA_V2.equals(facts.getSchemaVersion()) ? AuditPythonAuthorizationPlanner.VALUE_VERSION : AuditPythonAuthorizationPlanner.LEGACY_VERSION;
    }

    private Fixture fixture(String variant, String directory) throws Exception {
        Fixture fixture = new Fixture(); fixture.directory = Paths.get(directory, variant);
        Map<String, Object> envelope = mapper.readValue(fixture.directory.resolve("worker-result.json").toFile(), Map.class);
        Map<String, Object> worker = PythonFactMapper.extractFacts(envelope); AnalysisResult result = PythonFactMapper.toResult("actual-python", worker);
        assertNotNull(result.getBusinessRelationFacts());
        fixture.facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        fixture.context = new AuditRunContext(); fixture.context.setSnapshotId(3L); fixture.context.setProjectId(7L); fixture.context.setArtifactRef(fixture.directory.resolve("source.zip").toString());
        fixture.context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(fixture.context.getArtifactRef()))));
        fixture.context.setOwnerKind("ENTRY_PATROL"); fixture.context.setOwnerId(11L); fixture.context.setInventoryVersion("inventory/2"); fixture.context.setExtractorVersion("python-authz/1"); fixture.context.setFactsDigest("facts"); fixture.context.setPolicyDigest("policy"); fixture.context.setConfigDigest("config"); fixture.context.setModelFingerprint("scripted"); fixture.context.setPromptDigest("prompt"); fixture.context.setSkillDigest("skills"); fixture.context.setToolsetDigest("tools"); fixture.context.setEvaluationMode("mock");
        fixture.facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", fixture.context.getArtifactSha256(), true));
        fixture.entries = new ArrayList<EntryVariant>();
        for (EntryRecord entry : FactsRouteEntryNormalizer.normalize(rows(worker, "routes"), rows(worker, "symbols"), "python", "FASTAPI")) fixture.entries.add(EntryVariant.from(3L, entry));
        fixture.boundaries = new ArrayList<SourceMethodBoundary>();
        for (Map<String, Object> node : rows(fixture.facts, "nodes")) if (node.get("sourceBoundary") instanceof Map) fixture.boundaries.add(mapper.convertValue(node.get("sourceBoundary"), SourceMethodBoundary.class));
        return fixture;
    }
    private List<AuditScopeDefinition> scopes(Fixture fixture, ProjectArchiveSession session) {
        List<AuditScopeDefinition> result = new ArrayList<AuditScopeDefinition>();
        for (AuditPlanUnit unit : AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts)) if (unit.getScopeDefinition().getResourceCandidate() != null && unit.getScopeDefinition().getResourceCandidate().startsWith("python-sa:")) result.add(unit.getScopeDefinition());
        return result;
    }
    private AuditScopeDefinition scope(Fixture fixture, ProjectArchiveSession session) {
        Set<String> debts = new TreeSet<String>();
        List<AuditPlanUnit> units = AuditPythonAuthorizationPlanner.plan(fixture.context, fixture.facts, session, fixture.entries, debts);
        assertFalse(units.isEmpty(), "No Python scope: " + debts);
        return units.get(0).getScopeDefinition();
    }
    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) { AssessmentValidator.ValidationContext result = new AssessmentValidator.ValidationContext(); result.setScope(scope.unitKey()); AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects"); result.getRequiredClaims().add(claim); return result; }
    private class Fixture {
        Path directory; AuditRunContext context; Map<String, Object> facts; List<EntryVariant> entries; List<SourceMethodBoundary> boundaries;
        ProjectArchiveSession open() throws Exception { return ProjectArchiveSession.openSnapshot(context, null, boundaries); }
        PythonAuthorizationFacts business() { return AuditPythonAuthorizationPlanner.decode(facts.get(AuditWorkerFacts.BUSINESS_FACTS)); }
    }
    @Test
    @EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void declarationSourceModeAndSelectedProviderCannotBeForgedOnRestore() throws Exception {
        Fixture fixture = fixture("router-only-cross-file", System.getProperty("authz.python.discovery.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("MISSING", "SCENARIOS", "MODE", "DIGEST", "SELECTED")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> declarations = map(observation.get("pythonDependencyDeclarationRecheck"));
                if ("MISSING".equals(mutation)) observation.remove("pythonDependencyDeclarationRecheck");
                if ("SCENARIOS".equals(mutation)) declarations.put("scenarios", Collections.emptyList());
                if ("MODE".equals(mutation)) declarations.put("annotationEvaluationHypothesis", "ACTUAL_RUNTIME_PROVEN");
                if ("DIGEST".equals(mutation)) declarations.put("initializationDigest", "forged");
                if ("SELECTED".equals(mutation)) {
                    int altered = 0;
                    for (Object root : (List<?>) map(observation.get("pythonRequestDependencySelection")).get("scenarios"))
                        for (Object application : (List<?>) map(root).get("applicationGraphs"))
                            for (Object edge : (List<?>) map(application).get("dependencies")) if (map(edge).get("selectedDefinitionSequence") instanceof Number) {
                                map(edge).put("selectedDefinitionSequence", 0); altered++;
                            }
                    assertTrue(altered > 0);
                }
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.declarations.previousFixtureDir", matches = ".+")
    void actualConsumer15RestoresItsOriginalRequestContractAndRejectsStrongUpgrade() throws Exception {
        int verified = 0;
        try (DirectoryStream<Path> directories = Files.newDirectoryStream(Paths.get(System.getProperty("authz.python.declarations.previousFixtureDir")))) {
            for (Path directory : directories) {
                if (!Files.isRegularFile(directory.resolve("server-flow-scope.json"))) continue;
                Fixture fixture = fixture(directory.getFileName().toString(), System.getProperty("authz.python.declarations.previousFixtureDir"));
                try (ProjectArchiveSession session = fixture.open()) {
                    AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
                    for (Map<String, Object> observation : previous.getObservations()) {
                        assertEquals(AuditPythonAuthorizationPlanner.REQUEST_VERSION, observation.get("sourceContract"));
                        assertEquals(AuditPythonRequestDependencies.VERSION, map(observation.get("pythonRequestDependencySelection")).get("version"));
                        assertFalse(observation.containsKey("pythonDependencyDeclarationRecheck"));
                    }
                    AssessmentValidator.ValidationContext validation = validation(previous);
                    AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
                    assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
                    AuditScopeDefinition discovery = mapper.readValue(mapper.writeValueAsBytes(previous), AuditScopeDefinition.class);
                    discovery.setKind("FLOW_DISCOVERY");
                    String selectedEntry = (String) previous.getObservations().get(0).get("entryKey");
                    discovery.setEntryKeys(Collections.singletonList(selectedEntry));
                    discovery.getObservations().removeIf(candidate -> !selectedEntry.equals(candidate.get("entryKey")));
                    assertTrue(AuditPythonAuthorizationPlanner.executableDiscovery(discovery));
                    previous.getObservations().get(0).put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
                    AssessmentValidator.ValidationContext upgraded = validation(previous);
                    AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
                    assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
                }
                verified++;
            }
        }
        assertEquals(21, verified);
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void operationUsePathsRelationsAndBindingsCannotBeForgedOnRestore() throws Exception {
        Fixture fixture = fixture("router-only-cross-file", System.getProperty("authz.python.discovery.fixtureDir"));
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition baseline = scope(fixture, session);
            for (String mutation : Arrays.asList("MISSING", "USES", "DIGEST", "PATH", "RELATION", "BINDING")) {
                AuditScopeDefinition changed = mapper.readValue(mapper.writeValueAsBytes(baseline), AuditScopeDefinition.class);
                Map<String, Object> observation = changed.getObservations().get(0);
                Map<String, Object> uses = map(observation.get("pythonOperationDependencyUses"));
                assertEquals("PARTIAL", uses.get("status"));
                if ("MISSING".equals(mutation)) observation.remove("pythonOperationDependencyUses");
                if ("USES".equals(mutation)) uses.put("operandUses", Collections.emptyList());
                if ("DIGEST".equals(mutation)) uses.put("controlDigest", "forged");
                if (Arrays.asList("PATH", "RELATION", "BINDING").contains(mutation)) {
                    Map<String, Object> use = rows(uses, "operandUses").stream().filter(candidate -> "user".equals(candidate.get("parameterName"))).findFirst().get();
                    if ("PATH".equals(mutation)) use.put("parameterPath", Arrays.asList("tenant_id"));
                    if ("RELATION".equals(mutation)) use.put("relation", "TRUSTED_SUBJECT_PROVEN");
                    if ("BINDING".equals(mutation)) rows(use, "dependencyBindings").get(0).put("selectedDefinitionSequence", 0);
                }
                AssessmentValidator.ValidationContext validation = validation(changed);
                AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.python.operation-uses.previousFixtureDir", matches = ".+")
    void actualConsumer16RestoresWithoutOperationUseRelationsAndRejectsStrongUpgrade() throws Exception {
        int verified = 0;
        try (DirectoryStream<Path> directories = Files.newDirectoryStream(Paths.get(System.getProperty("authz.python.operation-uses.previousFixtureDir")))) {
            for (Path directory : directories) {
                if (!Files.isRegularFile(directory.resolve("server-flow-scope.json"))) continue;
                Fixture fixture = fixture(directory.getFileName().toString(), System.getProperty("authz.python.operation-uses.previousFixtureDir"));
                try (ProjectArchiveSession session = fixture.open()) {
                    AuditScopeDefinition previous = mapper.readValue(fixture.directory.resolve("server-flow-scope.json").toFile(), AuditScopeDefinition.class);
                    for (Map<String, Object> observation : previous.getObservations()) {
                        assertEquals(AuditPythonAuthorizationPlanner.DECLARATION_VERSION, observation.get("sourceContract"));
                        assertEquals(AuditPythonRequestDependencies.DECLARATION_VERSION, map(observation.get("pythonRequestDependencySelection")).get("version"));
                        assertFalse(observation.containsKey("pythonOperationDependencyUses"));
                    }
                    AssessmentValidator.ValidationContext validation = validation(previous);
                    AuditClaimSourceRequirements.bind(validation, fixture.entries, previous, session);
                    assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
                    AuditScopeDefinition discovery = mapper.readValue(mapper.writeValueAsBytes(previous), AuditScopeDefinition.class); discovery.setKind("FLOW_DISCOVERY");
                    String selectedEntry = (String) previous.getObservations().get(0).get("entryKey"); discovery.setEntryKeys(Collections.singletonList(selectedEntry));
                    discovery.getObservations().removeIf(candidate -> !selectedEntry.equals(candidate.get("entryKey")));
                    assertTrue(AuditPythonAuthorizationPlanner.executableDiscovery(discovery));
                    previous.getObservations().get(0).put("sourceContract", AuditPythonAuthorizationPlanner.VERSION);
                    AssessmentValidator.ValidationContext upgraded = validation(previous);
                    AuditClaimSourceRequirements.bind(upgraded, fixture.entries, previous, session);
                    assertTrue(upgraded.getSourceRequirements().values().stream().anyMatch(target -> "PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
                }
                verified++;
            }
        }
        assertEquals(21, verified);
    }

    @SuppressWarnings("unchecked") private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> value, String name) { return (List<Map<String, Object>>) value.get(name); }
}
