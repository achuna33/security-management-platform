package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.node.NodeFactMapper;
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

@EnabledIfSystemProperty(named = "authz.node.fixtureDir", matches = ".+")
class AuditNodeAuthorizationPlannerTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualProductionMapperPreservesFactsAndMountVariantsThroughFrozenSourceBindings() throws Exception {
        Fixture fixture = fixture("base");
        assertEquals(4, fixture.entries.size()); assertEquals(1, fixture.business().getResources().size());
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); assertEquals("FLOW", scope.getKind());
            assertEquals(4, scope.getEntryKeys().size()); assertEquals(4, scope.getObservations().size());
            assertTrue(scope.getDiscoveryDebts().contains("NODE_AUTHZ_RUNTIME_INSTANCE_SUBJECT_TENANT_POLICY_AND_CONTROL_EFFECT_UNRESOLVED"));
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class); restored.validate(3L);
            assertEquals(scope.unitKey(), restored.unitKey());
            AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, restored, session);
            assertTrue(validation.getSourceRequirements().size() >= 10);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            SourceEvidenceBundle complete = session.readEntryRange("orders.ts", 1, 1, Integer.MAX_VALUE, 24000);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> target.coveredBy(complete)));
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-flow-scope.json").toFile(), restored);
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            assertFalse(mapper.writeValueAsString(scope).contains("AST_RECHECKED"));
        }
    }

    @Test
    void realUnicodeCommonjsAndMultipleClientsKeepSeparateSourceCandidates() throws Exception {
        for (String variant : Arrays.asList("coordinates", "commonjs", "multiple-clients")) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                List<AuditScopeDefinition> scopes = scopes(fixture, session);
                assertEquals("multiple-clients".equals(variant) ? 2 : 1, scopes.size(), variant);
                for (AuditScopeDefinition scope : scopes) {
                    AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
                    assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant);
                }
            }
        }
    }

    @Test
    void actualWrongImportsRewrittenBindingsAndDynamicRegistrationsDoNotProduceFalseResourceScopes() throws Exception {
        for (String variant : Arrays.asList("wrong-import", "rewritten", "dynamic", "nested-registration")) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                assertTrue(scopes(fixture, session).isEmpty(), variant);
                assertTrue(AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts).stream()
                        .map(AuditPlanUnit::getScopeDefinition).flatMap(scope -> scope.getDiscoveryDebts().stream()).anyMatch(debt -> debt.startsWith("NODE_AUTHZ_")), variant);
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
                assertTrue(AuditNodeAuthorizationPlanner.plan(fixture.context, fixture.facts, session, fixture.entries, debts).isEmpty(), mutation);
                assertTrue(debts.contains("NODE_AUTHZ_FACTS_CONTRACT_INVALID"), mutation);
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
                Map<String, Object> observed = changed.getObservations().get(0); Map<String, Object> operation = map(observed.get("nodeOperation"));
                if ("HASH".equals(mutation)) map(operation.get("source")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                if ("RANGE".equals(mutation)) map(operation.get("argumentSource")).put("endColumnExclusive", 9999);
                if ("OWNER".equals(mutation)) map(observed.get("nodeRoute")).put("path", "/different");
                if ("RESOURCE".equals(mutation)) operation.put("resourceId", "node-prisma:" + String.join("", Collections.nCopies(64, "0")));
                if ("VERSION".equals(mutation)) observed.put("sourceContract", "unsupported/1");
                if ("FLOAT".equals(mutation)) operation.put("handlerLine", 1.0);
                AssessmentValidator.ValidationContext validation = validation(changed); AuditClaimSourceRequirements.bind(validation, fixture.entries, changed, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "NODE_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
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
        for (String variant : Arrays.asList("base", "single", "commonjs")) execute(variant);
    }

    @Test
    void middlewareOrderSpreadAndAwaitStateRemainFactsRatherThanSafetyProofs() throws Exception {
        Fixture ordered = fixture("middleware-order");
        assertEquals(0, ordered.business().getRoutes().stream().filter(route -> "GET".equals(route.getMethod())).findFirst().get().getMiddlewareSources().size());
        assertEquals(2, ordered.business().getRoutes().stream().filter(route -> "POST".equals(route.getMethod())).findFirst().get().getMiddlewareSources().size());
        Fixture spread = fixture("spread"); assertTrue(spread.business().getDiscoveryDebts().stream().anyMatch(debt -> debt.startsWith("OPERATION_PROPERTY_OVERRIDE_UNRESOLVED")));
        Fixture notAwaited = fixture("not-awaited"); assertTrue(notAwaited.business().getOperations().stream().noneMatch(NodeAuthorizationFacts.Operation::getAwaited));
        try (ProjectArchiveSession session = notAwaited.open()) {
            assertTrue(scope(notAwaited, session).getDiscoveryDebts().stream().anyMatch(debt -> debt.contains("CONTROL_EFFECT_UNRESOLVED")));
        }
    }

    @Test
    void actualObjectConstraintPairChangesTheDeliveredWhereSourceWithoutPretendingSemanticClosure() throws Exception {
        Fixture before = fixture("base"); Fixture after = fixture("object-fixed");
        assertNotEquals(before.context.getArtifactSha256(), after.context.getArtifactSha256());
        for (Fixture fixture : Arrays.asList(before, after)) try (ProjectArchiveSession session = fixture.open()) {
            NodeAuthorizationFacts.Operation read = fixture.business().getOperations().stream().filter(operation -> "read".equals(operation.getHandlerName())).findFirst().get();
            BusinessRelationFacts.Source where = read.getWhereSource();
            byte[] bytes = Files.readAllBytes(fixture.directory.resolve("project/orders.ts"));
            String fragment = new String(Arrays.copyOfRange(bytes, where.getByteStart(), where.getByteEndExclusive()), java.nio.charset.StandardCharsets.UTF_8);
            assertEquals(fixture == after, fragment.contains("ownerId: req.user.id"));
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
            Set<String> debts = new TreeSet<String>(); List<AuditPlanUnit> units = AuditNodeAuthorizationPlanner.plan(fixture.context, fixture.facts, session, variants, debts);
            assertEquals(2, units.size()); assertEquals(12, units.get(0).getScopeDefinition().getEntryKeys().size()); assertEquals(1, units.get(1).getScopeDefinition().getEntryKeys().size());
            Map<String, Object> raw = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS)); Map<String, Object> baseline = rows(raw, "operations").get(0);
            List<Map<String, Object>> operations = new ArrayList<Map<String, Object>>();
            for (int index = 0; index < 1000; index++) {
                Map<String, Object> operation = new LinkedHashMap<String, Object>(baseline); operation.put("operationId", "node-prisma-op:" + AuditRunContext.digest(index)); operations.add(operation);
            }
            raw.put("operations", operations);
            units = AuditNodeAuthorizationPlanner.plan(fixture.context, fixture.facts, session, fixture.entries, new TreeSet<String>());
            assertEquals(960, units.get(0).getScopeDefinition().getObservations().size());
            assertTrue(units.get(0).getScopeDefinition().getDiscoveryDebts().contains("NODE_AUTHZ_OBSERVATION_LIMIT"));
        }
    }

    private void execute(String variant) throws Exception {
        Fixture fixture = fixture(variant); AuditScopeDefinition flow;
        try (ProjectArchiveSession session = fixture.open()) { flow = scope(fixture, session); }
        if (flow.getEntryKeys().size() == 1) assertTrue(AuditNodeAuthorizationPlanner.executableDiscovery(flow));
        EvidenceSnapshotBuilder snapshots = mock(EvidenceSnapshotBuilder.class); AuditPlanService plans = mock(AuditPlanService.class);
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot(); snapshot.setId(3L); snapshot.setProjectId(7L); snapshot.setState("READY"); snapshot.setArtifactRef(fixture.context.getArtifactRef()); snapshot.setArtifactSha256(fixture.context.getArtifactSha256());
        snapshot.setFactsJson(mapper.writeValueAsString(fixture.facts)); snapshot.setFactsDigest(AuditRunContext.digest(fixture.facts)); snapshot.setEntriesJson(mapper.writeValueAsString(fixture.entries));
        when(snapshots.requireReady(7L, 3L)).thenReturn(snapshot);
        SkillEngineConfigService configurations = mock(SkillEngineConfigService.class); SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SkillEngineConfig configuration = new SkillEngineConfig(); configuration.setSkillMaxTokens(1000); when(configurations.get()).thenReturn(configuration);
        SharedModelConfig model = new SharedModelConfig(); model.setOk(true); model.setProtocol(LlmProtocol.OPENAI_COMPATIBLE); model.setModel("node-scripted"); when(resolver.resolve(null, null, null)).thenReturn(model);
        SkillEngineInvoker invoker = new SkillEngineInvoker(configurations, null, resolver); SkillEngineInvoker.FrozenAuditModel frozen = invoker.freezeAuditModel(null, null, null);
        AuditUnitExecutionService service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), invoker, mapper, mock(AuditBudgetService.class));
        AuditUnitExecutionService.ExecutionPolicy policy = new AuditUnitExecutionService.ExecutionPolicy(); policy.setMaxTurns(3);
        AuditRunContext context = service.prepareContext(7L, "ENTRY_PATROL", 11L, 3L, frozen, policy); context.setPlanId(17L);
        AuditUnitLease lease = new AuditUnitLease(); lease.setProjectId(7L); lease.setPlanId(17L); lease.setPlanUnitId(21L); lease.setAttemptNo(1); lease.setUnitKey(flow.unitKey()); lease.setRunFingerprint(context.fingerprint()); lease.setLeaseOwner("node-test"); lease.setLeaseEpoch(1);
        when(plans.frozenScope(context, 21L, flow.unitKey())).thenReturn(flow); when(plans.finish(eq(context), eq(lease), any(AuditUnitAssessment.class))).thenReturn(55L);
        AtomicInteger turns = new AtomicInteger(); String filename = "commonjs".equals(variant) ? "orders.js" : "orders.ts";
        service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(), (messages, definitions) -> {
            try {
                JsonNode input = mapper.readTree(messages.get(1).getContent()); assertTrue(input.path("flow").toString().contains(AuditNodeAuthorizationPlanner.KIND));
                assertTrue(input.path("sourceRequirements").size() > 3);
                AuditLlmResult response = new AuditLlmResult();
                if (turns.incrementAndGet() == 1) response.setToolCalls(Collections.singletonList(new AuditLlmToolCall("node-read", "read_source_file", "{\"path\":\"" + filename + "\"}")));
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
        assertTrue(assessment.getDebts().stream().anyMatch(debt -> debt.getKind().startsWith("NODE_AUTHZ_")));
        mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("actual-assessment.json").toFile(), assessment);
    }

    private Fixture fixture(String variant) throws Exception {
        Fixture fixture = new Fixture(); fixture.directory = Paths.get(System.getProperty("authz.node.fixtureDir"), variant);
        Map<String, Object> envelope = mapper.readValue(fixture.directory.resolve("worker-result.json").toFile(), Map.class);
        Map<String, Object> worker = NodeFactMapper.extractFacts(envelope); AnalysisResult result = NodeFactMapper.toResult("actual-node", worker);
        assertNotNull(result.getBusinessRelationFacts());
        fixture.facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        fixture.context = new AuditRunContext(); fixture.context.setSnapshotId(3L); fixture.context.setProjectId(7L); fixture.context.setArtifactRef(fixture.directory.resolve("source.zip").toString());
        fixture.context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(fixture.context.getArtifactRef()))));
        fixture.context.setOwnerKind("ENTRY_PATROL"); fixture.context.setOwnerId(11L); fixture.context.setInventoryVersion("inventory/2"); fixture.context.setExtractorVersion("node-authz/1"); fixture.context.setFactsDigest("facts"); fixture.context.setPolicyDigest("policy"); fixture.context.setConfigDigest("config"); fixture.context.setModelFingerprint("scripted"); fixture.context.setPromptDigest("prompt"); fixture.context.setSkillDigest("skills"); fixture.context.setToolsetDigest("tools"); fixture.context.setEvaluationMode("mock");
        fixture.facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", fixture.context.getArtifactSha256(), true));
        fixture.entries = new ArrayList<EntryVariant>();
        for (EntryRecord entry : FactsRouteEntryNormalizer.normalize(rows(worker, "routes"), rows(worker, "symbols"), "javascript", "EXPRESS")) fixture.entries.add(EntryVariant.from(3L, entry));
        fixture.boundaries = new ArrayList<SourceMethodBoundary>();
        for (Map<String, Object> node : rows(fixture.facts, "nodes")) if (node.get("sourceBoundary") instanceof Map) fixture.boundaries.add(mapper.convertValue(node.get("sourceBoundary"), SourceMethodBoundary.class));
        return fixture;
    }
    private List<AuditScopeDefinition> scopes(Fixture fixture, ProjectArchiveSession session) {
        List<AuditScopeDefinition> result = new ArrayList<AuditScopeDefinition>();
        for (AuditPlanUnit unit : AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts)) if (unit.getScopeDefinition().getResourceCandidate() != null && unit.getScopeDefinition().getResourceCandidate().startsWith("node-prisma:")) result.add(unit.getScopeDefinition());
        return result;
    }
    private AuditScopeDefinition scope(Fixture fixture, ProjectArchiveSession session) { return scopes(fixture, session).stream().findFirst().orElseThrow(() -> new AssertionError("No Node scope")); }
    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) { AssessmentValidator.ValidationContext result = new AssessmentValidator.ValidationContext(); result.setScope(scope.unitKey()); AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects"); result.getRequiredClaims().add(claim); return result; }
    private class Fixture {
        Path directory; AuditRunContext context; Map<String, Object> facts; List<EntryVariant> entries; List<SourceMethodBoundary> boundaries;
        ProjectArchiveSession open() throws Exception { return ProjectArchiveSession.openSnapshot(context, null, boundaries); }
        NodeAuthorizationFacts business() { return AuditNodeAuthorizationPlanner.decode(facts.get(AuditWorkerFacts.BUSINESS_FACTS)); }
    }
    @SuppressWarnings("unchecked") private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> value, String name) { return (List<Map<String, Object>>) value.get(name); }
}
