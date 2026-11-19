package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.repository.AuditEvidenceSnapshotRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AuditBusinessRelationGraphTest {
    @TempDir Path directory;
    private final ObjectMapper mapper = new ObjectMapper();
    private static final String SOURCE = "class Order { Long id; }\ninterface ReadRepository {}\ninterface WriteRepository {}\n"
            + "class Handler { ReadRepository first; WriteRepository second;\n"
            + " Object read(Long id) { return first.findById(id); }\n"
            + " void write(Order order) { second.save(order); }\n}";

    @Test
    void distinctReceiversWithExplicitSharedEntityBecomeFlowCandidatesNotKeyOrConnectionProof() throws Exception {
        fixture(SOURCE);
        Map<String, Object> facts = facts();
        try (ProjectArchiveSession session = session()) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context(), facts, session);
            assertEquals(1, graph.resources.size()); assertEquals(2, graph.byMethod.size());
            List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(context(), session, entries(), facts);
            AuditScopeDefinition scope = planned.stream().map(AuditPlanUnit::getScopeDefinition)
                    .filter(value -> "FLOW".equals(value.getKind())).findFirst().orElseThrow(AssertionError::new);
            assertTrue(scope.getResourceCandidate().startsWith("entity-candidate:"));
            assertEquals(2, scope.getEntryKeys().size());
            assertEquals(2, scope.getObservations().stream().filter(value -> "DECLARED_REPOSITORY_ENTITY_OPERATION".equals(value.get("kind"))).count());
            assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_CONNECTION_KEY_AND_POLICY_UNRESOLVED"));
            assertTrue(planned.stream().anyMatch(value -> "FLOW_DISCOVERY".equals(value.getScopeDefinition().getKind())));
            List<EntryVariant> reversed = entries(); Collections.reverse(reversed);
            assertEquals(AuditRunContext.digest(planned), AuditRunContext.digest(AuditFlowScopePlanner.plan(context(), session, reversed, facts)));
        }
    }

    @Test
    void receiverFlowsAlsoCarryKnownResourceDeclarationsAndTheirSourceObligations() throws Exception {
        fixture(SOURCE);
        List<EntryVariant> variants = entries();
        EntryRecord mounted = mapper.convertValue(variants.get(0).getLegacyEntry(), EntryRecord.class);
        mounted.setRoute("/mounted/read"); variants.set(1, EntryVariant.from(3L, mounted));
        try (ProjectArchiveSession session = session()) {
            List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(context(), session, variants, facts());
            List<AuditScopeDefinition> scopes = planned.stream().map(AuditPlanUnit::getScopeDefinition)
                    .filter(scope -> "FLOW".equals(scope.getKind())).collect(java.util.stream.Collectors.toList());
            assertTrue(scopes.size() >= 2);
            assertTrue(scopes.stream().anyMatch(scope -> !scope.getResourceCandidate().startsWith("entity-candidate:")));
            for (AuditScopeDefinition scope : scopes) {
                assertEquals(AuditScopeDefinition.VERSION, scope.getVersion());
                assertEquals(2, scope.getObservations().stream().filter(row -> "DECLARED_REPOSITORY_ENTITY_OPERATION".equals(row.get("kind"))).count());
                AssessmentValidator.ValidationContext validation = new AssessmentValidator.ValidationContext();
                validation.setScope(scope.unitKey());
                AuditUnitAssessment.Claim relation = new AuditUnitAssessment.Claim(); relation.setClaimId("relation");
                relation.setSubjectRef("flow-execution-subjects"); validation.getRequiredClaims().add(relation);
                AuditClaimSourceRequirements.bind(validation, variants, scope, session);
                assertEquals(3, validation.getSourceRequirements().size());
                assertEquals(3, validation.getClaimSourceRequirements().get("relation").size());
                assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_CONNECTION_KEY_AND_POLICY_UNRESOLVED"));
            }
        }
    }

    @Test
    void missingUnboundWrongVersionAndClaimedCompleteFactsCannotCreateResolvedGraph() throws Exception {
        fixture(SOURCE);
        try (ProjectArchiveSession session = session()) {
            Map<String, Object> facts = facts(); facts.remove("_snapshotSourceBinding");
            assertTrue(AuditBusinessRelationGraph.assemble(context(), facts, session).byMethod.isEmpty());
            facts = facts(); facts.remove(AuditWorkerFacts.BUSINESS_FACTS);
            assertTrue(AuditBusinessRelationGraph.assemble(context(), facts, session).debts.contains("BUSINESS_FACTS_UNAVAILABLE"));
            for (String key : Arrays.asList("schemaVersion", "adapterVersion", "completeness")) {
                facts = facts(); business(facts).put(key, "COMPLETE");
                assertTrue(AuditBusinessRelationGraph.assemble(context(), facts, session).byMethod.isEmpty());
            }
        }
    }

    @Test
    void legacyReceiverFlowsCannotBypassKnownUnresolvedResourceRelations() throws Exception {
        fixture(SOURCE);
        List<EntryVariant> variants = entries();
        EntryRecord mounted = mapper.convertValue(variants.get(0).getLegacyEntry(), EntryRecord.class);
        mounted.setRoute("/another-mount"); variants.set(1, EntryVariant.from(3L, mounted));
        try (ProjectArchiveSession session = session()) {
            List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(context(), session, variants, facts());
            long flows = planned.stream().filter(value -> "FLOW".equals(value.getScopeDefinition().getKind())).count();
            assertEquals(2, flows);
            assertTrue(planned.stream().filter(value -> "FLOW".equals(value.getScopeDefinition().getKind()))
                    .allMatch(value -> value.getScopeDefinition().getDiscoveryDebts().contains("BUSINESS_RESOURCE_CONNECTION_KEY_AND_POLICY_UNRESOLVED")));
        }
    }

    @Test
    void changedHashByteBoundsCoordinatesOrPathFailClosedAndCannotRelabelAnotherMethod() throws Exception {
        fixture(SOURCE);
        try (ProjectArchiveSession session = session()) {
            for (String field : Arrays.asList("sourceSha256", "byteStart", "line", "file")) {
                Map<String, Object> facts = facts(); Map<String, Object> anchor = source(firstOperation(facts));
                anchor.put(field, "sourceSha256".equals(field) ? String.join("", Collections.nCopies(64, "0"))
                        : "file".equals(field) ? "../escape.java" : -1);
                AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context(), facts, session);
                assertEquals(1, graph.byMethod.size(), field);
                assertFalse(graph.debts.isEmpty());
            }
            Map<String, Object> facts = facts();
            firstOperation(facts).put("methodName", "write"); firstOperation(facts).put("methodLine", 6);
            assertEquals(1, AuditBusinessRelationGraph.assemble(context(), facts, session).byMethod.size());
        }
    }

    @Test
    void duplicateResourceAndOperationIdentitiesAreNotResolvedByFirstMatch() throws Exception {
        fixture(SOURCE);
        try (ProjectArchiveSession session = session()) {
            Map<String, Object> facts = facts();
            rows(business(facts), "resources").add(new LinkedHashMap<String, Object>(rows(business(facts), "resources").get(0)));
            assertTrue(AuditBusinessRelationGraph.assemble(context(), facts, session).byMethod.isEmpty());
            facts = facts(); rows(business(facts), "operations").add(new LinkedHashMap<String, Object>(firstOperation(facts)));
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context(), facts, session);
            assertEquals(1, graph.byMethod.size());
            assertTrue(graph.debts.contains("BUSINESS_OPERATION_ID_INVALID_OR_AMBIGUOUS"));
        }
    }

    @Test
    void connectionClaimsOversizedInputsAndMissingRequiredFieldsRemainDebt() throws Exception {
        fixture(SOURCE);
        try (ProjectArchiveSession session = session()) {
            Map<String, Object> facts = facts(); rows(business(facts), "resources").get(0).put("connectionResolution", "RESOLVED");
            assertTrue(AuditBusinessRelationGraph.assemble(context(), facts, session).byMethod.isEmpty());
            facts = facts(); business(facts).put("operations", Collections.nCopies(10001, Collections.emptyMap()));
            assertTrue(AuditBusinessRelationGraph.assemble(context(), facts, session).debts.contains("BUSINESS_FACTS_INPUT_LIMIT_OR_INVALID"));
            facts = facts(); firstOperation(facts).put("resourceId", null);
            assertEquals(1, AuditBusinessRelationGraph.assemble(context(), facts, session).byMethod.size());
        }
    }

    @Test
    void byteRangeMetadataCannotBecomeToolDeliveryAndRejectsCharacterInterior() throws Exception {
        fixture(SOURCE + " // 订单😀\n");
        try (ProjectArchiveSession session = session()) {
            int start = (SOURCE + " // ").getBytes(StandardCharsets.UTF_8).length;
            SourceEvidenceBundle metadata = session.readEntryByteRange("Handler.java", start, start + 6, 1);
            assertEquals("FOUND", metadata.getResolution()); assertTrue(metadata.isTruncated());
            EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
            assertFalse(ledger.getTrustedReceipts().containsKey(metadata.getDeliveryReceiptId()));
            assertTrue(ledger.getFinalInputReceiptIds().isEmpty()); assertEquals("UNKNOWN", metadata.getExtent());
            assertEquals("ERROR", session.readEntryByteRange("Handler.java", start + 1, start + 6, 1).getResolution());
            assertEquals(-1, session.sourceEntrySize("../escape.java"));
        }
    }

    @Test
    void fullFileVerificationWorkIsBoundedAndPreservesReadLimitDebt() throws Exception {
        fixture(SOURCE);
        try (ProjectArchiveSession session = session()) {
            ProjectArchiveSession limited = spy(session);
            doReturn(16L * 1024 * 1024).when(limited).sourceEntrySize(anyString());
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context(), facts(), limited);
            assertEquals(1, graph.byMethod.size());
            assertTrue(graph.debts.contains("BUSINESS_FACT_SOURCE_READ_LIMIT"));
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.java.business.fixtureDir", matches = ".+")
    void actualJava17WorkerDtoFreezesAndProducesJava8FlowThroughProductionInventory() throws Exception {
        productionInventory(Paths.get(System.getProperty("authz.java.business.fixtureDir")), false);
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.java.values.fixtureDir", matches = ".+")
    void actualValueWorkerDtoFreezesAndProducesValueScopesThroughProductionInventory() throws Exception {
        productionInventory(Paths.get(System.getProperty("authz.java.values.fixtureDir")), true);
    }

    private void productionInventory(Path worker, boolean valueGraph) throws Exception {
        productionInventory(worker, valueGraph, false);
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.java.controls.fixtureDir", matches = ".+")
    void actualControlWorkerDtoFreezesAndProducesRecheckedControlsThroughProductionInventory() throws Exception {
        productionInventory(Paths.get(System.getProperty("authz.java.controls.fixtureDir")), false, true);
    }

    private void productionInventory(Path worker, boolean valueGraph, boolean controlGraph) throws Exception {
        productionInventory(worker, valueGraph, controlGraph, false);
    }

    @Test
    @EnabledIfSystemProperty(named = "authz.java.inputs.fixtureDir", matches = ".+")
    void actualInputWorkerDtoFreezesAndProducesIndependentlyRecheckedValueBindings() throws Exception {
        productionInventory(Paths.get(System.getProperty("authz.java.inputs.fixtureDir")), false, true, true);
    }

    private void productionInventory(Path worker, boolean valueGraph, boolean controlGraph, boolean inputGraph) throws Exception {
        AnalysisResult produced = mapper.readValue(worker.resolve("worker-result.json").toFile(), AnalysisResult.class);
        assertEquals(inputGraph ? "java-analysis-worker-0.20.0" : controlGraph ? "java-analysis-worker-0.19.0" : valueGraph ? "java-analysis-worker-0.18.0" : "java-analysis-worker-0.17.0", produced.getAnalyzerVersion());
        assertNotNull(produced.getBusinessRelationFacts());
        AuditEvidenceSnapshotRepository repository = mock(AuditEvidenceSnapshotRepository.class);
        List<AuditEvidenceSnapshot> saved = new ArrayList<AuditEvidenceSnapshot>();
        when(repository.saveAndFlush(any(AuditEvidenceSnapshot.class))).thenAnswer(invocation -> {
            AuditEvidenceSnapshot snapshot = invocation.getArgument(0); if (snapshot.getId() == null) snapshot.setId(3L);
            saved.add(snapshot); return snapshot;
        });
        EvidenceSnapshotBuilder builder = new EvidenceSnapshotBuilder(repository, mapper, directory.resolve("frozen").toString());
        EntryInventoryService inventory = new EntryInventoryService(mock(org.springframework.jdbc.core.JdbcTemplate.class), mapper);
        org.springframework.test.util.ReflectionTestUtils.setField(inventory, "enabled", true);
        org.springframework.test.util.ReflectionTestUtils.setField(inventory, "snapshotBuilder", builder);
        String sha = SourceEvidenceBundle.sha256(Files.readAllBytes(worker.resolve("source.zip")));
        assertEquals(2, inventory.collectAndPersist(7L, 8L, worker.resolve("source.zip"), produced.getCallGraph(), "java", sha,
                produced.getBusinessRelationFacts()));
        AuditEvidenceSnapshot frozen = saved.get(saved.size() - 1);
        assertEquals("READY", frozen.getState());
        AuditRunContext context = context(); context.setArtifactRef(frozen.getArtifactRef()); context.setArtifactSha256(sha);
        context.setFactsDigest(frozen.getFactsDigest());
        Map<String, Object> facts = mapper.readValue(frozen.getFactsJson(), Map.class);
        List<EntryVariant> entries = Arrays.asList(mapper.readValue(frozen.getEntriesJson(), EntryVariant[].class));
        Path frozenPath = Paths.get(frozen.getArtifactRef());
        try (ProjectArchiveSession session = ProjectArchiveSession.open(frozenPath.getParent().toString(), frozenPath.getFileName().toString(), null)) {
            AuditBusinessRelationGraph.Result graph = AuditBusinessRelationGraph.assemble(context, facts, session);
            assertEquals(1, graph.resources.size()); assertEquals(2, graph.byMethod.size());
            List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(context, session, entries, facts);
            AuditScopeDefinition scope = planned.stream().map(AuditPlanUnit::getScopeDefinition)
                    .filter(value -> "FLOW".equals(value.getKind()) && value.getResourceCandidate().startsWith("entity-candidate:"))
                    .findFirst().orElseThrow(AssertionError::new);
            assertEquals(2, scope.getEntryKeys().size()); assertTrue(scope.getDiscoveryDebts().contains("BUSINESS_RESOURCE_CONNECTION_KEY_AND_POLICY_UNRESOLVED"));
            if (valueGraph) {
                assertEquals(10, graph.values.size()); assertEquals(4, scope.getValues().size()); assertEquals(2, scope.getKeyBindings().size());
                assertEquals(10, ((List<?>) ((Map<?, ?>) facts.get(AuditWorkerFacts.BUSINESS_FACTS)).get("values")).size());
            }
            if (controlGraph) {
                assertEquals(2, graph.predicates.size(), graph.debts.toString()); assertEquals(2, graph.controls.size(), graph.debts.toString());
                assertEquals(2, scope.getPredicates().size()); assertEquals(2, scope.getControlBindings().size());
                assertTrue(scope.getControlBindings().stream().allMatch(binding -> "AST_RECHECKED_STRUCTURAL".equals(binding.getResolution())));
                assertTrue(scope.getDiscoveryDebts().contains(inputGraph ? "BUSINESS_RESOURCE_PREDICATE_VALUE_SEMANTICS_POLICY_AND_EXECUTION_UNRESOLVED"
                        : "BUSINESS_RESOURCE_PREDICATE_INPUT_POLICY_AND_EXECUTION_UNRESOLVED"));
            }
            if (inputGraph) {
                assertEquals(6, scope.getValues().size());
                assertTrue(scope.getPredicates().stream().allMatch(predicate -> "AST_RECHECKED_LEXICAL".equals(predicate.getInputResolution())));
                assertTrue(graph.byMethod.values().stream().flatMap(Collection::stream).allMatch(operation -> "AST_RECHECKED_LEXICAL".equals(operation.getArgumentBindingResolution())));
            }
            String json = mapper.writeValueAsString(scope);
            assertEquals(scope.unitKey(), mapper.readValue(json, AuditScopeDefinition.class).unitKey());
        }
    }

    private void fixture(String source) throws Exception {
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            zip.putNextEntry(new ZipEntry("Handler.java")); zip.write(source.getBytes(StandardCharsets.UTF_8)); zip.closeEntry();
        }
    }
    private ProjectArchiveSession session() { return ProjectArchiveSession.open(directory.toString(), "source.zip", null); }
    private AuditRunContext context() { AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setArtifactSha256("artifact"); return context; }
    private List<EntryVariant> entries() {
        List<EntryVariant> values = new ArrayList<EntryVariant>();
        for (String method : Arrays.asList("read", "write")) {
            EntryRecord entry = new EntryRecord(); entry.setFilePath("Handler.java"); entry.setClassName("Handler"); entry.setMethodName(method);
            entry.setLine("read".equals(method) ? 5 : 6); entry.setLogicalId("Handler#" + method); entry.setRoute("/" + method);
            entry.setHttpMethod("GET"); entry.setLanguage("java"); values.add(EntryVariant.from(3L, entry));
        }
        return values;
    }
    private Map<String, Object> facts() {
        BusinessRelationFacts graph = new BusinessRelationFacts(); graph.setSchemaVersion(BusinessRelationFacts.VERSION);
        graph.setAdapterVersion("java-business-relations/1"); graph.setCompleteness("PARTIAL");
        BusinessRelationFacts.Resource resource = new BusinessRelationFacts.Resource(); resource.setResourceId("entity:order");
        resource.setEntitySymbol("Order"); resource.setSource(anchor("class Order { Long id; }", "ClassOrInterfaceDeclaration"));
        resource.setConnectionResolution("UNRESOLVED"); graph.getResources().add(resource);
        int index = 0;
        for (String method : Arrays.asList("read", "write")) {
            BusinessRelationFacts.Operation operation = new BusinessRelationFacts.Operation(); operation.setOperationId("operation:" + method);
            operation.setResourceId(resource.getResourceId()); operation.setKind(index == 0 ? "READ" : "WRITE");
            operation.setMethodName(method); operation.setMethodLine(index == 0 ? 5 : 6);
            operation.setRepositorySymbol(index == 0 ? "ReadRepository" : "WriteRepository");
            operation.setSource(anchor(index == 0 ? "first.findById(id)" : "second.save(order)", "MethodCallExpr"));
            operation.setRepositorySource(anchor(index == 0 ? "interface ReadRepository {}" : "interface WriteRepository {}", "ClassOrInterfaceDeclaration"));
            operation.setRelationship("DECLARED_REPOSITORY_ENTITY_CANDIDATE"); graph.getOperations().add(operation); index++;
        }
        Map<String, Object> combined = AuditWorkerFacts.combine(null, mapper.convertValue(graph, Map.class));
        combined.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", "artifact", true)); return combined;
    }
    private BusinessRelationFacts.Source anchor(String text, String kind) {
        int character = SOURCE.indexOf(text); int start = SOURCE.substring(0, character).getBytes(StandardCharsets.UTF_8).length;
        int end = start + text.getBytes(StandardCharsets.UTF_8).length;
        SourceEvidenceBundle bundle = SourceEvidenceBundle.fromByteRange("artifact", "Handler.java", SOURCE.getBytes(StandardCharsets.UTF_8), start, end, 1);
        BusinessRelationFacts.Source source = new BusinessRelationFacts.Source(); source.setFile("Handler.java"); source.setSourceSha256(bundle.getSourceSha256());
        source.setByteStart(start); source.setByteEndExclusive(end); source.setLine(bundle.getExtractedRange().getStartLine());
        source.setColumn(bundle.getExtractedRange().getStartColumn()); source.setEndLine(bundle.getExtractedRange().getEndLine());
        source.setEndColumnExclusive(bundle.getExtractedRange().getEndColumnExclusive()); source.setNodeKind(kind); return source;
    }
    @SuppressWarnings("unchecked") private Map<String, Object> business(Map<String, Object> facts) { return (Map<String, Object>) facts.get(AuditWorkerFacts.BUSINESS_FACTS); }
    private Map<String, Object> firstOperation(Map<String, Object> facts) { return rows(business(facts), "operations").get(0); }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> value, String key) { return (List<Map<String, Object>>) value.get(key); }
    @SuppressWarnings("unchecked") private Map<String, Object> source(Map<String, Object> operation) { return (Map<String, Object>) operation.get("source"); }
}
