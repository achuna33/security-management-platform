package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.nio.file.Files;
import java.nio.file.Paths;
import static org.junit.jupiter.api.Assertions.*;

class AuditBusinessInvariantRelationsTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void frozenReferencesRoundTripWithoutPromotingCandidatesToPolicyOrExecutionProof() throws Exception {
        AuditScopeDefinition scope = frozenScope();
        AuditBusinessInvariantRelations relations = scope.getBusinessInvariants();
        assertEquals(AuditBusinessInvariantRelations.VERSION, relations.getVersion());
        assertEquals(AuditBusinessInvariantRelations.BOUNDARY, relations.getBoundary());
        assertEquals("PARTIAL", relations.getStatus());
        assertEquals(2, relations.getOperationRefs().size());
        assertEquals(6, relations.getInvariantObligations().size());
        assertEquals(13, relations.allRelations().size());
        JsonNode document = mapper.valueToTree(scope);
        for (AuditBusinessInvariantRelations.OperationReference operation : relations.getOperationRefs()) {
            assertEquals("SUPPORTED", operation.getRelation());
            assertTrue(operation.getReasonCode().contains("BINDING_ONLY_NOT_OPERATION_SEMANTIC_PROOF"));
            assertEquals(operation.getObservationDigest(), AuditRunContext.digest(mapper.convertValue(document.at(operation.getObservationRef()), Object.class)));
            assertFalse(document.at(operation.getOperationSourceRef()).isMissingNode());
            assertFalse(document.at(operation.getSourceContractRef()).isMissingNode());
        }
        for (AuditBusinessInvariantRelations.Relation relation : relations.allRelations()) {
            assertEquals("UNRESOLVED", relation.getRelation());
            assertEquals("STATIC_CANDIDATE", relation.getStage());
            assertEquals(AuditBusinessInvariantRelations.VERSION, relation.getDefinitionVersion());
            assertEquals(1, relation.getOperationRefs().size());
            assertEquals(2, document.at(relation.getOperationRefs().get(0)).size());
            assertTrue(relation.getConditionRefs().isEmpty());
            for (String source : relation.getSourceRefs()) assertFalse(document.at(source).isMissingNode());
        }
        assertTrue(relations.getCounterexamples().isEmpty());
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        restored.validate(3L);
        assertEquals(scope, restored);
        assertEquals(scope.unitKey(), restored.unitKey());
    }

    @Test
    void canonicalizesTypedWorkerFactsBeforeHashingSoPersistenceDoesNotChangeReferences() throws Exception {
        AuditScopeDefinition scope = baseScope();
        BusinessRelationFacts.Operation operation = new BusinessRelationFacts.Operation();
        operation.setOperationId("operation-a"); operation.setResourceId("orders");
        scope.getObservations().get(0).put("operation", operation);
        scope.setBusinessInvariants(AuditBusinessInvariantRelations.derive(scope));
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        restored.validate(3L);
        assertEquals(scope.getBusinessInvariants(), restored.getBusinessInvariants());
        assertEquals(scope.unitKey(), restored.unitKey());
    }

    @Test
    void bindsAllSixLanguageOperationDeclarationsWithoutTreatingTheirNamesAsInstanceJoins() {
        for (String field : Arrays.asList("operation", "goSqlOperation", "nodeOperation", "pythonOperation", "phpOperation", "csharpOperation")) {
            AuditScopeDefinition scope = baseScope();
            for (Map<String, Object> observation : scope.getObservations()) {
                Object operation = observation.remove("operation"); observation.put(field, operation);
            }
            scope.setBusinessInvariants(AuditBusinessInvariantRelations.derive(scope));
            scope.validate(3L);
            assertEquals(2, scope.getBusinessInvariants().getOperationRefs().size(), field);
            assertTrue(scope.getBusinessInvariants().getOperationRefs().get(0).getOperationSourceRef().endsWith("/" + field), field);
            assertEquals("UNRESOLVED", scope.getBusinessInvariants().getResourceBindings().get(0).getRelation(), field);
        }
    }

    @Test
    void preservesBothApplicationsAndUnknownConnectionsWithoutInventingSequenceOrSharedInstance() {
        AuditScopeDefinition scope = baseScope();
        scope.getObservations().get(0).put("app", "application-a");
        scope.getObservations().get(1).put("app", "application-b");
        scope.getObservations().forEach(observation -> observation.put("connection", "UNRESOLVED"));
        scope.setBusinessInvariants(AuditBusinessInvariantRelations.derive(scope));
        scope.validate(3L);
        List<AuditBusinessInvariantRelations.OperationReference> operations = scope.getBusinessInvariants().getOperationRefs();
        assertNotEquals(operations.get(0).getOperationRef(), operations.get(1).getOperationRef());
        assertNotEquals(operations.get(0).getEntryRef(), operations.get(1).getEntryRef());
        assertTrue(scope.getBusinessInvariants().allRelations().stream().allMatch(relation -> "UNRESOLVED".equals(relation.getRelation())));
        assertFalse(mapper.valueToTree(scope.getBusinessInvariants()).has("happensBefore"));
        assertTrue(scope.getBusinessInvariants().getCounterexamples().isEmpty());
    }

    @Test
    void rejectsForgedSupportRefutationDefinitionConditionsAndExecutionWitnessStages() {
        for (String state : Arrays.asList("SUPPORTED", "REFUTED", "UNKNOWN"))
            rejects(relations -> relations.getStateTransitions().get(0).setRelation(state));
        for (String stage : Arrays.asList("CONTROLLED_EXECUTION_OBSERVED", "TARGET_EXECUTION_OBSERVED", "INDEPENDENTLY_ADJUDICATED"))
            rejects(relations -> relations.getTransactionEffects().get(0).setStage(stage));
        rejects(relations -> relations.getStateTransitions().get(0).setDefinitionVersion("business-invariant-relations/2"));
        rejects(relations -> relations.getStateTransitions().get(0).setConditionRefs(Collections.singletonList("/observations/1")));
        rejects(relations -> relations.getCounterexamples().add(relations.getStateTransitions().get(0)));
    }

    @Test
    void rejectsCrossEntryOperationSourceAndContractSubstitutionAndDroppedDebts() {
        rejects(relations -> relations.getOperationRefs().get(0).setEntryRef("/entryKeys/1"));
        rejects(relations -> relations.getOperationRefs().get(0).setOperationSourceRef("/observations/1/operation"));
        rejects(relations -> relations.getOperationRefs().get(0).setSourceContractRef("/observations/1/sourceContract"));
        rejects(relations -> relations.getOperationRefs().get(0).setObservationDigest("changed"));
        rejects(relations -> relations.getResourceBindings().get(0).setOperationRefs(Collections.singletonList("foreign-operation")));
        rejects(relations -> relations.getResourceBindings().get(0).setSourceRefs(Collections.singletonList("/observations/42")));
        rejects(relations -> relations.setDebts(Collections.emptyList()));
        rejects(relations -> relations.setVersion("business-invariant-relations/0"));
        rejects(relations -> relations.setStatus("COMPLETE"));
        rejects(relations -> relations.setBoundary("PROVEN"));
    }

    @Test
    void rejectsInputAndDefinitionDriftEvenWhenAttackerRehashesTheScopeIdentity() {
        List<Consumer<AuditScopeDefinition>> changes = Arrays.asList(
                scope -> scope.getObservations().get(0).put("app", "different-application"),
                scope -> scope.getObservations().get(0).put("sourceContract", "consumer-new"),
                scope -> scope.getObservations().get(0).put("operation", Collections.singletonMap("definitionVersion", "new-definition")),
                scope -> scope.setResourceCandidate("other-resource"),
                scope -> scope.getDiscoveryDebts().add("NEW_DISCOVERY_GAP"),
                scope -> scope.setSnapshotId(4L));
        for (Consumer<AuditScopeDefinition> change : changes) {
            AuditScopeDefinition scope = frozenScope(); String previous = scope.unitKey();
            change.accept(scope);
            assertNotEquals(previous, scope.unitKey());
            assertThrows(IllegalArgumentException.class, () -> scope.validate(scope.getSnapshotId()));
        }
    }

    @Test
    void enforcesFiniteOperationAndCompleteUtf8JsonBudgetsWithoutDroppingTheRemainderDebt() throws Exception {
        AuditScopeDefinition scope = baseScope();
        List<Map<String, Object>> observations = new ArrayList<Map<String, Object>>();
        for (int index = 0; index < 960; index++) {
            Map<String, Object> observation = new LinkedHashMap<String, Object>(scope.getObservations().get(index % 2));
            observation.put("text", "金额与状态-" + index); observations.add(observation);
        }
        scope.setObservations(observations);
        scope.setBusinessInvariants(AuditBusinessInvariantRelations.derive(scope));
        scope.validate(3L);
        AuditBusinessInvariantRelations relations = scope.getBusinessInvariants();
        assertTrue(relations.getOperationRefs().size() <= AuditBusinessInvariantRelations.MAX_OPERATIONS);
        assertEquals(960, relations.getCandidateObservationCount());
        assertEquals(960 - relations.getOperationRefs().size(), relations.getOmittedObservationCount());
        assertTrue(relations.getDebts().contains("BUSINESS_INVARIANT_OPERATION_LIMIT"));
        byte[] encoded = mapper.writeValueAsBytes(relations);
        assertTrue(encoded.length <= AuditBusinessInvariantRelations.MAX_BYTES);
        assertEquals(relations, mapper.readValue(encoded, AuditBusinessInvariantRelations.class));
        assertEquals(6, relations.getInvariantObligations().size());
        rejects(graph -> graph.setOperationRefs(Collections.nCopies(33, graph.getOperationRefs().get(0))));
        rejects(graph -> graph.setStateTransitions(Arrays.asList(graph.getStateTransitions().get(0), graph.getStateTransitions().get(0))));
        rejects(graph -> graph.getOperationRefs().get(0).setObservationDigest(String.join("", Collections.nCopies(70000, "汉"))));
    }

    @Test
    void oldScopesKeepTheirExactProjectionAndOnlyNewScopesIncludeTheIndependentExtension() {
        AuditScopeDefinition scope = baseScope();
        Map<String, Object> oldProjection = mapper.convertValue(scope, Map.class);
        assertFalse(oldProjection.containsKey("businessInvariants"));
        String oldKey = scope.unitKey();
        scope.setBusinessInvariants(AuditBusinessInvariantRelations.derive(scope));
        assertNotEquals(oldKey, scope.unitKey());
        scope.setBusinessInvariants(null);
        assertEquals(oldKey, scope.unitKey());
        assertEquals(oldProjection, mapper.convertValue(scope, Map.class));
        scope.validate(3L);
        scope.setBusinessInvariants(AuditBusinessInvariantRelations.derive(scope));
        scope.setVersion("snapshot-flow-scope/2.10");
        assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
    }

    @Test
    void missingOperationAndForeignEntryRemainExplicitRatherThanAnEmptyProof() {
        AuditScopeDefinition empty = baseScope(); empty.setObservations(Collections.emptyList());
        empty.setBusinessInvariants(AuditBusinessInvariantRelations.derive(empty)); empty.validate(3L);
        assertTrue(empty.getBusinessInvariants().getDebts().contains("BUSINESS_INVARIANT_NO_OPERATION_CANDIDATE"));
        assertTrue(empty.getBusinessInvariants().getStateTransitions().isEmpty());
        assertEquals(6, empty.getBusinessInvariants().getInvariantObligations().size());
        AuditScopeDefinition foreign = baseScope(); foreign.getObservations().get(0).put("entryKey", "entry-foreign");
        assertThrows(IllegalArgumentException.class, () -> AuditBusinessInvariantRelations.derive(foreign));
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.n6.previousScopes", matches = ".+")
    void actualPreviousScopeBytesRetainTheirKeysWithoutAddingTheExtension() throws Exception {
        List<Map<String, Object>> records = mapper.readValue(Files.readAllBytes(Paths.get(System.getProperty("authz.n6.previousScopes"))), List.class);
        assertFalse(records.isEmpty());
        for (Map<String, Object> record : records) {
            byte[] encoded = Files.readAllBytes(Paths.get((String) record.get("path")));
            assertEquals(record.get("sha256"), SourceEvidenceBundle.sha256(encoded));
            Map<String, Object> original = mapper.readValue(encoded, Map.class);
            AuditScopeDefinition restored = mapper.readValue(encoded, AuditScopeDefinition.class);
            restored.validate(restored.getSnapshotId());
            assertNull(restored.getBusinessInvariants());
            assertEquals("flow:" + AuditRunContext.digest(original), restored.unitKey(), (String) record.get("path"));
            assertEquals(original, mapper.readValue(mapper.writeValueAsBytes(restored), Map.class), (String) record.get("path"));
        }
    }

    private void rejects(Consumer<AuditBusinessInvariantRelations> change) {
        AuditScopeDefinition scope = frozenScope(); change.accept(scope.getBusinessInvariants());
        assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
    }

    private AuditScopeDefinition frozenScope() {
        AuditScopeDefinition scope = baseScope();
        scope.setBusinessInvariants(AuditBusinessInvariantRelations.derive(scope));
        return scope;
    }

    private AuditScopeDefinition baseScope() {
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(3L); scope.setKind("FLOW");
        scope.setResourceCandidate("orders"); scope.setEntryKeys(Arrays.asList("entry-a", "entry-b"));
        for (String entry : scope.getEntryKeys()) {
            Map<String, Object> observation = new LinkedHashMap<String, Object>();
            observation.put("entryKey", entry); observation.put("kind", "SOURCE_OPERATION");
            observation.put("sourceContract", "source-consumer/1");
            observation.put("operation", Collections.singletonMap("definitionVersion", "definition-1"));
            observation.put("file", "Handler.java"); observation.put("methodName", "handle"); observation.put("line", 1);
            scope.getObservations().add(observation);
        }
        return scope;
    }
}
