package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditWorkerFactsTest {
    @Test
    void preservesLegacyGraphShapeAndKeepsIndependentBusinessFacts() {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("schemaVersion", "java-source-call-graph/1"); graph.put("nodes", Collections.emptyList());
        Map<String, Object> business = Collections.<String, Object>singletonMap("schemaVersion", BusinessRelationFacts.VERSION);
        Map<String, Object> combined = AuditWorkerFacts.combine(graph, business);
        assertEquals("java-source-call-graph/1", combined.get("schemaVersion"));
        assertSame(business, combined.get(AuditWorkerFacts.BUSINESS_FACTS));
        assertFalse(graph.containsKey(AuditWorkerFacts.BUSINESS_FACTS));
        assertEquals(graph, AuditWorkerFacts.combine(graph, null));
        assertTrue(AuditWorkerFacts.combine(null, null).isEmpty());
    }

    @Test
    void callGraphCannotSmuggleBusinessFactsOrSnapshotBinding() {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put(AuditWorkerFacts.BUSINESS_FACTS, Collections.singletonMap("completeness", "COMPLETE"));
        graph.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", "fake", true));
        assertTrue(AuditWorkerFacts.combine(graph, null).isEmpty());
        assertEquals(2, graph.size());
    }

    @Test
    void java8AnalysisDtoRoundTripsOptionalFactsWithoutSynthesizingProof() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        com.codeaudit.code_audit_backend.analysis.AnalysisResult legacy = mapper.readValue(
                "{\"callGraph\":{\"nodes\":[]}}", com.codeaudit.code_audit_backend.analysis.AnalysisResult.class);
        assertNull(legacy.getBusinessRelationFacts());
        legacy.setBusinessRelationFacts(Collections.<String, Object>singletonMap("schemaVersion", BusinessRelationFacts.VERSION));
        assertEquals(legacy.getBusinessRelationFacts(), mapper.readValue(mapper.writeValueAsBytes(legacy),
                com.codeaudit.code_audit_backend.analysis.AnalysisResult.class).getBusinessRelationFacts());
        BusinessRelationFacts unknown = mapper.readValue("{}", BusinessRelationFacts.class);
        assertNull(unknown.getSchemaVersion()); assertNull(unknown.getCompleteness());
    }

    @Test
    void newScopeCanonicalizesNestedDtosButHistoricalVersionsKeepTheirOriginalHashAlgorithm() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(3L); scope.setKind("FLOW");
        scope.setResourceCandidate("entity-candidate:order"); scope.setEntryKeys(Arrays.asList("first", "second"));
        BusinessRelationFacts.Operation operation = new BusinessRelationFacts.Operation(); operation.setOperationId("operation:read");
        operation.setMethodName("read"); operation.setMethodLine(1);
        Map<String, Object> observation = new TreeMap<String, Object>(); observation.put("operation", operation);
        scope.getObservations().add(observation);
        String key = scope.unitKey();
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        assertEquals(key, restored.unitKey());
        assertEquals("flow:" + AuditRunContext.digest(mapper.convertValue(scope, Object.class)), key);
        scope.setVersion("snapshot-flow-scope/2.3"); scope.validate(3L);
        assertEquals("flow:" + AuditRunContext.digest(mapper.convertValue(scope, Object.class)), scope.unitKey());
        assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        scope.setVersion("snapshot-flow-scope/2.4"); scope.validate(3L);
        assertEquals("flow:" + AuditRunContext.digest(mapper.convertValue(scope, Object.class)), scope.unitKey());
        assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        scope.setVersion("snapshot-flow-scope/2.5"); scope.validate(3L);
        assertEquals("flow:" + AuditRunContext.digest(mapper.convertValue(scope, Object.class)), scope.unitKey());
        assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        scope.setVersion("snapshot-flow-scope/2.6"); scope.validate(3L);
        assertEquals("flow:" + AuditRunContext.digest(mapper.convertValue(scope, Object.class)), scope.unitKey());
        assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        for (String version : Arrays.asList("snapshot-flow-scope/2.0", "snapshot-flow-scope/2.1", "snapshot-flow-scope/2.2")) {
            AuditScopeDefinition historical = new AuditScopeDefinition(); historical.setVersion(version);
            historical.setSnapshotId(3L); historical.setKind("FLOW"); historical.setResourceCandidate("orders");
            historical.setEntryKeys(Arrays.asList("first", "second")); historical.validate(3L);
            assertEquals("flow:" + AuditRunContext.digest(historical), historical.unitKey());
            assertEquals(historical.unitKey(), mapper.readValue(mapper.writeValueAsBytes(historical), AuditScopeDefinition.class).unitKey());
        }
    }

    @Test
    void valueScopesRejectDuplicateNullAndHistoricalGraphPayloads() {
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(3L); scope.setKind("FLOW");
        scope.setResourceCandidate("orders"); scope.setEntryKeys(Arrays.asList("first", "second"));
        BusinessRelationFacts.Value value = new BusinessRelationFacts.Value(); value.setValueId("value:first");
        scope.setValues(Arrays.asList(value, value)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setValues(Collections.singletonList(null)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setValues(Collections.singletonList(value)); scope.validate(3L);
        scope.setVersion("snapshot-flow-scope/2.4"); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setValues(null); scope.setVersion(AuditScopeDefinition.VERSION);
        BusinessRelationFacts.KeyBinding binding = new BusinessRelationFacts.KeyBinding(); binding.setBindingId("binding:first");
        scope.setKeyBindings(Arrays.asList(binding, binding)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setKeyBindings(Collections.singletonList(null)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
    }

    @Test
    void controlScopesRejectNullDuplicatesLimitsAndHistoricalPayloads() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(3L); scope.setKind("FLOW");
        scope.setResourceCandidate("orders"); scope.setEntryKeys(Arrays.asList("first", "second"));
        BusinessRelationFacts.Predicate predicate = new BusinessRelationFacts.Predicate(); predicate.setPredicateId("predicate:first");
        scope.setPredicates(Arrays.asList(predicate, predicate)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setPredicates(Collections.singletonList(null)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setPredicates(Collections.nCopies(129, predicate)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setPredicates(Collections.singletonList(predicate)); scope.validate(3L);
        assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        scope.setVersion("snapshot-flow-scope/2.5"); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setPredicates(null); scope.validate(3L); scope.setVersion(AuditScopeDefinition.VERSION);
        BusinessRelationFacts.ControlBinding binding = new BusinessRelationFacts.ControlBinding(); binding.setBindingId("control:first");
        scope.setControlBindings(Arrays.asList(binding, binding)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setControlBindings(Collections.singletonList(null)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setControlBindings(Collections.nCopies(961, binding)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setControlBindings(Collections.singletonList(binding)); scope.validate(3L);
        scope.setVersion("snapshot-flow-scope/2.5"); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
    }

    @Test
    void historicalInputScopesKeepCanonicalAndRejectNewCallFields() throws Exception {
        ObjectMapper mapper = new ObjectMapper(); AuditScopeDefinition scope = new AuditScopeDefinition();
        scope.setSnapshotId(3L); scope.setKind("FLOW"); scope.setResourceCandidate("orders"); scope.setEntryKeys(Arrays.asList("first", "second"));
        scope.setVersion("snapshot-flow-scope/2.7"); scope.validate(3L);
        assertEquals("flow:" + AuditRunContext.digest(mapper.convertValue(scope, Object.class)), scope.unitKey());
        String original = scope.unitKey(); assertEquals(original, mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        scope.setCallBindings(Collections.emptyList()); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setCallBindings(null); Map<String, Object> observation = new HashMap<String, Object>(); observation.put("callBindingRefs", Collections.emptyList());
        scope.getObservations().add(observation); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        assertThrows(IllegalArgumentException.class, () -> restored.validate(3L));
        scope.setVersion(AuditScopeDefinition.VERSION); scope.setCallBindings(Collections.nCopies(129, new AuditCallBinding()));
        assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
    }

    @Test
    void historicalCallScopesKeepCanonicalAndRejectOriginFieldsAndObservationRoots() throws Exception {
        ObjectMapper mapper = new ObjectMapper(); AuditScopeDefinition scope = new AuditScopeDefinition();
        scope.setSnapshotId(3L); scope.setKind("FLOW"); scope.setResourceCandidate("orders"); scope.setEntryKeys(Arrays.asList("first", "second"));
        scope.setVersion("snapshot-flow-scope/2.8"); scope.setCallBindings(Collections.emptyList()); scope.validate(3L);
        assertEquals("flow:" + AuditRunContext.digest(mapper.convertValue(scope, Object.class)), scope.unitKey());
        assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        scope.setValueOrigins(Collections.emptyList()); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        scope.setValueOrigins(null); Map<String, Object> observation = new HashMap<String, Object>(); observation.put("operationOriginRefs", Collections.emptyList());
        scope.getObservations().add(observation); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        assertThrows(IllegalArgumentException.class, () -> restored.validate(3L));
    }

    @Test
    void inputScopesRejectInvalidReadsAndHistoricalProofUpgrades() throws Exception {
        ObjectMapper mapper = new ObjectMapper(); AuditScopeDefinition scope = new AuditScopeDefinition();
        scope.setSnapshotId(3L); scope.setKind("FLOW"); scope.setResourceCandidate("orders"); scope.setEntryKeys(Arrays.asList("first", "second"));
        BusinessRelationFacts.Predicate predicate = new BusinessRelationFacts.Predicate(); predicate.setPredicateId("predicate:first");
        predicate.setInputResolution("AST_RECHECKED_LEXICAL");
        BusinessRelationFacts.PredicateInput input = new BusinessRelationFacts.PredicateInput(); input.setValueId("value:first"); input.setSource(new BusinessRelationFacts.Source());
        predicate.setInputs(Collections.singletonList(input)); scope.setPredicates(Collections.singletonList(predicate)); scope.validate(3L);
        assertEquals(scope.unitKey(), mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class).unitKey());
        predicate.setInputs(Collections.nCopies(17, input)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        predicate.setInputs(Collections.singletonList(null)); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        predicate.setInputs(Collections.singletonList(input)); scope.setVersion("snapshot-flow-scope/2.6");
        assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        predicate.setInputs(null); assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        predicate.setInputResolution("UNRESOLVED"); scope.validate(3L);
        BusinessRelationFacts.Operation operation = new BusinessRelationFacts.Operation(); operation.setArgumentBindingResolution("AST_RECHECKED_LEXICAL");
        Map<String, Object> observation = new HashMap<String, Object>(); observation.put("operation", operation); scope.getObservations().add(observation);
        assertThrows(IllegalArgumentException.class, () -> scope.validate(3L));
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        assertThrows(IllegalArgumentException.class, () -> restored.validate(3L));
    }
}
