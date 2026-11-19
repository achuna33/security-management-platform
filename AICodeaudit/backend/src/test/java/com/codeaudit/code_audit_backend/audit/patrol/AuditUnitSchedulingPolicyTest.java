package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditScopeDefinition;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import org.junit.jupiter.api.Test;
import java.util.*;
import java.util.stream.Collectors;
import static org.junit.jupiter.api.Assertions.*;

class AuditUnitSchedulingPolicyTest {
    @Test
    void boundedRoundRobinIncludesDiscoveryWithoutLettingEntriesStarveFlows() {
        Map<Long, AuditScopeDefinition> scopes = new HashMap<Long, AuditScopeDefinition>();
        List<AuditPlanUnitEntity> units = new ArrayList<AuditPlanUnitEntity>();
        for (int index = 0; index < 20; index++) units.add(unit((long) index, "entry-" + index));
        for (long index = 30; index < 33; index++) {
            AuditScopeDefinition scope = scope("FLOW", "resource-" + index); scopes.put(index, scope);
            units.add(unit(index, scope.unitKey()));
        }
        AuditScopeDefinition discovery = scope("FLOW_DISCOVERY", null); scopes.put(40L, discovery);
        units.add(unit(40L, discovery.unitKey()));
        List<AuditPlanUnitEntity> ordered = AuditUnitSchedulingPolicy.order(units, value -> scopes.get(value.getId()));
        assertEquals(24, ordered.size()); assertEquals(40L, ordered.get(0).getId().longValue());
        for (int index = 1; index < 7; index++) {
            assertEquals(index % 2 == 1, ordered.get(index).getUnitKey().startsWith("flow:"));
        }
        assertEquals(24, ordered.stream().map(AuditPlanUnitEntity::getId).distinct().count());
        Collections.reverse(units);
        units.forEach(unit -> { unit.setCurrentAssessmentId(99L); unit.setV2ExecutionState("COMPLETED"); });
        assertEquals(ordered.stream().map(AuditPlanUnitEntity::getUnitKey).collect(Collectors.toList()),
                AuditUnitSchedulingPolicy.order(units, value -> scopes.get(value.getId())).stream()
                        .map(AuditPlanUnitEntity::getUnitKey).collect(Collectors.toList()));
    }

    @Test
    void missingChangedOrDuplicateFrozenScopesCannotAcquireFreeDiscoveryTreatment() {
        AuditScopeDefinition flow = scope("FLOW", "orders");
        AuditPlanUnitEntity unit = unit(1L, flow.unitKey());
        assertThrows(IllegalArgumentException.class, () -> AuditUnitSchedulingPolicy.order(Collections.singletonList(unit), ignored -> null));
        assertThrows(IllegalArgumentException.class, () -> AuditUnitSchedulingPolicy.order(Collections.singletonList(unit),
                ignored -> scope("FLOW_DISCOVERY", null)));
        assertThrows(IllegalArgumentException.class, () -> AuditUnitSchedulingPolicy.order(Arrays.asList(unit, unit), ignored -> flow));
    }

    private AuditScopeDefinition scope(String kind, String resource) {
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(3L); scope.setKind(kind);
        scope.setResourceCandidate(resource);
        if ("FLOW".equals(kind)) scope.setEntryKeys(Arrays.asList("one", "two"));
        else scope.getDiscoveryDebts().add("FLOW_CALL_GRAPH_UNAVAILABLE");
        return scope;
    }

    @Test
    void executableDiscoveryIsNotPromotedAheadOfOtherChargeableFlows() {
        for (String[] contract : Arrays.asList(new String[]{"node-prisma:", "SOURCE_BOUND_EXPRESS_PRISMA_OPERATION", "node-express-prisma-source-consumer/4"},
                new String[]{"python-sa:", "SOURCE_BOUND_FASTAPI_SQLALCHEMY_OPERATION", "python-fastapi-sqlalchemy-source-consumer/2"},
                new String[]{"python-sa:", "SOURCE_BOUND_FASTAPI_SQLALCHEMY_OPERATION", "python-fastapi-sqlalchemy-source-consumer/3"},
                new String[]{"python-sa:", "SOURCE_BOUND_FASTAPI_SQLALCHEMY_OPERATION", "python-fastapi-sqlalchemy-source-consumer/4"},
                new String[]{"python-sa:", "SOURCE_BOUND_FASTAPI_SQLALCHEMY_OPERATION", "python-fastapi-sqlalchemy-source-consumer/5"},
                new String[]{"python-sa:", "SOURCE_BOUND_FASTAPI_SQLALCHEMY_OPERATION", "python-fastapi-sqlalchemy-source-consumer/6"},
                new String[]{"python-sa:", "SOURCE_BOUND_FASTAPI_SQLALCHEMY_OPERATION", "python-fastapi-sqlalchemy-source-consumer/7"},
                new String[]{"python-sa:", "SOURCE_BOUND_FASTAPI_SQLALCHEMY_OPERATION", "python-fastapi-sqlalchemy-source-consumer/8"},
                new String[]{"python-sa:", "SOURCE_BOUND_FASTAPI_SQLALCHEMY_OPERATION", "python-fastapi-sqlalchemy-source-consumer/1"},
                new String[]{"php-eloquent:", "SOURCE_BOUND_LARAVEL_ELOQUENT_OPERATION", "php-laravel-eloquent-source-consumer/1"},
                new String[]{"csharp-dbset:", "SOURCE_BOUND_ASPNET_DECLARED_DBSET_OPERATION", "csharp-aspnet-ef-source-consumer/1"})) {
            AuditScopeDefinition candidate = scope("FLOW_DISCOVERY", contract[0] + "orders"); candidate.setEntryKeys(Collections.singletonList("one"));
            Map<String, Object> observed = new HashMap<String, Object>(); observed.put("entryKey", "one"); observed.put("kind", contract[1]); observed.put("sourceContract", contract[2]);
            if ("node-prisma:".equals(contract[0])) observed.put("nodeFactsSchema", "node-express-prisma-facts/1");
            candidate.getObservations().add(observed);
            assertTrue(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditFlowScopePlanner.executableDiscovery(candidate), contract[0]);
            AuditScopeDefinition ordinary = scope("FLOW", "other");
            AuditScopeDefinition debt = scope("FLOW_DISCOVERY", null);
            Map<Long, AuditScopeDefinition> scopes = new HashMap<Long, AuditScopeDefinition>(); scopes.put(1L, candidate); scopes.put(2L, ordinary); scopes.put(3L, debt);
            List<AuditPlanUnitEntity> units = Arrays.asList(unit(1L, candidate.unitKey()), unit(2L, ordinary.unitKey()), unit(3L, debt.unitKey()), unit(4L, "entry"));
            List<AuditPlanUnitEntity> ordered = AuditUnitSchedulingPolicy.order(units, unit -> scopes.get(unit.getId()));
            assertEquals(3L, ordered.get(0).getId().longValue()); assertTrue(ordered.get(1).getUnitKey().startsWith("flow:"));
            assertEquals(4L, ordered.get(2).getId().longValue()); assertTrue(ordered.get(3).getUnitKey().startsWith("flow:"));
        }
    }

    @Test
    void queryDiscoveryNeedsCurrentContractAndDerivedMarkerBeforeChargingFlowSlot() {
        AuditScopeDefinition candidate = scope("FLOW_DISCOVERY", "node-prisma:orders"); candidate.setEntryKeys(Collections.singletonList("one"));
        Map<String, Object> observed = new HashMap<String, Object>(); observed.put("entryKey", "one"); observed.put("kind", "SOURCE_BOUND_EXPRESS_PRISMA_OPERATION");
        observed.put("sourceContract", "node-express-prisma-source-consumer/4"); observed.put("nodeFactsSchema", "node-express-prisma-facts/2");
        candidate.getObservations().add(observed);
        assertFalse(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditFlowScopePlanner.executableDiscovery(candidate));
        observed.put("nodeQueryRecheck", Collections.singletonMap("schemaVersion", "node-query-source-recheck/1"));
        assertTrue(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditFlowScopePlanner.executableDiscovery(candidate));
        AuditScopeDefinition inventory = scope("FLOW_DISCOVERY", null);
        Map<Long, AuditScopeDefinition> scopes = new HashMap<Long, AuditScopeDefinition>(); scopes.put(1L, candidate); scopes.put(2L, inventory);
        List<AuditPlanUnitEntity> ordered = AuditUnitSchedulingPolicy.order(Arrays.asList(unit(1L, candidate.unitKey()), unit(2L, inventory.unitKey())), item -> scopes.get(item.getId()));
        assertEquals(2L, ordered.get(0).getId().longValue()); assertEquals(1L, ordered.get(1).getId().longValue());
        observed.put("nodeFactsSchema", "node-express-prisma-facts/3");
        assertFalse(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditFlowScopePlanner.executableDiscovery(candidate));
        observed.put("nodeValueRecheck", Collections.singletonMap("schemaVersion", "node-value-source-recheck/2"));
        assertTrue(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditFlowScopePlanner.executableDiscovery(candidate));
        observed.put("nodeValueRecheck", Collections.singletonMap("schemaVersion", "node-value-source-recheck/99"));
        assertFalse(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditFlowScopePlanner.executableDiscovery(candidate));
        observed.put("sourceContract", "node-express-prisma-source-consumer/1");
        assertFalse(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditFlowScopePlanner.executableDiscovery(candidate));
    }

    private AuditPlanUnitEntity unit(Long id, String key) {
        AuditPlanUnitEntity unit = new AuditPlanUnitEntity(); unit.setId(id); unit.setUnitKey(key); return unit;
    }
}
