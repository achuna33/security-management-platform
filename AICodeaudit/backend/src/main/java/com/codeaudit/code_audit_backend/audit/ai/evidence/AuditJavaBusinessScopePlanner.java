package com.codeaudit.code_audit_backend.audit.ai.evidence;

import java.util.*;

final class AuditJavaBusinessScopePlanner {
    static final String VERSION = "java-business-scope-planner/1";
    static final String KIND = "DECLARED_REPOSITORY_ENTITY_OPERATION";
    static final String SINGLE_ENTRY_DEBT = "BUSINESS_RESOURCE_SINGLE_ENTRY_RELATION_POLICY_AND_EXECUTION_UNRESOLVED";
    private static final List<String> TEXT_KINDS = Arrays.asList("OBSERVED_SQL_RESOURCE", "OBSERVED_DATA_OR_SIDE_EFFECT_CALL",
            "OBSERVED_FIELD_OR_STATE_ASSIGNMENT", "OBSERVED_CONDITION", "OBSERVED_CONTROL_PRIMITIVE");

    private AuditJavaBusinessScopePlanner() { }

    static boolean promoteSingleton(AuditScopeDefinition scope, Set<String> debts) {
        if (!"FLOW".equals(scope.getKind()) || scope.getEntryKeys().size() != 1 || scope.getResourceCandidate() == null
                || !scope.getResourceCandidate().startsWith("entity-candidate:")) return false;
        boolean observed = false;
        for (Map<String, Object> observation : scope.getObservations()) {
            if (!scope.getEntryKeys().get(0).equals(observation.get("entryKey"))) return false;
            if (KIND.equals(observation.get("kind"))) {
                if (!resourceMatches(scope, observation)) return false;
                observed = true;
            } else if (!TEXT_KINDS.contains(observation.get("kind"))) return false;
        }
        if (!observed) return false;
        for (Map<String, Object> observation : scope.getObservations()) if (KIND.equals(observation.get("kind")))
            observation.put("javaBusinessScopeVersion", VERSION);
        scope.setKind("FLOW_DISCOVERY"); debts.add(SINGLE_ENTRY_DEBT); return true;
    }

    static boolean executableDiscovery(AuditScopeDefinition scope) {
        if (scope == null || !"FLOW_DISCOVERY".equals(scope.getKind()) || scope.getEntryKeys() == null || scope.getEntryKeys().size() != 1
                || scope.getResourceCandidate() == null || !scope.getResourceCandidate().startsWith("entity-candidate:")
                || scope.getDiscoveryDebts() == null || !scope.getDiscoveryDebts().contains(SINGLE_ENTRY_DEBT)
                || scope.getObservations() == null || scope.getObservations().isEmpty() || scope.getObservations().size() > 960) return false;
        boolean observed = false;
        for (Map<String, Object> observation : scope.getObservations()) {
            if (observation == null || !scope.getEntryKeys().get(0).equals(observation.get("entryKey"))) return false;
            if (KIND.equals(observation.get("kind"))) {
                if (!VERSION.equals(observation.get("javaBusinessScopeVersion")) || !resourceMatches(scope, observation)) return false;
                observed = true;
            } else if (!TEXT_KINDS.contains(observation.get("kind"))) return false;
        }
        return observed;
    }

    private static boolean resourceMatches(AuditScopeDefinition scope, Map<String, Object> observation) {
        Object resource = observation.get("resource"), operation = observation.get("operation");
        Object resourceId = resource instanceof BusinessRelationFacts.Resource ? ((BusinessRelationFacts.Resource) resource).getResourceId()
                : resource instanceof Map ? ((Map<?, ?>) resource).get("resourceId") : null;
        Object operationResource = operation instanceof BusinessRelationFacts.Operation ? ((BusinessRelationFacts.Operation) operation).getResourceId()
                : operation instanceof Map ? ((Map<?, ?>) operation).get("resourceId") : null;
        return resourceId instanceof String && !((String) resourceId).trim().isEmpty()
                && resourceId.equals(operationResource) && scope.getResourceCandidate().equals("entity-candidate:" + resourceId);
    }
}
