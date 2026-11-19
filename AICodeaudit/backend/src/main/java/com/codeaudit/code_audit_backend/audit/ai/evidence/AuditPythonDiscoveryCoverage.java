package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;

final class AuditPythonDiscoveryCoverage {
    static final String VERSION = "python-frozen-discovery-coverage/1";
    static final String KIND = "FROZEN_PYTHON_DISCOVERY_COVERAGE";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String PREFIX = "python-discovery:";

    static List<AuditPlanUnit> plan(AuditRunContext context, Map<String, Object> facts, ProjectArchiveSession session,
            List<EntryVariant> entries, List<AuditPlanUnit> planned) {
        if (context == null) return Collections.emptyList();
        Map<String, Object> index = new AuditPythonDiscoveryIndex().check(session);
        if ("COVERAGE_NO_PYTHON_SOURCES".equals(index.get("reasonCode"))) return Collections.emptyList();
        AuditScopeDefinition scope = scope(context, report(context, facts, index, entries, planned));
        AuditPlanUnit unit = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.95, Collections.singletonList(VERSION));
        unit.setScopeDefinition(scope); return Collections.singletonList(unit);
    }

    static boolean recognizes(AuditScopeDefinition scope) {
        return scope != null && scope.getResourceCandidate() != null && scope.getResourceCandidate().startsWith(PREFIX);
    }

    static boolean executable(AuditScopeDefinition scope) {
        if (!recognizes(scope) || !AuditScopeDefinition.VERSION.equals(scope.getVersion()) || !"FLOW_DISCOVERY".equals(scope.getKind())
                || scope.getEntryKeys() == null || !scope.getEntryKeys().isEmpty() || scope.getObservations() == null || scope.getObservations().size() != 1) return false;
        Map<String, Object> observation = scope.getObservations().get(0);
        Map<String, Object> report = map(observation.get("coverage"));
        return KIND.equals(observation.get("kind")) && VERSION.equals(observation.get("sourceContract"))
                && VERSION.equals(report.get("version")) && Arrays.asList("GAPS", "UNKNOWN").contains(report.get("alignment"))
                && !rows(map(report.get("sourceIndex")).get("readableModuleSources")).isEmpty();
    }

    static List<SourceEvidenceRequirement> requirements(AuditScopeDefinition scope, AuditRunContext context,
            Map<String, Object> frozen, List<EntryVariant> entries, ProjectArchiveSession session) {
        try {
            if (context == null || frozen == null || !Objects.equals(context.getFactsDigest(), AuditRunContext.digest(frozen))) throw new IllegalArgumentException();
            Set<String> debts = new TreeSet<String>();
            List<AuditPlanUnit> planned = AuditPythonAuthorizationPlanner.plan(context, frozen, session, entries, debts);
            Map<String, Object> index = new AuditPythonDiscoveryIndex().check(session);
            AuditScopeDefinition expected = scope(context, report(context, frozen, index, entries, planned));
            if (!MAPPER.convertValue(expected, Map.class).equals(MAPPER.convertValue(scope, Map.class))) throw new IllegalArgumentException();
            List<SourceEvidenceRequirement> result = new ArrayList<SourceEvidenceRequirement>();
            for (Map<String, Object> raw : rows(index.get("readableModuleSources"))) {
                AuditPythonAuthorizationPlanner.sourceWire(raw);
                BusinessRelationFacts.Source source = MAPPER.convertValue(raw, BusinessRelationFacts.Source.class);
                SourceEvidenceRequirement requirement = new SourceEvidenceRequirement();
                requirement.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, source)));
                requirement.setFile(source.getFile()); requirement.setSourceSha256(source.getSourceSha256());
                requirement.setAnchorLine(1); requirement.setRequiredRange(AuditBusinessRelationGraph.range(source));
                requirement.setRangeKind("DECLARATION"); requirement.setResolution("RESOLVED"); result.add(requirement);
            }
            if (result.isEmpty()) throw new IllegalArgumentException();
            return result;
        } catch (IllegalArgumentException invalid) {
            SourceEvidenceRequirement gap = new SourceEvidenceRequirement();
            gap.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, "INVALID")));
            gap.setReasonCode("PY_AUTHZ_DISCOVERY_REPORT_OR_SOURCE_INVALID"); return Collections.singletonList(gap);
        }
    }

    private static Map<String, Object> report(AuditRunContext context, Map<String, Object> frozen, Map<String, Object> index,
            List<EntryVariant> entries, List<AuditPlanUnit> planned) {
        Map<String, Object> report = new TreeMap<String, Object>(); report.put("version", VERSION);
        report.put("snapshotId", context.getSnapshotId()); report.put("artifactSha256", context.getArtifactSha256());
        report.put("factsDigest", context.getFactsDigest()); report.put("sourceIndex", index);
        List<Map<String, Object>> expectedRoutes = rows(index.get("routeCandidates"));
        List<Map<String, Object>> expectedOperations = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> candidate : rows(index.get("operationCandidates"))) expectedOperations.add(operation(candidate));
        List<Map<String, Object>> reportedRoutes = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> reportedOperations = new ArrayList<Map<String, Object>>();
        String factsState = "MISSING";
        boolean bound = frozen != null && Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true).equals(frozen.get("_snapshotSourceBinding"))
                && Objects.equals(context.getFactsDigest(), AuditRunContext.digest(frozen));
        if (!bound) factsState = "UNBOUND_OR_DIGEST_MISMATCH";
        else if (frozen.get(AuditWorkerFacts.BUSINESS_FACTS) != null) {
            try {
                PythonAuthorizationFacts business = AuditPythonAuthorizationPlanner.decode(frozen.get(AuditWorkerFacts.BUSINESS_FACTS));
                if (!PythonAuthorizationFacts.SCHEMA_V5.equals(business.getSchemaVersion())) throw new IllegalArgumentException();
                factsState = "V5_DECODED";
                for (PythonAuthorizationFacts.Route route : business.getRoutes()) reportedRoutes.add(route(MAPPER.convertValue(route, Map.class)));
                for (PythonAuthorizationFacts.Operation operation : business.getOperations()) reportedOperations.add(operation(MAPPER.convertValue(operation, Map.class)));
            } catch (IllegalArgumentException invalid) { factsState = "CONTRACT_UNRESOLVED"; }
        }
        List<Map<String, Object>> inventory = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> expectedBindings = new ArrayList<Map<String, Object>>();
        int expectedBindingCount = 0;
        Set<String> unmatchedInventory = new TreeSet<String>();
        for (EntryVariant entry : entries) if (entry.getTransportBinding().containsKey("sourceDeclarationRouteId")) unmatchedInventory.add(entry.getEntryKey());
        for (Map<String, Object> candidate : expectedRoutes) {
            PythonAuthorizationFacts.Route expectedRoute = MAPPER.convertValue(candidate, PythonAuthorizationFacts.Route.class);
            BusinessRelationFacts.Source handler = MAPPER.convertValue(candidate.get("handlerSource"), BusinessRelationFacts.Source.class);
            expectedRoute.setFile(handler.getFile()); expectedRoute.setHandlerRef("python:" + handler.getFile() + "#" + candidate.get("handlerName"));
            for (EntryVariant entry : entries) if (AuditPythonAuthorizationPlanner.owner(entry, expectedRoute)) {
                Map<String, Object> owner = new TreeMap<String, Object>(); owner.put("route", candidate); owner.put("entryKey", entry.getEntryKey()); inventory.add(owner);
                unmatchedInventory.remove(entry.getEntryKey());
                for (Map<String, Object> operation : expectedOperations) if (Objects.equals(operation.get("handlerSource"), candidate.get("handlerSource"))) {
                    expectedBindingCount++;
                    if (expectedBindings.size() < 512) {
                        Map<String, Object> binding = new TreeMap<String, Object>(owner); binding.put("operation", operation); expectedBindings.add(binding);
                    }
                }
            }
        }
        List<Map<String, Object>> plannedBindings = new ArrayList<Map<String, Object>>();
        int plannedBindingCount = 0;
        for (AuditPlanUnit unit : planned) if (unit.getScopeDefinition() != null) for (Map<String, Object> observation : unit.getScopeDefinition().getObservations()) {
            if (!AuditPythonAuthorizationPlanner.KIND.equals(observation.get("kind"))) continue;
            plannedBindingCount++;
            if (plannedBindings.size() >= 512) continue;
            Map<String, Object> binding = new TreeMap<String, Object>(); binding.put("entryKey", observation.get("entryKey"));
            binding.put("route", route(MAPPER.convertValue(observation.get("pythonRoute"), Map.class)));
            binding.put("operation", operation(MAPPER.convertValue(observation.get("pythonOperation"), Map.class))); plannedBindings.add(binding);
        }
        List<Map<String, Object>> inventoriedRoutes = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> row : inventory) inventoriedRoutes.add(map(row.get("route")));
        Map<String, Object> differences = new TreeMap<String, Object>();
        boolean enumerated = "PARTIAL".equals(index.get("status"));
        boolean reportedKnown = Arrays.asList("V5_DECODED", "MISSING").contains(factsState);
        differences.put("missingReportedRoutes", enumerated && reportedKnown ? subtract(expectedRoutes, reportedRoutes) : null); differences.put("unexpectedReportedRoutes", enumerated && reportedKnown ? subtract(reportedRoutes, expectedRoutes) : null);
        differences.put("missingReportedOperationCandidates", enumerated && reportedKnown ? subtract(expectedOperations, reportedOperations) : null); differences.put("unexpectedReportedOperations", enumerated && reportedKnown ? subtract(reportedOperations, expectedOperations) : null);
        differences.put("missingInventoryRoutes", enumerated ? subtract(expectedRoutes, inventoriedRoutes) : null); differences.put("unexpectedInventoryEntryKeys", enumerated ? new ArrayList<String>(unmatchedInventory) : null);
        differences.put("missingPlannedOperationBindings", enumerated ? subtract(expectedBindings, plannedBindings) : null); differences.put("unexpectedPlannedOperationBindings", enumerated ? subtract(plannedBindings, expectedBindings) : null);
        boolean gaps = differences.values().stream().anyMatch(value -> value instanceof List && !((List<?>) value).isEmpty());
        boolean bindingLimit = expectedBindingCount > expectedBindings.size() || plannedBindingCount > plannedBindings.size();
        String alignment = !enumerated || bindingLimit || !rows(index.get("unresolvedPositions")).isEmpty() || !"V5_DECODED".equals(factsState) ? "UNKNOWN" : gaps ? "GAPS" : "MATCHED_IN_ENUMERATED_DOMAIN";
        Map<String, Object> counts = new TreeMap<String, Object>(); counts.put("expectedRoutes", enumerated ? expectedRoutes.size() : null); counts.put("reportedRoutes", reportedKnown ? reportedRoutes.size() : null);
        counts.put("expectedOperationCandidates", enumerated ? expectedOperations.size() : null); counts.put("reportedOperations", reportedKnown ? reportedOperations.size() : null); counts.put("inventoryBindings", inventory.size());
        counts.put("expectedOperationBindings", enumerated ? expectedBindingCount : null); counts.put("plannedOperationBindings", plannedBindingCount);
        if (bindingLimit) { report.put("comparisonDetailsPartial", true); report.put("reasonCode", "COVERAGE_OPERATION_BINDING_LIMIT"); }
        report.put("factsState", factsState); report.put("alignment", alignment); report.put("counts", counts); report.put("differences", differences);
        report.put("inventoryBindings", inventory); report.put("expectedOperationBindings", expectedBindings); report.put("plannedOperationBindings", plannedBindings);
        try {
            byte[] encoded = MAPPER.writeValueAsBytes(report);
            if (encoded.length > 1048576) {
                report.put("alignment", "UNKNOWN"); report.put("reasonCode", "COVERAGE_REPORT_BYTES_LIMIT");
                report.remove("differences"); report.remove("inventoryBindings"); report.remove("expectedOperationBindings"); report.remove("plannedOperationBindings");
                report.put("comparisonDetailsOmitted", true); encoded = MAPPER.writeValueAsBytes(report);
            }
            return MAPPER.readValue(encoded, Map.class);
        } catch (java.io.IOException invalid) { throw new IllegalArgumentException(invalid); }
    }

    private static AuditScopeDefinition scope(AuditRunContext context, Map<String, Object> report) {
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(context.getSnapshotId()); scope.setKind("FLOW_DISCOVERY");
        scope.setResourceCandidate(PREFIX + AuditRunContext.digest(Arrays.asList(context.getSnapshotId(), map(report.get("sourceIndex")).get("catalogueDigest"))));
        Map<String, Object> observation = new TreeMap<String, Object>(); observation.put("kind", KIND); observation.put("sourceContract", VERSION); observation.put("coverage", report);
        scope.getObservations().add(observation);
        scope.getDiscoveryDebts().add("PY_AUTHZ_DISCOVERY_CANDIDATE_SET_NOT_COMPLETE_DEPLOYMENT_IDENTITY_RESOURCE_OR_POLICY_PROOF");
        scope.getDiscoveryDebts().add("PY_AUTHZ_DISCOVERY_ALIGNMENT_" + report.get("alignment"));
        scope.validate(context.getSnapshotId()); return scope;
    }

    private static Map<String, Object> route(Map<String, Object> raw) {
        Map<String, Object> result = new TreeMap<String, Object>();
        for (String key : Arrays.asList("routeId", "source", "method", "path", "assemblyBinding", "handlerSource", "handlerName", "handlerLine")) result.put(key, raw.get(key));
        return result;
    }

    private static Map<String, Object> operation(Map<String, Object> raw) {
        Map<String, Object> result = new TreeMap<String, Object>(); result.put("source", raw.get("source")); result.put("handlerSource", raw.get("handlerSource")); return result;
    }

    private static List<Map<String, Object>> subtract(List<Map<String, Object>> expected, List<Map<String, Object>> actual) {
        Map<String, Integer> available = new HashMap<String, Integer>();
        for (Map<String, Object> item : actual) available.merge(AuditRunContext.digest(item), 1, Integer::sum);
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> item : expected) {
            String key = AuditRunContext.digest(item); int count = available.getOrDefault(key, 0);
            if (count == 0) result.add(item); else available.put(key, count - 1);
        }
        return result;
    }

    @SuppressWarnings("unchecked") private static Map<String, Object> map(Object value) { return value instanceof Map ? (Map<String, Object>) value : Collections.emptyMap(); }
    @SuppressWarnings("unchecked") private static List<Map<String, Object>> rows(Object value) { return value instanceof List ? (List<Map<String, Object>>) value : Collections.emptyList(); }
}
