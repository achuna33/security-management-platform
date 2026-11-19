package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import java.util.*;

public final class AuditFlowScopePlanner {
    private AuditFlowScopePlanner() { }

    public static boolean executableDiscovery(AuditScopeDefinition scope) {
        if (AuditPythonDiscoveryCoverage.recognizes(scope)) return AuditPythonDiscoveryCoverage.executable(scope);
        if (scope == null || scope.getEntryKeys() == null || scope.getObservations() == null
                || scope.getEntryKeys().size() != 1 || scope.getEntryKeys().get(0) == null
                || scope.getObservations().isEmpty() || scope.getObservations().size() > 960
                || scope.getObservations().stream().anyMatch(Objects::isNull)) return false;
        return AuditJavaBusinessScopePlanner.executableDiscovery(scope) || AuditNodeAuthorizationPlanner.executableDiscovery(scope)
                || AuditPythonAuthorizationPlanner.executableDiscovery(scope) || AuditPhpAuthorizationPlanner.executableDiscovery(scope)
                || AuditCsharpAuthorizationPlanner.executableDiscovery(scope);
    }

    public static List<AuditPlanUnit> plan(Long snapshotId, ProjectArchiveSession session, List<EntryVariant> entries) {
        return plan(snapshotId, session, entries, null, null);
    }

    public static List<AuditPlanUnit> plan(AuditRunContext context, ProjectArchiveSession session,
            List<EntryVariant> entries, Map<String, Object> facts) {
        return plan(context.getSnapshotId(), session, entries, context, facts);
    }

    private static List<AuditPlanUnit> plan(Long snapshotId, ProjectArchiveSession session, List<EntryVariant> entries,
            AuditRunContext context, Map<String, Object> facts) {
        Map<EntryRecord, EntryVariant> bindings = new IdentityHashMap<EntryRecord, EntryVariant>();
        Map<EntryRecord, List<Map<String, Object>>> callPaths = new IdentityHashMap<EntryRecord, List<Map<String, Object>>>();
        List<EntryRecord> locations = new ArrayList<EntryRecord>();
        Set<String> debts = new TreeSet<String>();
        List<EntryVariant> ordered = new ArrayList<EntryVariant>(entries);
        Set<String> entryKeys = new HashSet<String>();
        for (EntryVariant entry : ordered) {
            if (entry == null || entry.getEntryKey() == null || !snapshotId.equals(entry.getSnapshotId())
                    || !entryKeys.add(entry.getEntryKey())) throw new IllegalArgumentException("INVALID_FLOW_ENTRY_POPULATION");
        }
        ordered.sort(Comparator.comparing(EntryVariant::getEntryKey));
        for (EntryVariant entry : ordered) {
            EntryRecord location = entry.getLegacyEntry() == null ? null : com.alibaba.fastjson2.JSON.parseObject(
                    com.alibaba.fastjson2.JSON.toJSONString(entry.getLegacyEntry()), EntryRecord.class);
            if (location == null || location.getFilePath() == null || location.getMethodName() == null) {
                debts.add("FLOW_ENTRY_LOCATION_UNRESOLVED:" + entry.getEntryKey());
            } else {
                location = com.alibaba.fastjson2.JSON.parseObject(com.alibaba.fastjson2.JSON.toJSONString(location), EntryRecord.class);
                locations.add(location); bindings.put(location, entry);
            }
        }
        if (context != null) {
            AuditFlowCallGraphExpander.Expansion expanded = AuditFlowCallGraphExpander.expand(context, facts, ordered);
            debts.addAll(expanded.debts);
            for (EntryVariant entry : ordered) {
                for (AuditFlowCallGraphExpander.Target target : expanded.targets.getOrDefault(entry.getEntryKey(), Collections.emptyList())) {
                    EntryRecord location = com.alibaba.fastjson2.JSON.parseObject(
                            com.alibaba.fastjson2.JSON.toJSONString(target.location), EntryRecord.class);
                    locations.add(location); bindings.put(location, entry); callPaths.put(location, target.callPath);
                }
            }
        }
        EntryFlowExtractor.Extraction extracted = EntryFlowExtractor.extractWithDebts(session, locations);
        debts.addAll(extracted.debts);
        List<AuditPlanUnit> result = new ArrayList<AuditPlanUnit>();
        Set<String> keys = new HashSet<String>();
        Map<String, Map<String, List<EntryFlowExtractor.FlowStep>>> resources = new TreeMap<String, Map<String, List<EntryFlowExtractor.FlowStep>>>();
        Map<String, Set<String>> resourceDebts = new TreeMap<String, Set<String>>();
        for (EntryFlowExtractor.FlowUnit candidate : extracted.flows) {
            Map<String, List<EntryFlowExtractor.FlowStep>> members = resources.computeIfAbsent(candidate.resource,
                    ignored -> new TreeMap<String, List<EntryFlowExtractor.FlowStep>>());
            resourceDebts.computeIfAbsent(candidate.resource, ignored -> new TreeSet<String>()).addAll(candidate.debts);
            for (EntryFlowExtractor.FlowStep step : candidate.steps) {
                EntryVariant entry = bindings.get(step.entry);
                if (entry == null) throw new IllegalArgumentException("FLOW_ENTRY_BINDING_LOST");
                members.computeIfAbsent(entry.getEntryKey(), ignored -> new ArrayList<EntryFlowExtractor.FlowStep>()).add(step);
            }
        }
        AuditBusinessRelationGraph.Result business = context == null ? new AuditBusinessRelationGraph.Result()
                : AuditBusinessRelationGraph.assemble(context, facts, session);
        AuditInterproceduralBindings methodBindings = context == null ? null : new AuditInterproceduralBindings(context, facts, session);
        debts.addAll(business.debts);
        Map<EntryRecord, List<BusinessRelationFacts.Operation>> businessOperations = new IdentityHashMap<EntryRecord, List<BusinessRelationFacts.Operation>>();
        for (EntryFlowExtractor.FlowStep step : extracted.sourceSteps) {
            List<BusinessRelationFacts.Operation> operations = business.operations(step.entry);
            businessOperations.put(step.entry, operations);
            for (BusinessRelationFacts.Operation operation : operations) {
                String resource = "entity-candidate:" + operation.getResourceId();
                Map<String, List<EntryFlowExtractor.FlowStep>> members = resources.computeIfAbsent(resource,
                        ignored -> new TreeMap<String, List<EntryFlowExtractor.FlowStep>>());
                List<EntryFlowExtractor.FlowStep> steps = members.computeIfAbsent(bindings.get(step.entry).getEntryKey(),
                        ignored -> new ArrayList<EntryFlowExtractor.FlowStep>());
                if (!steps.contains(step)) steps.add(step);
                resourceDebts.computeIfAbsent(resource, ignored -> new TreeSet<String>()).add("BUSINESS_RESOURCE_CONNECTION_KEY_AND_POLICY_UNRESOLVED");
            }
        }
        for (Map.Entry<String, Map<String, List<EntryFlowExtractor.FlowStep>>> resource : resources.entrySet()) {
            List<String> members = new ArrayList<String>(resource.getValue().keySet());
            for (int offset = 0; offset < members.size(); offset += 12) {
                List<EntryFlowExtractor.FlowStep> steps = new ArrayList<EntryFlowExtractor.FlowStep>();
                for (String member : members.subList(offset, Math.min(offset + 12, members.size()))) {
                    steps.addAll(resource.getValue().get(member));
                }
                AuditScopeDefinition scope = new AuditScopeDefinition();
                scope.setSnapshotId(snapshotId); scope.setKind("FLOW"); scope.setResourceCandidate(resource.getKey());
                scope.setValues(new ArrayList<BusinessRelationFacts.Value>()); scope.setKeyBindings(new ArrayList<BusinessRelationFacts.KeyBinding>());
                Set<String> valueIds = new HashSet<String>(); Set<String> bindingIds = new HashSet<String>();
                scope.setPredicates(new ArrayList<BusinessRelationFacts.Predicate>()); scope.setControlBindings(new ArrayList<BusinessRelationFacts.ControlBinding>());
                scope.setCallBindings(new ArrayList<AuditCallBinding>());
                Set<String> predicateIds = new HashSet<String>(); Set<String> controlIds = new HashSet<String>();
                int remainingRelationNodes = 4096;
                int remainingConstraintUnits = 4096;
                Set<String> scopeDebts = new TreeSet<String>(resourceDebts.get(resource.getKey()));
                AuditReturnValueOrigins valueOrigins = new AuditReturnValueOrigins(methodBindings, scope, scopeDebts);
                if (members.size() > 12) scopeDebts.add("FLOW_CROSS_SHARD_RELATIONSHIPS:" + members.size());
                for (EntryFlowExtractor.FlowStep step : steps) {
                    EntryVariant entry = bindings.get(step.entry);
                    if (entry == null) throw new IllegalArgumentException("FLOW_ENTRY_BINDING_LOST");
                    if (!scope.getEntryKeys().contains(entry.getEntryKey())) scope.getEntryKeys().add(entry.getEntryKey());
                    scopeDebts.addAll(step.debts);
                    if (!businessOperations.getOrDefault(step.entry, Collections.emptyList()).isEmpty())
                        scopeDebts.add("BUSINESS_RESOURCE_CONNECTION_KEY_AND_POLICY_UNRESOLVED");
                    if (!businessOperations.getOrDefault(step.entry, Collections.emptyList()).isEmpty()) {
                        for (BusinessRelationFacts.Operation operation : businessOperations.getOrDefault(step.entry, Collections.emptyList())) {
                            if (resource.getKey().startsWith("entity-candidate:")
                                    && !resource.getKey().equals("entity-candidate:" + operation.getResourceId())) continue;
                            Map<String, Object> observed = new TreeMap<String, Object>();
                            observed.put("entryKey", entry.getEntryKey()); observed.put("kind", "DECLARED_REPOSITORY_ENTITY_OPERATION");
                            observed.put("file", operation.getSource().getFile()); observed.put("line", operation.getMethodLine());
                            observed.put("methodName", operation.getMethodName()); observed.put("operation", operation);
                            observed.put("resource", business.resources.get(operation.getResourceId()));
                            List<String> controlRefs = new ArrayList<String>();
                            List<String> predicateValueRefs = new ArrayList<String>();
                            for (BusinessRelationFacts.ControlBinding binding : business.controls.getOrDefault(operation.getOperationId(), Collections.emptyList())) {
                                BusinessRelationFacts.Predicate predicate = business.predicates.get(binding.getPredicateId());
                                if (predicate == null || !predicateIds.contains(predicate.getPredicateId()) && scope.getPredicates().size() >= 128
                                        || !controlIds.contains(binding.getBindingId()) && scope.getControlBindings().size() >= 960) {
                                    scopeDebts.add("BUSINESS_RESOURCE_CONTROL_SCOPE_LIMIT"); continue;
                                }
                                if (predicateIds.add(predicate.getPredicateId())) scope.getPredicates().add(predicate);
                                if (controlIds.add(binding.getBindingId())) scope.getControlBindings().add(binding);
                                controlRefs.add(binding.getBindingId());
                                if (predicate.getInputs() != null) for (BusinessRelationFacts.PredicateInput input : predicate.getInputs())
                                    predicateValueRefs.add(input.getValueId());
                            }
                            observed.put("controlRefs", controlRefs);
                            for (String reason : business.debts) if (reason.startsWith("BUSINESS_RESOURCE_")) scopeDebts.add(reason);
                            if (operation.getArgumentValueRefs() != null) {
                                List<String> refs = new ArrayList<String>(); List<String> bindingRefs = new ArrayList<String>();
                                List<String> roots = new ArrayList<String>(operation.getArgumentValueRefs()); roots.addAll(predicateValueRefs);
                                for (BusinessRelationFacts.Value value : business.values(roots)) {
                                    if (!valueIds.contains(value.getValueId()) && scope.getValues().size() >= 512) {
                                        scopeDebts.add("BUSINESS_RESOURCE_VALUE_SCOPE_LIMIT"); continue;
                                    }
                                    if (valueIds.add(value.getValueId())) scope.getValues().add(value);
                                    refs.add(value.getValueId());
                                }
                                for (BusinessRelationFacts.KeyBinding binding : business.bindings.getOrDefault(operation.getOperationId(), Collections.emptyList())) {
                                    if (!bindingIds.contains(binding.getBindingId()) && scope.getKeyBindings().size() >= 960) {
                                        scopeDebts.add("BUSINESS_RESOURCE_KEY_BINDING_SCOPE_LIMIT"); continue;
                                    }
                                    if (bindingIds.add(binding.getBindingId())) scope.getKeyBindings().add(binding);
                                    bindingRefs.add(binding.getBindingId());
                                }
                                observed.put("valueRefs", refs); observed.put("bindingRefs", bindingRefs);
                                observed.put("valueRelationship", "SOURCE_BOUND_WORKER_REPORTED_NOT_POLICY_OR_EXECUTION_PROOF");
                                scopeDebts.add("BUSINESS_RESOURCE_VALUE_FLOW_WORKER_REPORTED_NOT_POLICY_OR_EXECUTION_PROOF");
                                for (String reason : business.debts) if (reason.startsWith("BUSINESS_RESOURCE_")) scopeDebts.add(reason);
                            }
                            observed.put("relationship", "DECLARED_ENTITY_CANDIDATE_NOT_KEY_CONNECTION_OR_EXECUTION_PROOF");
                            List<Map<String, Object>> predicateRelations = new ArrayList<Map<String, Object>>();
                            List<Map<String, Object>> operationConstraints = new ArrayList<Map<String, Object>>();
                            for (BusinessRelationFacts.ControlBinding binding : business.controls.getOrDefault(operation.getOperationId(), Collections.emptyList())) {
                                AuditJavaPredicateRelations.Relation relation = business.predicateRelations.get(binding.getPredicateId());
                                if (relation == null || !controlRefs.contains(binding.getBindingId())) continue;
                                boolean inputsPresent = true;
                                Object rawPredicateValues = observed.get("valueRefs");
                                for (BusinessRelationFacts.PredicateInput input : business.predicates.get(binding.getPredicateId()).getInputs())
                                    if (!(rawPredicateValues instanceof List) || !((List<?>) rawPredicateValues).contains(input.getValueId())) inputsPresent = false;
                                if (!inputsPresent) { scopeDebts.add("BUSINESS_RESOURCE_PREDICATE_RELATION_VALUE_SCOPE_INCOMPLETE"); continue; }
                                if (relation.size() > remainingRelationNodes) { scopeDebts.add("BUSINESS_RESOURCE_PREDICATE_RELATION_SCOPE_LIMIT"); continue; }
                                remainingRelationNodes -= relation.size(); predicateRelations.add(relation.observation(binding));
                                Map<String, Object> constraint = business.operationConstraints.get(binding.getBindingId());
                                if (constraint != null) {
                                    int units = ((Number) constraint.get("workUnits")).intValue();
                                    if (units > remainingConstraintUnits) scopeDebts.add("BUSINESS_RESOURCE_OPERATION_CONSTRAINTS_SCOPE_LIMIT");
                                    else { remainingConstraintUnits -= units; operationConstraints.add(constraint); }
                                }
                            }
                            if (!predicateRelations.isEmpty()) observed.put("predicateRelations", predicateRelations);
                            if (!operationConstraints.isEmpty()) observed.put("operationConstraints", operationConstraints);
                            if (callPaths.containsKey(step.entry)) {
                                observed.put("callPath", callPaths.get(step.entry));
                                attachCalls(methodBindings, scope, observed, entry.getEntryKey(), callPaths.get(step.entry), scopeDebts);
                            }
                            List<BusinessRelationFacts.Predicate> operationPredicates = new ArrayList<BusinessRelationFacts.Predicate>();
                            for (BusinessRelationFacts.ControlBinding binding : business.controls.getOrDefault(operation.getOperationId(), Collections.emptyList())) {
                                BusinessRelationFacts.Predicate predicate = business.predicates.get(binding.getPredicateId());
                                if (predicate != null && operationPredicates.stream().noneMatch(previous -> previous.getPredicateId().equals(predicate.getPredicateId()))) operationPredicates.add(predicate);
                            }
                            valueOrigins.attach(observed, entry, operation, operationPredicates, callPaths.get(step.entry));
                            if (scope.getObservations().size() < 960) scope.getObservations().add(observed);
                            else scopeDebts.add("FLOW_OBSERVATION_LIMIT");
                        }
                    }
                    for (EntryFlowExtractor.FlowFact fact : step.facts) {
                        Map<String, Object> observed = new TreeMap<String, Object>();
                        observed.put("entryKey", entry.getEntryKey()); observed.put("kind", fact.kind);
                        observed.put("text", fact.text); observed.put("file", fact.file); observed.put("line", fact.line);
                        observed.put("methodName", step.entry.getMethodName());
                        observed.put("relationship", "OBSERVED_TEXT_NOT_PROVEN_RESOURCE_OR_ORDER");
                        if (callPaths.containsKey(step.entry)) {
                            observed.put("callPath", callPaths.get(step.entry));
                            attachCalls(methodBindings, scope, observed, entry.getEntryKey(), callPaths.get(step.entry), scopeDebts);
                            observed.put("methodRef", step.entry.getLogicalId());
                        }
                        if (scope.getObservations().size() < 960) scope.getObservations().add(observed);
                        else scopeDebts.add("FLOW_OBSERVATION_LIMIT");
                    }
                }
                if (scope.getEntryKeys().size() < 2) {
                    if (AuditJavaBusinessScopePlanner.promoteSingleton(scope, scopeDebts)) {
                        if (members.size() > 12) scopeDebts.add("FLOW_SINGLETON_SHARD_RELATIONSHIPS_UNRESOLVED");
                        Collections.sort(scope.getEntryKeys()); scope.setDiscoveryDebts(new ArrayList<String>(scopeDebts));
                        scope.validate(snapshotId);
                        if (keys.add(scope.unitKey())) result.add(unit(scope));
                        continue;
                    }
                    if (entries.size() > 1) {
                        debts.add("FLOW_SINGLE_ENTRY_RESOURCE_UNRESOLVED:" + scope.getResourceCandidate()
                                + ":" + scope.getEntryKeys());
                    }
                    if (scopeDebts.stream().anyMatch(reason -> reason.startsWith("FLOW_CROSS_SHARD"))) {
                        debts.add("FLOW_SINGLETON_SHARD_NOT_AUDITED:" + scope.getEntryKeys());
                    }
                    continue;
                }
                Collections.sort(scope.getEntryKeys());
                scope.setDiscoveryDebts(new ArrayList<String>(scopeDebts));
                scope.validate(snapshotId);
                if (keys.add(scope.unitKey())) result.add(unit(scope));
            }
        }
        if (context != null) result.addAll(AuditGoSqlFlowPlanner.plan(context, facts, session, ordered, debts));
        if (context != null) result.addAll(AuditNodeAuthorizationPlanner.plan(context, facts, session, ordered, debts));
        if (context != null) result.addAll(AuditPythonAuthorizationPlanner.plan(context, facts, session, ordered, debts));
        if (context != null) result.addAll(AuditPhpAuthorizationPlanner.plan(context, facts, session, ordered, debts));
        if (context != null) result.addAll(AuditCsharpAuthorizationPlanner.plan(context, facts, session, ordered, debts));
        if (context != null) result.addAll(AuditPythonDiscoveryCoverage.plan(context, facts, session, ordered, result));
        if (entries.isEmpty()) debts.add("FLOW_ENTRY_INVENTORY_EMPTY");
        if (!debts.isEmpty()) {
            AuditScopeDefinition inventory = new AuditScopeDefinition();
            inventory.setSnapshotId(snapshotId); inventory.setKind("FLOW_DISCOVERY");
            List<String> bounded = new ArrayList<String>(debts);
            if (bounded.size() > 499) {
                bounded = new ArrayList<String>(bounded.subList(0, 499));
                bounded.add("FLOW_DISCOVERY_DEBT_LIMIT:" + debts.size());
            }
            inventory.setDiscoveryDebts(bounded);
            result.add(unit(inventory));
        }
        for (AuditPlanUnit unit : result) {
            AuditScopeDefinition scope = unit.getScopeDefinition();
            if (scope.getEntryKeys().isEmpty()) continue;
            scope.setBusinessInvariants(AuditBusinessInvariantRelations.derive(scope));
            scope.validate(snapshotId);
            unit.setUnitKey(scope.unitKey());
        }
        return result;
    }

    private static void attachCalls(AuditInterproceduralBindings bindings, AuditScopeDefinition scope, Map<String, Object> observation,
            String entryKey, List<Map<String, Object>> path, Set<String> debts) {
        List<String> references = new ArrayList<String>(); observation.put("callBindingRefs", references);
        if (bindings == null) { debts.add("BUSINESS_RESOURCE_CALL_MAPPING_UNAVAILABLE"); return; }
        for (AuditCallBinding binding : bindings.derive(entryKey, path, debts)) {
            if (scope.getCallBindings().stream().noneMatch(previous -> previous.getBindingId().equals(binding.getBindingId()))) {
                if (scope.getCallBindings().size() >= 128) { debts.add("BUSINESS_RESOURCE_CALL_MAPPING_SCOPE_LIMIT"); continue; }
                scope.getCallBindings().add(binding);
            }
            references.add(binding.getBindingId());
        }
    }

    private static AuditPlanUnit unit(AuditScopeDefinition scope) {
        scope.validate(scope.getSnapshotId());
        AuditPlanUnit unit = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, scope.getEntryKeys());
        unit.setScopeDefinition(scope);
        return unit;
    }
}
