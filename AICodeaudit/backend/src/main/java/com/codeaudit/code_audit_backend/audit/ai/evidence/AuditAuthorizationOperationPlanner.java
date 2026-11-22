package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanLimits;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * 授权操作清单与 AUTHORIZATION_OPERATION 单元规划（authorization-operation-inventory/1）。
 *
 * 依赖方向（方案 §3.2）：直接从冻结 facts 派生的既有入口/FLOW scope 的观察事实展开，
 * 不以 N6 派生摘要（businessInvariants）为输入，不与 N6 形成摘要依赖环。
 * 操作清单生成不依赖 SAST 命中；无法解析的方法保留为未处理记录，不从清单中静默消失（§5.1）。
 *
 * 清单是（上下文、入口、flow 单元、facts、政策摘要、操作帽）的确定性纯函数，
 * 聚合口径可按同参数随时重算；逐单元 inventoryDigest 绑定进 scope。
 */
public final class AuditAuthorizationOperationPlanner {
    public static final String VERSION = "authorization-operation-planner/1";
    public static final String INVENTORY_VERSION = "authorization-operation-inventory/1";
    public static final String BOUNDARY = "OPERATION_INVENTORY_FROZEN_FACT_DERIVED_NOT_RUNTIME_OR_POLICY_PROOF";
    public static final String JAVA_SUPPORT_DOMAIN = "java:spring-boot-2.7/mvc/jpa";
    public static final String PYTHON_SUPPORT_DOMAIN = "python:fastapi/sqlalchemy";

    private AuditAuthorizationOperationPlanner() { }

    @Data
    public static class PlannedOperations {
        private List<AuditPlanUnit> units = new ArrayList<AuditPlanUnit>();
        private Inventory inventory = new Inventory();
    }

    @Data
    public static class Inventory {
        private String version = INVENTORY_VERSION;
        private String status = "PARTIAL";
        private String boundary = BOUNDARY;
        private String plannerVersion = VERSION;
        private String inventoryDigest;
        private String policyContextDigest;
        private int perEntryCap;
        private int identifiedCount;
        private int processedCount;
        private int unprocessedCount;
        private Map<String, EntryCount> perEntry = new TreeMap<String, EntryCount>();
        private Map<String, List<String>> candidateIdentities = new TreeMap<String, List<String>>();
        private List<String> debts = new ArrayList<String>();

        @Data
        public static class EntryCount {
            private int identified;
            private int processed;
            private int unprocessed;
        }
    }

    public static PlannedOperations plan(AuditRunContext context, List<EntryVariant> entries,
            List<AuditPlanUnit> flowUnits, ObjectMapper mapper, String policyContextDigest, Integer perEntryCapOverride) {
        if (context == null || entries == null || flowUnits == null || mapper == null) {
            throw new IllegalArgumentException("INVALID_AUTHZ_PLANNER_INPUT");
        }
        int perEntryCap = perEntryCapOverride == null ? AuditPlanLimits.MAX_AUTHZ_OPERATIONS_PER_ENTRY : perEntryCapOverride;
        boolean capChoice = false;
        for (int choice : AuditPlanLimits.AUTHZ_OPERATION_CAP_CHOICES) capChoice |= choice == perEntryCap;
        if (!capChoice) {
            throw new IllegalArgumentException("INVALID_AUTHZ_OPERATION_CAP");
        }
        Map<String, EntryVariant> population = new HashMap<String, EntryVariant>();
        for (EntryVariant entry : entries) {
            if (entry == null || entry.getEntryKey() == null || !context.getSnapshotId().equals(entry.getSnapshotId())
                    || population.put(entry.getEntryKey(), entry) != null) {
                throw new IllegalArgumentException("INVALID_AUTHZ_ENTRY_POPULATION");
            }
        }
        Map<String, List<Candidate>> candidatesByEntry = new TreeMap<String, List<Candidate>>();
        PlannedOperations result = new PlannedOperations();
        Inventory inventory = result.getInventory();
        inventory.setPolicyContextDigest(policyContextDigest);
        inventory.setPerEntryCap(perEntryCap);
        for (AuditPlanUnit unit : flowUnits) {
            if (unit == null || unit.getScopeDefinition() == null) continue;
            AuditScopeDefinition scope = unit.getScopeDefinition();
            if (!Arrays.asList("FLOW", "FLOW_DISCOVERY").contains(scope.getKind())
                    || scope.getEntryKeys() == null || scope.getEntryKeys().isEmpty()
                    || scope.getObservations() == null || scope.getObservations().isEmpty()) {
                continue;
            }
            // 不消费 businessInvariants（N6 派生摘要），避免摘要依赖环。
            List<Map<String, Object>> observations = normalizedObservations(scope, mapper);
            Map<String, BusinessRelationFacts.KeyBinding> keyBindings = index(scope.getKeyBindings());
            Map<String, BusinessRelationFacts.Value> values = indexValues(scope.getValues());
            Map<String, BusinessRelationFacts.Predicate> predicates = indexPredicates(scope.getPredicates());
            Map<String, BusinessRelationFacts.ControlBinding> controls = indexControls(scope.getControlBindings());
            for (Map<String, Object> observation : observations) {
                if (observation == null) continue;
                Object rawEntryKey = observation.get("entryKey");
                if (!(rawEntryKey instanceof String) || !population.containsKey(rawEntryKey)) continue;
                String entryKey = (String) rawEntryKey;
                Candidate candidate = candidate(context, entryKey, scope, observation,
                        keyBindings, values, predicates, controls, inventory);
                if (candidate == null) continue;
                candidate.payload.setPolicyContextDigest(policyContextDigest);
                List<Candidate> group = candidatesByEntry.computeIfAbsent(entryKey, ignored -> new ArrayList<Candidate>());
                if (group.stream().noneMatch(previous -> previous.dedupKey.equals(candidate.dedupKey))) group.add(candidate);
            }
        }
        for (Map.Entry<String, List<Candidate>> group : candidatesByEntry.entrySet()) {
            Inventory.EntryCount count = new Inventory.EntryCount();
            group.getValue().sort(Comparator.<Candidate, String>comparing(candidate -> candidate.dedupKey));
            List<String> identities = new ArrayList<String>();
            for (Candidate candidate : group.getValue()) identities.add(candidate.dedupKey);
            inventory.getCandidateIdentities().put(group.getKey(), identities);
            count.identified = group.getValue().size();
            for (Candidate candidate : group.getValue()) {
                if (inventory.processedCount >= AuditPlanLimits.MAX_V2_PLAN_UNITS) break;
                if (count.processed >= perEntryCap) break;
                count.processed++;
                inventory.processedCount++;
                result.getUnits().add(unit(context, population.get(group.getKey()), candidate, mapper));
            }
            count.unprocessed = count.identified - count.processed;
            inventory.identifiedCount += count.identified;
            inventory.unprocessedCount += count.unprocessed;
            inventory.getPerEntry().put(group.getKey(), count);
            if (count.unprocessed > 0) inventory.getDebts().add("AUTHZ_OPERATION_CAP_TRUNCATED:" + group.getKey() + ":" + count.unprocessed);
        }
        if (inventory.unprocessedCount > 0) inventory.getDebts().add("AUTHZ_INVENTORY_UNPROCESSED:" + inventory.unprocessedCount);
        inventory.setDebts(new ArrayList<String>(new java.util.TreeSet<String>(inventory.getDebts())));
        inventory.setInventoryDigest(AuditRunContext.digest(Arrays.asList(INVENTORY_VERSION, VERSION,
                context.getSnapshotId(), context.getArtifactSha256(), policyContextDigest, perEntryCap,
                inventory.identifiedCount, inventory.processedCount, inventory.unprocessedCount,
                inventory.getPerEntry(), inventory.getDebts(), inventory.getCandidateIdentities())));
        for (AuditPlanUnit unit : result.getUnits()) {
            unit.getScopeDefinition().getAuthorizationOperation().setInventoryDigest(inventory.getInventoryDigest());
            unit.setUnitKey(unit.getScopeDefinition().unitKey());
        }
        return result;
    }

    private static AuditPlanUnit unit(AuditRunContext context, EntryVariant entry, Candidate candidate, ObjectMapper mapper) {
        AuditScopeDefinition scope = new AuditScopeDefinition();
        scope.setVersion(AuditScopeDefinition.AUTHZ_VERSION);
        scope.setSnapshotId(context.getSnapshotId());
        scope.setKind("AUTHORIZATION_OPERATION");
        scope.setEntryKeys(new ArrayList<String>(Arrays.asList(entry.getEntryKey())));
        Map<String, Object> observation = mapper.convertValue(candidate.observation, Map.class);
        scope.getObservations().add(observation);
        if (!candidate.values.isEmpty()) scope.setValues(new ArrayList<BusinessRelationFacts.Value>(candidate.values));
        if (!candidate.keyBindings.isEmpty()) scope.setKeyBindings(new ArrayList<BusinessRelationFacts.KeyBinding>(candidate.keyBindings));
        if (!candidate.predicates.isEmpty()) scope.setPredicates(new ArrayList<BusinessRelationFacts.Predicate>(candidate.predicates));
        if (!candidate.controls.isEmpty()) scope.setControlBindings(new ArrayList<BusinessRelationFacts.ControlBinding>(candidate.controls));
        scope.setAuthorizationOperation(candidate.payload);
        scope.validate(context.getSnapshotId());
        AuditPlanUnit unit = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.OBJECT_AUTHORIZATION, 0.8,
                new ArrayList<String>(Arrays.asList(entry.getSourceFile() == null ? "UNRESOLVED_SOURCE" : entry.getSourceFile())));
        unit.setScopeDefinition(scope);
        return unit;
    }

    private static Candidate candidate(AuditRunContext context, String entryKey, AuditScopeDefinition scope,
            Map<String, Object> observation,
            Map<String, BusinessRelationFacts.KeyBinding> keyBindings, Map<String, BusinessRelationFacts.Value> values,
            Map<String, BusinessRelationFacts.Predicate> predicates, Map<String, BusinessRelationFacts.ControlBinding> controls,
            Inventory inventory) {
        Candidate candidate = new Candidate();
        candidate.observation = observation;
        Map<?, ?> operation = map(observation.get("pythonOperation"));
        String language;
        if (operation != null) {
            language = "python";
            candidate.payload = AuditAuthorizationOperationScope.fromObservation(observation);
        } else {
            operation = map(observation.get("operation"));
            if (operation != null && operation.get("operationId") instanceof String
                    && Arrays.asList("READ", "WRITE", "DELETE").contains(operation.get("kind"))) {
                language = "java";
                candidate.payload = AuditAuthorizationOperationScope.fromObservation(observation);
                copyJavaFacts(observation, operation, candidate, keyBindings, values, predicates, controls);
            } else if (map(observation.get("goSqlOperation")) != null) {
                language = "go";
            } else if (map(observation.get("nodeOperation")) != null) {
                language = "node";
            } else if (map(observation.get("phpOperation")) != null) {
                language = "php";
            } else if (map(observation.get("csharpOperation")) != null) {
                language = "csharp";
            } else {
                return null;
            }
        }
        if (!"python".equals(language) && !"java".equals(language)) {
            // 首批支持域外：清单可见但未处理，不静默消失（§2.3 后续批次）。
            inventory.getDebts().add("AUTHZ_ADAPTER_OUT_OF_FIRST_BATCH:" + language);
            return null;
        }
        candidate.dedupKey = candidate.payload.operationRef(context.getSnapshotId(), entryKey);
        return candidate;
    }

    private static void copyJavaFacts(Map<String, Object> observation,
            Map<?, ?> operation, Candidate candidate,
            Map<String, BusinessRelationFacts.KeyBinding> keyBindings, Map<String, BusinessRelationFacts.Value> values,
            Map<String, BusinessRelationFacts.Predicate> predicates, Map<String, BusinessRelationFacts.ControlBinding> controls) {
        // 复制 observation 引用的键绑定/谓词/控制绑定/值，保持对象元组证据链。
        for (String ref : strings(observation.get("bindingRefs"))) {
            BusinessRelationFacts.KeyBinding binding = keyBindings.get(ref);
            if (binding != null) candidate.keyBindings.add(binding);
        }
        for (String ref : strings(observation.get("controlRefs"))) {
            BusinessRelationFacts.ControlBinding control = controls.get(ref);
            if (control != null) candidate.controls.add(control);
        }
        for (String ref : strings(observation.get("valueRefs"))) {
            BusinessRelationFacts.Value value = values.get(ref);
            if (value != null) candidate.values.add(value);
        }
        for (BusinessRelationFacts.ControlBinding control : candidate.controls) {
            BusinessRelationFacts.Predicate predicate = predicates.get(control.getPredicateId());
            if (predicate != null && !candidate.predicates.contains(predicate)) candidate.predicates.add(predicate);
        }
        List<String> valueRefs = new ArrayList<String>(strings(operation.get("argumentValueRefs")));
        for (BusinessRelationFacts.KeyBinding binding : candidate.keyBindings) valueRefs.add(binding.getValueId());
        for (BusinessRelationFacts.Predicate predicate : candidate.predicates) {
            if (predicate.getInputs() != null) for (BusinessRelationFacts.PredicateInput input : predicate.getInputs()) {
                if (input != null) valueRefs.add(input.getValueId());
            }
        }
        for (BusinessRelationFacts.Value value : candidate.values) valueRefs.add(value.getValueId());
        java.util.Set<String> visited = new java.util.HashSet<String>();
        for (int index = 0; index < valueRefs.size(); index++) {
            String ref = valueRefs.get(index);
            if (!visited.add(ref)) continue;
            BusinessRelationFacts.Value value = values.get(ref);
            if (value == null) continue;
            if (!candidate.values.contains(value)) candidate.values.add(value);
            if (value.getInputs() != null) valueRefs.addAll(value.getInputs());
        }
    }

    private static List<Map<String, Object>> normalizedObservations(AuditScopeDefinition scope, ObjectMapper mapper) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> observation : scope.getObservations()) {
            if (observation != null) {
                Map<String, Object> normalized = mapper.convertValue(observation, Map.class);
                Map<String, Object> table = new TreeMap<String, Object>();
                if (scope.getSourceFactTable() != null) table.putAll(scope.getSourceFactTable());
                Map<?, ?> localTable = map(normalized.get("sourceFactTable"));
                if (localTable != null) for (Map.Entry<?, ?> item : localTable.entrySet()) {
                    String key = String.valueOf(item.getKey());
                    if (table.containsKey(key) && !AuditRunContext.digest(table.get(key)).equals(AuditRunContext.digest(item.getValue()))) {
                        throw new IllegalArgumentException("AUTHZ_SOURCE_FACT_TABLE_CONFLICT");
                    }
                    table.put(key, item.getValue());
                }
                result.add((Map<String, Object>) resolveFacts(normalized, table, new java.util.HashSet<String>()));
            }
        }
        return result;
    }

    private static Object resolveFacts(Object value, Map<String, Object> table, java.util.Set<String> resolving) {
        if (value instanceof Map) {
            Map<?, ?> fact = (Map<?, ?>) value;
            if (fact.containsKey("sourceFactRef")) {
                String ref = string(fact.get("sourceFactRef"));
                Object target = table.get(ref);
                if (ref == null || target == null || !AuditRunContext.digest(target).equals(fact.get("sourceFactDigest")) || !resolving.add(ref)) {
                    throw new IllegalArgumentException("AUTHZ_SOURCE_FACT_REFERENCE_INVALID");
                }
                Object resolved = resolveFacts(target, table, resolving);
                resolving.remove(ref);
                return resolved;
            }
            Map<String, Object> resolved = new TreeMap<String, Object>();
            for (Map.Entry<?, ?> item : fact.entrySet()) {
                resolved.put(String.valueOf(item.getKey()), resolveFacts(item.getValue(), table, resolving));
            }
            return resolved;
        }
        if (value instanceof List) {
            List<Object> resolved = new ArrayList<Object>();
            for (Object item : (List<?>) value) resolved.add(resolveFacts(item, table, resolving));
            return resolved;
        }
        return value;
    }

    private static Map<String, BusinessRelationFacts.KeyBinding> index(List<BusinessRelationFacts.KeyBinding> bindings) {
        Map<String, BusinessRelationFacts.KeyBinding> result = new HashMap<String, BusinessRelationFacts.KeyBinding>();
        if (bindings == null) return result;
        for (BusinessRelationFacts.KeyBinding binding : bindings) {
            if (binding != null && binding.getBindingId() != null) result.put(binding.getBindingId(), binding);
        }
        return result;
    }

    private static Map<String, BusinessRelationFacts.Value> indexValues(List<BusinessRelationFacts.Value> facts) {
        Map<String, BusinessRelationFacts.Value> result = new HashMap<String, BusinessRelationFacts.Value>();
        if (facts == null) return result;
        for (BusinessRelationFacts.Value value : facts) {
            if (value != null && value.getValueId() != null) result.put(value.getValueId(), value);
        }
        return result;
    }

    private static Map<String, BusinessRelationFacts.Predicate> indexPredicates(List<BusinessRelationFacts.Predicate> facts) {
        Map<String, BusinessRelationFacts.Predicate> result = new HashMap<String, BusinessRelationFacts.Predicate>();
        if (facts == null) return result;
        for (BusinessRelationFacts.Predicate predicate : facts) {
            if (predicate != null && predicate.getPredicateId() != null) result.put(predicate.getPredicateId(), predicate);
        }
        return result;
    }

    private static Map<String, BusinessRelationFacts.ControlBinding> indexControls(List<BusinessRelationFacts.ControlBinding> facts) {
        Map<String, BusinessRelationFacts.ControlBinding> result = new HashMap<String, BusinessRelationFacts.ControlBinding>();
        if (facts == null) return result;
        for (BusinessRelationFacts.ControlBinding control : facts) {
            if (control != null && control.getBindingId() != null) result.put(control.getBindingId(), control);
        }
        return result;
    }

    private static Map<?, ?> map(Object value) {
        return value instanceof Map ? (Map<?, ?>) value : null;
    }

    private static String string(Object value) {
        return value instanceof String && !((String) value).trim().isEmpty() ? (String) value : null;
    }

    private static List<String> strings(Object value) {
        List<String> result = new ArrayList<String>();
        if (value instanceof List) {
            for (Object item : (List<?>) value) if (item instanceof String) result.add((String) item);
        }
        return result;
    }

    @Data
    private static class Candidate {
        private String dedupKey;
        private Map<String, Object> observation;
        private AuditAuthorizationOperationScope payload;
        private final List<BusinessRelationFacts.Value> values = new ArrayList<BusinessRelationFacts.Value>();
        private final List<BusinessRelationFacts.KeyBinding> keyBindings = new ArrayList<BusinessRelationFacts.KeyBinding>();
        private final List<BusinessRelationFacts.Predicate> predicates = new ArrayList<BusinessRelationFacts.Predicate>();
        private final List<BusinessRelationFacts.ControlBinding> controls = new ArrayList<BusinessRelationFacts.ControlBinding>();
    }
}
