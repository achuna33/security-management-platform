package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.LinkedHashMap;

@Data
public class AuditScopeDefinition {
    public static final String VERSION = "snapshot-flow-scope/2.11";
    /** AUTHORIZATION_OPERATION 单元使用独立版本分支与 authz: key 前缀；旧 FLOW 序列化与 key 不变（§11.1）。 */
    public static final String AUTHZ_VERSION = "authorization-operation-scope/1";
    private String version = VERSION;
    private Long snapshotId;
    private String kind;
    private String resourceCandidate;
    private List<String> entryKeys = new ArrayList<String>();
    private List<Map<String, Object>> observations = new ArrayList<Map<String, Object>>();
    private List<String> discoveryDebts = new ArrayList<String>();
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<BusinessRelationFacts.Value> values;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<BusinessRelationFacts.KeyBinding> keyBindings;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<BusinessRelationFacts.Predicate> predicates;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<BusinessRelationFacts.ControlBinding> controlBindings;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<AuditCallBinding> callBindings;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<AuditValueOrigin> valueOrigins;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private AuditBusinessInvariantRelations businessInvariants;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private AuditAuthorizationOperationScope authorizationOperation;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private Map<String, Object> sourceFactTable;

    public String unitKey() {
        if (AUTHZ_VERSION.equals(version)) {
            return "authz:" + AuditRunContext.digest(new com.fasterxml.jackson.databind.ObjectMapper()
                    .convertValue(this, Object.class));
        }
        Object canonical = java.util.Arrays.asList("snapshot-flow-scope/2.3", "snapshot-flow-scope/2.4", "snapshot-flow-scope/2.5", "snapshot-flow-scope/2.6", "snapshot-flow-scope/2.7", "snapshot-flow-scope/2.8", "snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", VERSION).contains(version)
                ? new com.fasterxml.jackson.databind.ObjectMapper().convertValue(this, Object.class) : this;
        return "flow:" + AuditRunContext.digest(canonical);
    }

    public void validate(Long expectedSnapshotId) {
        if (AUTHZ_VERSION.equals(version)) {
            validateAuthorization(expectedSnapshotId);
            return;
        }
        if (!java.util.Arrays.asList("snapshot-flow-scope/2.0", "snapshot-flow-scope/2.1", "snapshot-flow-scope/2.2", "snapshot-flow-scope/2.3", "snapshot-flow-scope/2.4", "snapshot-flow-scope/2.5", "snapshot-flow-scope/2.6", "snapshot-flow-scope/2.7", "snapshot-flow-scope/2.8", "snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", VERSION).contains(version)
                || !java.util.Objects.equals(expectedSnapshotId, snapshotId)
                || !("FLOW".equals(kind) || "FLOW_DISCOVERY".equals(kind))
                || entryKeys == null || entryKeys.size() > 12 || observations == null || observations.size() > 960
                || discoveryDebts == null || discoveryDebts.size() > 500
                || values != null && values.size() > 512 || keyBindings != null && keyBindings.size() > 960
                || values != null && values.stream().anyMatch(value -> value == null || value.getValueId() == null)
                || keyBindings != null && keyBindings.stream().anyMatch(binding -> binding == null || binding.getBindingId() == null)
                || values != null && values.stream().map(BusinessRelationFacts.Value::getValueId).distinct().count() != values.size()
                || keyBindings != null && keyBindings.stream().map(BusinessRelationFacts.KeyBinding::getBindingId).distinct().count() != keyBindings.size()
                || !java.util.Arrays.asList("snapshot-flow-scope/2.5", "snapshot-flow-scope/2.6", "snapshot-flow-scope/2.7", "snapshot-flow-scope/2.8", "snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", VERSION).contains(version) && (values != null || keyBindings != null)
                || !java.util.Arrays.asList("snapshot-flow-scope/2.6", "snapshot-flow-scope/2.7", "snapshot-flow-scope/2.8", "snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", VERSION).contains(version) && (predicates != null || controlBindings != null)
                || !java.util.Arrays.asList("snapshot-flow-scope/2.7", "snapshot-flow-scope/2.8", "snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", VERSION).contains(version) && predicates != null && predicates.stream().anyMatch(value -> value != null
                && (value.getInputs() != null || value.getInputReasonCode() != null || !"UNRESOLVED".equals(value.getInputResolution())))
                || !java.util.Arrays.asList("snapshot-flow-scope/2.7", "snapshot-flow-scope/2.8", "snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", VERSION).contains(version) && observations != null && observations.stream().anyMatch(AuditScopeDefinition::hasInputOperation)
                || !java.util.Arrays.asList("snapshot-flow-scope/2.8", "snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", VERSION).contains(version) && callBindings != null
                || callBindings != null && (callBindings.size() > 128 || callBindings.stream().anyMatch(binding -> binding == null || !binding.valid() || !entryKeys.contains(binding.getEntryKey()))
                || callBindings.stream().map(AuditCallBinding::getBindingId).distinct().count() != callBindings.size())
                || !java.util.Arrays.asList("snapshot-flow-scope/2.8", "snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", VERSION).contains(version) && observations != null && observations.stream().anyMatch(observation -> observation != null && observation.containsKey("callBindingRefs"))
                || !java.util.Arrays.asList("snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", VERSION).contains(version) && (valueOrigins != null || observations != null && observations.stream().anyMatch(observation -> observation != null
                && (observation.containsKey("operationOriginRefs") || observation.containsKey("predicateOriginRefs"))))
                || predicates != null && (predicates.size() > 128 || predicates.stream().anyMatch(value -> value == null || value.getPredicateId() == null)
                || predicates.stream().map(BusinessRelationFacts.Predicate::getPredicateId).distinct().count() != predicates.size())
                || predicates != null && predicates.stream().anyMatch(value -> value != null && value.getInputs() != null
                && (value.getInputs().size() > 16 || value.getInputs().stream().anyMatch(input -> input == null || input.getValueId() == null || input.getSource() == null)))
                || controlBindings != null && (controlBindings.size() > 960 || controlBindings.stream().anyMatch(value -> value == null || value.getBindingId() == null)
                || controlBindings.stream().map(BusinessRelationFacts.ControlBinding::getBindingId).distinct().count() != controlBindings.size())
                || new java.util.HashSet<String>(entryKeys).size() != entryKeys.size()
                || entryKeys.contains(null) || entryKeys.contains("")
                || "FLOW".equals(kind) && (entryKeys.size() < 2 || resourceCandidate == null)
                || "FLOW_DISCOVERY".equals(kind) && discoveryDebts.isEmpty()) {
            throw new IllegalArgumentException("INVALID_FLOW_SCOPE");
        }
        if (businessInvariants != null) {
            if (!VERSION.equals(version)) throw new IllegalArgumentException("BUSINESS_INVARIANT_SCOPE_VERSION_MISMATCH");
            businessInvariants.validate(this);
        }
        if (valueOrigins != null) {
            if (valueOrigins.size() > 512) throw new IllegalArgumentException("INVALID_FLOW_ORIGIN_LIMIT");
            Map<String, AuditValueOrigin> previous = new LinkedHashMap<String, AuditValueOrigin>();
            Map<String, AuditCallBinding> calls = new HashMap<String, AuditCallBinding>();
            if (callBindings != null) for (AuditCallBinding binding : callBindings) calls.put(binding.getBindingId(), binding);
            for (AuditValueOrigin origin : valueOrigins) {
                if (origin == null || !entryKeys.contains(origin.getEntryKey()) || previous.containsKey(origin.getOriginId())
                        || !origin.valid(previous, calls, java.util.Arrays.asList("snapshot-flow-scope/2.10", VERSION).contains(version), VERSION.equals(version)))
                    throw new IllegalArgumentException("INVALID_FLOW_ORIGIN_GRAPH");
                previous.put(origin.getOriginId(), origin);
            }
        }
    }

    private static boolean hasInputOperation(Map<String, Object> observation) {
        if (observation == null) return false;
        Object operation = observation.get("operation");
        return operation instanceof BusinessRelationFacts.Operation && ((BusinessRelationFacts.Operation) operation).getArgumentBindingResolution() != null
                || operation instanceof Map && ((Map<?, ?>) operation).get("argumentBindingResolution") != null;
    }

    /**
     * AUTHORIZATION_OPERATION 分支：单一入口、单一授权载荷；不附加 N6 图、不携带 FLOW 专属字段
     * （§11.1：新授权 scope 不附加旧 N6 图；旧 FLOW 原字节和身份不受影响）。
     */
    private void validateAuthorization(Long expectedSnapshotId) {
        if (!java.util.Objects.equals(expectedSnapshotId, snapshotId)
                || !"AUTHORIZATION_OPERATION".equals(kind)
                || entryKeys == null || entryKeys.size() != 1 || entryKeys.contains(null) || entryKeys.contains("")
                || authorizationOperation == null
                || resourceCandidate != null
                || discoveryDebts == null || !discoveryDebts.isEmpty()
                || businessInvariants != null
                || valueOrigins != null
                || observations == null || observations.isEmpty() || observations.size() > 64
                || observations.stream().anyMatch(java.util.Objects::isNull)
                || values != null && (values.size() > 128
                        || values.stream().anyMatch(value -> value == null || value.getValueId() == null)
                        || values.stream().map(BusinessRelationFacts.Value::getValueId).distinct().count() != values.size())
                || keyBindings != null && (keyBindings.size() > 128
                        || keyBindings.stream().anyMatch(binding -> binding == null || binding.getBindingId() == null)
                        || keyBindings.stream().map(BusinessRelationFacts.KeyBinding::getBindingId).distinct().count() != keyBindings.size())
                || predicates != null && (predicates.size() > 64
                        || predicates.stream().anyMatch(value -> value == null || value.getPredicateId() == null)
                        || predicates.stream().map(BusinessRelationFacts.Predicate::getPredicateId).distinct().count() != predicates.size())
                || controlBindings != null && (controlBindings.size() > 192
                        || controlBindings.stream().anyMatch(value -> value == null || value.getBindingId() == null)
                        || controlBindings.stream().map(BusinessRelationFacts.ControlBinding::getBindingId).distinct().count() != controlBindings.size())
                || callBindings != null && (callBindings.size() > 32
                        || callBindings.stream().anyMatch(binding -> binding == null || !binding.valid() || !entryKeys.contains(binding.getEntryKey()))
                        || callBindings.stream().map(AuditCallBinding::getBindingId).distinct().count() != callBindings.size())) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_SCOPE");
        }
        authorizationOperation.validate(snapshotId, entryKeys.get(0));
        authorizationOperation.validateSource(observations, entryKeys.get(0));
    }
}
