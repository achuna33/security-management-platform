package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Data
public class AuditBusinessInvariantRelations {
    public static final String VERSION = "business-invariant-relations/1";
    public static final String BOUNDARY = "CROSS_ENTRY_INVARIANT_CANDIDATE_NOT_RUNTIME_EFFECT_PROOF";
    public static final int MAX_BYTES = 65536;
    public static final int MAX_OPERATIONS = 32;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final List<String> CLAIMS = Collections.unmodifiableList(Arrays.asList(
            "RESOURCE_KEY_BINDING", "STATE_TRANSITION", "VALUE_CONSTRAINT",
            "ATOMIC_REGION", "IDEMPOTENCY_BINDING", "BUSINESS_POLICY"));
    private String version;
    private String status;
    private String boundary;
    private String inputDigest;
    private String flowId;
    private int candidateObservationCount;
    private int omittedObservationCount;
    private List<String> entryRefs = new ArrayList<String>();
    private List<OperationReference> operationRefs = new ArrayList<OperationReference>();
    private List<Relation> resourceBindings = new ArrayList<Relation>();
    private List<Relation> stateTransitions = new ArrayList<Relation>();
    private List<Relation> numericRelations = new ArrayList<Relation>();
    private List<Relation> batchRelations = new ArrayList<Relation>();
    private List<Relation> idempotencyRelations = new ArrayList<Relation>();
    private List<Relation> concurrencyRelations = new ArrayList<Relation>();
    private List<Relation> transactionEffects = new ArrayList<Relation>();
    private List<Relation> invariantObligations = new ArrayList<Relation>();
    private List<Relation> counterexamples = new ArrayList<Relation>();
    private List<String> debts = new ArrayList<String>();

    @Data
    public static class OperationReference {
        private String operationRef;
        private String entryRef;
        private String observationRef;
        private String observationDigest;
        private String sourceContractRef;
        private String operationSourceRef;
        private String relation;
        private String reasonCode;
    }

    @Data
    public static class Relation {
        private String relationId;
        private String kind;
        private String claimActionRef;
        private String definitionVersion;
        private String relation;
        private String stage;
        private String reasonCode;
        private List<String> entryRefs;
        private List<String> operationRefs;
        private List<String> sourceRefs;
        private List<String> conditionRefs;
    }

    public static AuditBusinessInvariantRelations derive(AuditScopeDefinition scope) {
        if (scope == null || !AuditScopeDefinition.VERSION.equals(scope.getVersion())
                || scope.getSnapshotId() == null || scope.getEntryKeys() == null || scope.getEntryKeys().size() > 12
                || scope.getObservations() == null || scope.getObservations().size() > 960) {
            throw new IllegalArgumentException("INVALID_BUSINESS_INVARIANT_INPUT");
        }
        AuditBusinessInvariantRelations result = new AuditBusinessInvariantRelations();
        result.version = VERSION;
        result.status = "PARTIAL";
        result.boundary = BOUNDARY;
        Map<String, Object> input = MAPPER.convertValue(scope, Map.class);
        input.remove("businessInvariants");
        result.inputDigest = AuditRunContext.digest(input);
        result.flowId = "invariant-flow:" + AuditRunContext.digest(Arrays.asList(VERSION, result.inputDigest));
        for (int index = 0; index < scope.getEntryKeys().size(); index++) result.entryRefs.add("/entryKeys/" + index);
        result.debts.add("BUSINESS_INVARIANT_INSTANCE_CONNECTION_TENANT_KEY_AND_POLICY_UNRESOLVED");
        result.debts.add("BUSINESS_INVARIANT_CROSS_ENTRY_ORDER_AND_PATH_SATISFIABILITY_UNRESOLVED");
        result.debts.add("BUSINESS_INVARIANT_RUNTIME_EFFECT_AND_INDEPENDENT_ADJUDICATION_UNOBSERVED");
        List<Map<String, Object>> observations = (List<Map<String, Object>>) input.get("observations");
        for (int index = 0; index < observations.size(); index++) {
            Map<String, Object> observation = observations.get(index);
            if (observation == null) throw new IllegalArgumentException("INVALID_BUSINESS_INVARIANT_OBSERVATION");
            String operationField = operationField(observation);
            if (operationField == null && !Arrays.asList("OBSERVED_SQL_RESOURCE", "OBSERVED_DATA_OR_SIDE_EFFECT_CALL",
                    "OBSERVED_FIELD_OR_STATE_ASSIGNMENT", "OBSERVED_CONDITION", "OBSERVED_CONTROL_PRIMITIVE")
                    .contains(observation.get("kind"))) continue;
            int entryIndex = scope.getEntryKeys().indexOf(observation.get("entryKey"));
            if (entryIndex < 0) throw new IllegalArgumentException("BUSINESS_INVARIANT_ENTRY_BINDING_MISMATCH");
            result.candidateObservationCount++;
            if (result.operationRefs.size() >= MAX_OPERATIONS) {
                addDebt(result, "BUSINESS_INVARIANT_OPERATION_LIMIT");
                continue;
            }
            OperationReference operation = new OperationReference();
            operation.entryRef = "/entryKeys/" + entryIndex;
            operation.observationRef = "/observations/" + index;
            operation.observationDigest = AuditRunContext.digest(observation);
            operation.sourceContractRef = observation.containsKey("sourceContract") ? operation.observationRef + "/sourceContract" : "/version";
            operation.operationSourceRef = operationField != null ? operation.observationRef + "/" + operationField : operation.observationRef;
            operation.relation = "SUPPORTED";
            operation.reasonCode = "FROZEN_OBSERVATION_ENTRY_BINDING_ONLY_NOT_OPERATION_SEMANTIC_PROOF";
            operation.operationRef = "invariant-operation:" + AuditRunContext.digest(Arrays.asList(VERSION,
                    result.inputDigest, operation.entryRef, operation.observationRef, operation.observationDigest));
            result.operationRefs.add(operation);
        }
        if (result.operationRefs.isEmpty()) addDebt(result, "BUSINESS_INVARIANT_NO_OPERATION_CANDIDATE");
        result.omittedObservationCount = result.candidateObservationCount - result.operationRefs.size();
        result.rebuildRelations();
        while (result.serializedBytes() > MAX_BYTES && !result.operationRefs.isEmpty()) {
            result.operationRefs.remove(result.operationRefs.size() - 1);
            result.omittedObservationCount++;
            addDebt(result, "BUSINESS_INVARIANT_BYTE_LIMIT");
            result.rebuildRelations();
        }
        if (result.serializedBytes() > MAX_BYTES) throw new IllegalArgumentException("BUSINESS_INVARIANT_BYTE_LIMIT");
        return result;
    }

    public void validate(AuditScopeDefinition scope) {
        if (operationRefs == null || operationRefs.size() > MAX_OPERATIONS || entryRefs == null || entryRefs.size() > 12
                || resourceBindings == null || resourceBindings.size() > 1 || stateTransitions == null || stateTransitions.size() > 1
                || numericRelations == null || numericRelations.size() > 1 || batchRelations == null || batchRelations.size() > 1
                || idempotencyRelations == null || idempotencyRelations.size() > 1
                || concurrencyRelations == null || concurrencyRelations.size() > 1
                || transactionEffects == null || transactionEffects.size() > 1
                || invariantObligations == null || invariantObligations.size() != CLAIMS.size()
                || counterexamples == null || !counterexamples.isEmpty() || debts == null || debts.size() > 6
                || serializedBytes() > MAX_BYTES || !equals(derive(scope))) {
            throw new IllegalArgumentException("BUSINESS_INVARIANT_RELATIONS_CHANGED");
        }
    }

    public List<Relation> allRelations() {
        List<Relation> result = new ArrayList<Relation>();
        result.addAll(resourceBindings); result.addAll(stateTransitions); result.addAll(numericRelations);
        result.addAll(batchRelations); result.addAll(idempotencyRelations); result.addAll(concurrencyRelations);
        result.addAll(transactionEffects); result.addAll(invariantObligations);
        return result;
    }

    private void rebuildRelations() {
        resourceBindings = candidates("SHARED_RESOURCE_CANDIDATE", "RESOURCE_KEY_BINDING", "INSTANCE_CONNECTION_TENANT_KEY_UNRESOLVED");
        stateTransitions = candidates("STATE_TRANSITION_CANDIDATE", "STATE_TRANSITION", "OLD_NEW_STATE_CONDITIONS_AND_SEQUENCE_UNRESOLVED");
        numericRelations = candidates("NUMERIC_RELATION_CANDIDATE", "VALUE_CONSTRAINT", "DEFINITIONS_UNITS_RECOMPUTATION_AND_BOUNDS_UNRESOLVED");
        batchRelations = candidates("BATCH_RELATION_CANDIDATE", "ATOMIC_REGION", "ITEM_MEMBERSHIP_PER_ITEM_CHECKS_AND_PARTIAL_EFFECT_UNRESOLVED");
        idempotencyRelations = candidates("IDEMPOTENCY_CANDIDATE", "IDEMPOTENCY_BINDING", "KEY_SCOPE_UNIQUENESS_REPLAY_PATH_AND_EFFECT_UNRESOLVED");
        concurrencyRelations = candidates("CONCURRENCY_CANDIDATE", "ATOMIC_REGION", "INTERLEAVING_LOCK_VERSION_AND_ISOLATION_UNRESOLVED");
        transactionEffects = candidates("TRANSACTION_EFFECT_CANDIDATE", "ATOMIC_REGION", "SQL_CALL_AFFECTED_ROWS_TRANSACTION_VISIBILITY_COMMIT_AND_EXTERNAL_RECEIPT_DISTINCT_UNOBSERVED");
        invariantObligations = new ArrayList<Relation>();
        for (String claim : CLAIMS) invariantObligations.add(relation("INVARIANT_OBLIGATION", claim, "APPLICABLE_POLICY_AND_EXECUTION_WITNESS_UNRESOLVED"));
    }

    private List<Relation> candidates(String kind, String claim, String reason) {
        return operationRefs.isEmpty() ? new ArrayList<Relation>() : new ArrayList<Relation>(Collections.singletonList(relation(kind, claim, reason)));
    }

    private Relation relation(String kind, String claim, String reason) {
        Relation result = new Relation();
        result.kind = kind;
        result.claimActionRef = claim;
        result.definitionVersion = VERSION;
        result.relation = "UNRESOLVED";
        result.stage = "STATIC_CANDIDATE";
        result.reasonCode = reason;
        result.entryRefs = Collections.singletonList("/entryKeys");
        result.operationRefs = Collections.singletonList("/businessInvariants/operationRefs");
        result.sourceRefs = Collections.singletonList("/observations");
        result.conditionRefs = new ArrayList<String>();
        List<String> operationIds = new ArrayList<String>();
        for (OperationReference operation : operationRefs) {
            operationIds.add(operation.operationRef);
        }
        result.relationId = "invariant-relation:" + AuditRunContext.digest(Arrays.asList(VERSION, inputDigest, kind,
                claim, operationIds, result.sourceRefs, result.conditionRefs));
        return result;
    }

    private static void addDebt(AuditBusinessInvariantRelations result, String reason) {
        if (!result.debts.contains(reason)) result.debts.add(reason);
    }

    private static String operationField(Map<String, Object> observation) {
        for (String field : Arrays.asList("operation", "goSqlOperation", "nodeOperation", "pythonOperation", "phpOperation", "csharpOperation"))
            if (observation.get(field) instanceof Map) return field;
        return null;
    }

    private int serializedBytes() {
        try { return MAPPER.writeValueAsBytes(this).length; }
        catch (JsonProcessingException invalid) { throw new IllegalArgumentException("INVALID_BUSINESS_INVARIANT_JSON", invalid); }
    }
}
