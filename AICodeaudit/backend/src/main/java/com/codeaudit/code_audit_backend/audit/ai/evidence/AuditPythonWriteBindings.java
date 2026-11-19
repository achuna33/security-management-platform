package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;
import java.util.function.Function;
import java.util.function.Predicate;

final class AuditPythonWriteBindings {
    static final String VERSION = "python-write-source-recheck/1";
    static final String SCHEMA = "python-write-bindings/1";
    static final String RELATIONSHIP = "WORKER_REPORTED_FIELD_WRITES_NOT_EFFECTIVE_SQL_TRANSACTION_OR_POLICY_PROOF";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> REASONS = new HashSet<String>(Arrays.asList("VALUES_ON_NON_WRITE_API_UNRESOLVED",
            "WRITE_VALUES_OR_EXECUTION_DEFAULTS_UNRESOLVED", "WRITE_CALL_LIMIT", "WRITE_ARGUMENT_LIMIT", "WRITE_FIELD_LIMIT",
            "WRITE_FIELD_KEY_UNRESOLVED", "WRITE_VALUE_USE_LIMIT", "POSITIONAL_BULK_OR_MIXED_WRITE_UNRESOLVED",
            "WRITE_DICTIONARY_SPREAD_UNRESOLVED", "WRITE_KEYWORD_SPREAD_UNRESOLVED"));

    static int wire(Object raw) {
        Map<?, ?> graph = map(raw);
        keys(graph, "schemaVersion", "resolution", "calls", "writes", "reasonCodes", "relationship");
        if (!SCHEMA.equals(graph.get("schemaVersion")) || !RELATIONSHIP.equals(graph.get("relationship"))
                || !Arrays.asList("NOT_A_WRITE_API", "SOURCE_BOUND_WRITE_CANDIDATES", "PARTIAL").contains(graph.get("resolution"))) throw new IllegalArgumentException();
        Set<Object> seen = new HashSet<Object>();
        for (Object reason : list(graph.get("reasonCodes"), 16)) if (!REASONS.contains(reason) || !seen.add(reason)) throw new IllegalArgumentException();
        for (Object item : list(graph.get("calls"), 16)) {
            Map<?, ?> call = map(item); keys(call, "source", "argumentSources");
            AuditPythonAuthorizationPlanner.sourceWire(call.get("source"));
            for (Object argument : list(call.get("argumentSources"), 128)) AuditPythonAuthorizationPlanner.sourceWire(argument);
        }
        for (Object item : list(graph.get("writes"), 64)) {
            Map<?, ?> write = map(item); keys(write, "callIndex", "fieldName", "fieldSource", "valueSource", "valueUseIndex");
            index(write.get("callIndex"), 16);
            if (!(write.get("fieldName") instanceof String) || !AuditPythonValueOrigins.identifier((String) write.get("fieldName"))) throw new IllegalArgumentException();
            AuditPythonAuthorizationPlanner.sourceWire(write.get("fieldSource")); AuditPythonAuthorizationPlanner.sourceWire(write.get("valueSource"));
            if (write.get("valueUseIndex") != null) index(write.get("valueUseIndex"), 256);
        }
        return sources(graph).size();
    }

    static boolean valid(PythonAuthorizationFacts.Operation operation, Predicate<BusinessRelationFacts.Source> validate,
                         Function<BusinessRelationFacts.Source, String> fragment) {
        Map<String, Object> graph = operation.getWriteBindings();
        if (graph == null) return true;
        try {
            wire(graph);
            for (BusinessRelationFacts.Source source : sources(graph)) if (!validate.test(source) || !nested(operation.getQuerySource(), source)) return false;
            List<?> calls = list(graph.get("calls"), 16); List<?> writes = list(graph.get("writes"), 64);
            List<?> reasons = list(graph.get("reasonCodes"), 16);
            boolean writeApi = Arrays.asList("INSERT", "UPDATE").contains(operation.getApi());
            if (!writeApi ? !"NOT_A_WRITE_API".equals(graph.get("resolution")) : !Objects.equals(reasons.isEmpty() ? "SOURCE_BOUND_WRITE_CANDIDATES" : "PARTIAL", graph.get("resolution"))) return false;
            if (writeApi && calls.isEmpty() && reasons.isEmpty()) return false;
            if (calls.isEmpty() ? operation.getDataSource() != null && !reasons.contains("WRITE_CALL_LIMIT")
                    : !Objects.equals(operation.getDataSource(), source(map(calls.get(0)).get("source")))) return false;
            BusinessRelationFacts.Source previous = null;
            for (Object item : calls) {
                Map<?, ?> call = map(item); BusinessRelationFacts.Source current = source(call.get("source"));
                if (!"Call".equals(current.getNodeKind()) || previous != null && (!nested(current, previous) || current.equals(previous))) return false;
                for (Object argument : list(call.get("argumentSources"), 128)) if (!nested(current, source(argument))) return false;
                previous = current;
            }
            Set<Object> uses = new HashSet<Object>();
            int previousCall = -1;
            int previousStart = -1;
            for (Object item : writes) {
                Map<?, ?> write = map(item); int callIndex = ((Number) write.get("callIndex")).intValue();
                if (callIndex >= calls.size() || callIndex < previousCall) return false;
                BusinessRelationFacts.Source field = source(write.get("fieldSource"));
                BusinessRelationFacts.Source value = source(write.get("valueSource"));
                BusinessRelationFacts.Source call = source(map(calls.get(callIndex)).get("source"));
                if (!nested(call, field) || !nested(call, value) || callIndex == previousCall && field.getByteStart() <= previousStart) return false;
                boolean argumentContainsValue = false;
                for (Object argument : list(map(calls.get(callIndex)).get("argumentSources"), 128)) {
                    if (nested(source(argument), value)) argumentContainsValue = true;
                }
                if (!argumentContainsValue) return false;
                String fieldText = fragment.apply(field);
                if ("keyword".equals(field.getNodeKind())) {
                    if (!nested(field, value) || fieldText == null || !fieldText.matches("(?s)" + java.util.regex.Pattern.quote((String) write.get("fieldName")) + "\\s*=.*")) return false;
                } else if (!"Constant".equals(field.getNodeKind())) return false;
                Object useIndex = write.get("valueUseIndex");
                if (useIndex == null) {
                    if (!reasons.contains("WRITE_VALUE_USE_LIMIT")) return false;
                } else if (((Number) useIndex).intValue() >= operation.getValueUses().size() || !uses.add(useIndex)
                        || !value.equals(operation.getValueUses().get(((Number) useIndex).intValue()).getSource())) return false;
                previousCall = callIndex; previousStart = field.getByteStart();
            }
            return true;
        } catch (IllegalArgumentException invalid) { return false; }
    }

    static Map<String, Object> recheck(PythonAuthorizationFacts.Operation operation) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("version", VERSION);
        result.put("status", "WRITE_SOURCE_REFERENCES_AND_VALUE_USE_JOINS_RECHECKED_FIELDS_AND_CALLS_WORKER_REPORTED");
        result.put("boundary", "NOT_INDEPENDENT_PYTHON_AST_EFFECTIVE_SQL_COMMIT_IDENTITY_OR_FIELD_POLICY_PROOF");
        result.put("sourceDigest", AuditRunContext.digest(operation.getWriteBindings()));
        result.put("writes", operation.getWriteBindings().get("writes"));
        return result;
    }

    static List<BusinessRelationFacts.Source> sources(Map<?, ?> graph) {
        List<BusinessRelationFacts.Source> result = new ArrayList<BusinessRelationFacts.Source>();
        for (Object item : list(graph.get("calls"), 16)) {
            Map<?, ?> call = map(item); result.add(source(call.get("source")));
            for (Object argument : list(call.get("argumentSources"), 128)) result.add(source(argument));
        }
        for (Object item : list(graph.get("writes"), 64)) {
            Map<?, ?> write = map(item); result.add(source(write.get("fieldSource"))); result.add(source(write.get("valueSource")));
        }
        return result;
    }

    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) {
        return outer != null && inner != null && Objects.equals(outer.getFile(), inner.getFile()) && Objects.equals(outer.getSourceSha256(), inner.getSourceSha256())
                && outer.getByteStart() <= inner.getByteStart() && outer.getByteEndExclusive() >= inner.getByteEndExclusive();
    }
    private static BusinessRelationFacts.Source source(Object value) { return MAPPER.convertValue(value, BusinessRelationFacts.Source.class); }
    private static Map<?, ?> map(Object value) { if (!(value instanceof Map)) throw new IllegalArgumentException(); return (Map<?, ?>) value; }
    private static List<?> list(Object value, int maximum) { if (!(value instanceof List) || ((List<?>) value).size() > maximum) throw new IllegalArgumentException(); return (List<?>) value; }
    private static void keys(Map<?, ?> value, String... names) { if (!value.keySet().equals(new HashSet<String>(Arrays.asList(names)))) throw new IllegalArgumentException(); }
    private static void index(Object value, int maximum) { if (!(value instanceof Integer || value instanceof Long) || ((Number) value).longValue() < 0 || ((Number) value).longValue() >= maximum) throw new IllegalArgumentException(); }
}
