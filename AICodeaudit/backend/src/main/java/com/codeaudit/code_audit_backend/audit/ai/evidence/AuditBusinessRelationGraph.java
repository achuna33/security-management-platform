package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;

final class AuditBusinessRelationGraph {
    static final String VERSION = "frozen-business-relation-consumer/5";

    static final class Result {
        final Map<String, BusinessRelationFacts.Resource> resources = new TreeMap<String, BusinessRelationFacts.Resource>();
        final Map<String, List<BusinessRelationFacts.Operation>> byMethod = new TreeMap<String, List<BusinessRelationFacts.Operation>>();
        final Set<String> debts = new TreeSet<String>();
        final Map<String, BusinessRelationFacts.Value> values = new LinkedHashMap<String, BusinessRelationFacts.Value>();
        final Map<String, List<BusinessRelationFacts.KeyBinding>> bindings = new TreeMap<String, List<BusinessRelationFacts.KeyBinding>>();
        final Map<String, BusinessRelationFacts.Predicate> predicates = new TreeMap<String, BusinessRelationFacts.Predicate>();
        final Map<String, List<BusinessRelationFacts.ControlBinding>> controls = new TreeMap<String, List<BusinessRelationFacts.ControlBinding>>();
        final Map<String, AuditJavaPredicateRelations.Relation> predicateRelations = new TreeMap<String, AuditJavaPredicateRelations.Relation>();
        final Map<String, Map<String, Object>> operationConstraints = new TreeMap<String, Map<String, Object>>();

        List<BusinessRelationFacts.Value> values(BusinessRelationFacts.Operation operation) {
            return values(operation.getArgumentValueRefs());
        }

        List<BusinessRelationFacts.Value> values(List<String> references) {
            LinkedHashSet<String> selected = new LinkedHashSet<String>();
            Deque<String> pending = new ArrayDeque<String>(references == null ? Collections.emptyList() : references);
            while (!pending.isEmpty()) {
                String identity = pending.removeFirst(); if (!selected.add(identity)) continue;
                if (selected.size() > 128 || !values.containsKey(identity)) {
                    debts.add("BUSINESS_RESOURCE_VALUE_BINDING_UNRESOLVED"); return Collections.emptyList();
                }
                pending.addAll(values.get(identity).getInputs());
            }
            List<BusinessRelationFacts.Value> result = new ArrayList<BusinessRelationFacts.Value>();
            for (String identity : selected) result.add(values.get(identity)); return result;
        }

        List<BusinessRelationFacts.Operation> operations(EntryRecord location) {
            return byMethod.getOrDefault(key(location.getFilePath(), location.getMethodName(), location.getLine()), Collections.emptyList());
        }
    }

    private AuditBusinessRelationGraph() { }

    static Result assemble(AuditRunContext context, Map<String, Object> facts, ProjectArchiveSession session) {
        Result result = new Result();
        if (facts == null || !Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true)
                .equals(facts.get("_snapshotSourceBinding"))) {
            result.debts.add("BUSINESS_FACTS_ARTIFACT_UNBOUND"); return result;
        }
        if (!(facts.get(AuditWorkerFacts.BUSINESS_FACTS) instanceof Map)) {
            result.debts.add("BUSINESS_FACTS_UNAVAILABLE"); return result;
        }
        Map<?, ?> raw = (Map<?, ?>) facts.get(AuditWorkerFacts.BUSINESS_FACTS);
        if (AuditGoSqlFlowPlanner.accepts(facts) || AuditNodeAuthorizationPlanner.accepts(facts) || AuditPythonAuthorizationPlanner.accepts(facts) || AuditPhpAuthorizationPlanner.accepts(facts) || AuditCsharpAuthorizationPlanner.accepts(facts)) return result;
        boolean inputGraph = BusinessRelationFacts.INPUT_VERSION.equals(raw.get("schemaVersion"));
        boolean controlGraph = inputGraph || BusinessRelationFacts.CONTROL_VERSION.equals(raw.get("schemaVersion"));
        boolean valueGraph = controlGraph || BusinessRelationFacts.VALUE_VERSION.equals(raw.get("schemaVersion"));
        if (!(valueGraph || BusinessRelationFacts.VERSION.equals(raw.get("schemaVersion")))
                || !(inputGraph ? "java-business-relations/4" : controlGraph ? "java-business-relations/3" : valueGraph ? "java-business-relations/2" : "java-business-relations/1").equals(raw.get("adapterVersion"))
                || !"PARTIAL".equals(raw.get("completeness"))) {
            result.debts.add("BUSINESS_FACTS_VERSION_OR_COMPLETENESS_UNSUPPORTED"); return result;
        }
        if (!bounded(raw.get("resources"), 4096) || !bounded(raw.get("operations"), 10000)
                || !bounded(raw.get("discoveryDebts"), 500)
                || valueGraph && (!bounded(raw.get("values"), 20000) || !bounded(raw.get("keyBindings"), 10000))
                || !valueGraph && (raw.containsKey("values") || raw.containsKey("keyBindings"))) {
            result.debts.add("BUSINESS_FACTS_INPUT_LIMIT_OR_INVALID"); return result;
        }
        if (controlGraph && (!bounded(raw.get("predicates"), 4096) || !bounded(raw.get("controlBindings"), 10000))
                || !controlGraph && (raw.containsKey("predicates") || raw.containsKey("controlBindings"))) {
            result.debts.add("BUSINESS_FACTS_CONTROL_LIMIT_OR_VERSION_INVALID"); return result;
        }
        BusinessRelationFacts graph;
        try { graph = new ObjectMapper().disable(com.fasterxml.jackson.databind.DeserializationFeature.ACCEPT_FLOAT_AS_INT)
                .disable(com.fasterxml.jackson.databind.MapperFeature.ALLOW_COERCION_OF_SCALARS).convertValue(raw, BusinessRelationFacts.class); }
        catch (IllegalArgumentException invalid) { result.debts.add("BUSINESS_FACTS_CONTRACT_INVALID"); return result; }
        Set<String> sourceFailures = new HashSet<String>();
        Map<String, Boolean> sources = new HashMap<String, Boolean>();
        long[] remainingReadBytes = {64L * 1024 * 1024};
        Set<String> duplicates = new HashSet<String>();
        for (BusinessRelationFacts.Resource resource : graph.getResources()) {
            if (resource == null || !text(resource.getResourceId(), 256) || !text(resource.getEntitySymbol(), 512)
                    || !optionalText(resource.getTable(), 256) || !optionalText(resource.getSchema(), 256) || !optionalText(resource.getCatalog(), 256)
                    || !"UNRESOLVED".equals(resource.getConnectionResolution()) || resource.getKeys() == null
                    || valueGraph && !Arrays.asList("DECLARED_SINGLE_FIELD", "UNRESOLVED").contains(resource.getKeyResolution())
                    || !valueGraph && resource.getKeyResolution() != null
                    || resource.getKeys().size() > 32 || !validSource(resource.getSource(), session, sources, sourceFailures, remainingReadBytes)) {
                result.debts.add("BUSINESS_RESOURCE_INVALID"); continue;
            }
            boolean keysValid = true;
            for (BusinessRelationFacts.Key key : resource.getKeys()) {
                if (key == null || !text(key.getField(), 256) || !text(key.getDeclaredType(), 512)
                        || !Arrays.asList("ID", "EMBEDDED_ID").contains(key.getKind())
                        || !validSource(key.getSource(), session, sources, sourceFailures, remainingReadBytes)
                        || !Objects.equals(resource.getSource().getFile(), key.getSource().getFile())
                        || !Objects.equals(resource.getSource().getSourceSha256(), key.getSource().getSourceSha256())
                        || !contains(range(resource.getSource()), range(key.getSource()))) keysValid = false;
            }
            if (!keysValid) { result.debts.add("BUSINESS_RESOURCE_KEYS_INVALID"); continue; }
            if (valueGraph && "DECLARED_SINGLE_FIELD".equals(resource.getKeyResolution())
                    && (resource.getKeys().size() != 1 || !"ID".equals(resource.getKeys().get(0).getKind()))) {
                result.debts.add("BUSINESS_RESOURCE_KEY_MODEL_INVALID"); continue;
            }
            if (result.resources.put(resource.getResourceId(), resource) != null) duplicates.add(resource.getResourceId());
        }
        for (String duplicate : duplicates) result.resources.remove(duplicate);
        if (!duplicates.isEmpty()) result.debts.add("BUSINESS_RESOURCE_ID_AMBIGUOUS");
        Set<String> operationIds = new HashSet<String>();
        Set<String> duplicateOperations = new HashSet<String>();
        Map<String, SourceEvidenceBundle> methods = new HashMap<String, SourceEvidenceBundle>();
        for (BusinessRelationFacts.Operation operation : graph.getOperations()) {
            if (operation == null || !text(operation.getOperationId(), 256) || !operationIds.add(operation.getOperationId())) {
                if (operation != null) duplicateOperations.add(operation.getOperationId());
                result.debts.add("BUSINESS_OPERATION_ID_INVALID_OR_AMBIGUOUS");
            }
        }
        for (BusinessRelationFacts.Operation operation : graph.getOperations()) {
            if (operation == null || !text(operation.getOperationId(), 256) || duplicateOperations.contains(operation.getOperationId())) continue;
            if (!text(operation.getResourceId(), 256) || !result.resources.containsKey(operation.getResourceId()) || !text(operation.getRepositorySymbol(), 512)
                    || !Arrays.asList("READ", "WRITE", "DELETE").contains(operation.getKind())
                    || !"DECLARED_REPOSITORY_ENTITY_CANDIDATE".equals(operation.getRelationship())
                    || !text(operation.getMethodName(), 256) || operation.getMethodLine() == null || operation.getMethodLine() < 1
                    || operation.getArguments() == null || operation.getArguments().size() > 16
                    || operation.getArguments().stream().anyMatch(value -> !text(value, 256))
                    || valueGraph && (operation.getArgumentValueRefs() == null || operation.getArgumentValueRefs().size() > 16
                    || operation.getArgumentValueRefs().stream().anyMatch(value -> !text(value, 256)))
                    || inputGraph && !Arrays.asList("WORKER_REPORTED_LEXICAL", "UNRESOLVED").contains(operation.getArgumentBindingResolution())
                    || !inputGraph && operation.getArgumentBindingResolution() != null
                    || !valueGraph && operation.getArgumentValueRefs() != null
                    || !validSource(operation.getSource(), session, sources, sourceFailures, remainingReadBytes)
                    || !validSource(operation.getRepositorySource(), session, sources, sourceFailures, remainingReadBytes)) {
                result.debts.add("BUSINESS_OPERATION_INVALID"); continue;
            }
            String key = key(operation.getSource().getFile(), operation.getMethodName(), operation.getMethodLine());
            SourceEvidenceBundle method = methods.get(key);
            if (method == null) {
                if (!reserveRead(session, operation.getSource().getFile(), remainingReadBytes)) {
                    result.debts.add("BUSINESS_FACT_SOURCE_READ_LIMIT"); continue;
                }
                method = session.readEntryMethod(operation.getSource().getFile(), operation.getMethodName(), operation.getMethodLine(), 1);
                methods.put(key, method);
            }
            SourceEvidenceBundle.Range range = method.getResolvedMethodRange();
            SourceEvidenceBundle.Range call = range(operation.getSource());
            if (!"FOUND".equals(method.getResolution()) || !"METHOD_COMPLETE".equals(method.getExtent())
                    || !Objects.equals(method.getSourceSha256(), operation.getSource().getSourceSha256())
                    || range == null || !contains(range, call) || range.getStartLine() != operation.getMethodLine()) {
                result.debts.add("BUSINESS_OPERATION_METHOD_BINDING_UNRESOLVED"); continue;
            }
            result.byMethod.computeIfAbsent(key, ignored -> new ArrayList<BusinessRelationFacts.Operation>()).add(operation);
        }
        if (valueGraph) AuditBusinessValueGraph.assemble(graph, result, session, sources, sourceFailures, remainingReadBytes, methods);
        if (controlGraph) AuditBusinessControlGraph.assemble(graph, result, session, sources, sourceFailures, remainingReadBytes, methods);
        if (!sourceFailures.isEmpty()) result.debts.add("BUSINESS_FACT_SOURCE_INVALID");
        if (sourceFailures.contains("SOURCE_READ_LIMIT")) result.debts.add("BUSINESS_FACT_SOURCE_READ_LIMIT");
        result.debts.add("BUSINESS_RELATION_GRAPH_PARTIAL");
        for (String debt : graph.getDiscoveryDebts()) {
            if (text(debt, 1024)) result.debts.add("BUSINESS_WORKER:" + debt);
            else result.debts.add("BUSINESS_WORKER_DEBT_INVALID");
        }
        return result;
    }

    static boolean validSource(BusinessRelationFacts.Source source, ProjectArchiveSession session,
            Map<String, Boolean> cache, Set<String> failures, long[] remainingReadBytes) {
        if (source == null || !text(source.getFile(), 1024) || source.getSourceSha256() == null
                || !source.getSourceSha256().matches("[0-9a-f]{64}") || source.getByteStart() == null
                || source.getByteEndExclusive() == null || source.getByteStart() < 0 || source.getByteEndExclusive() <= source.getByteStart()
                || source.getLine() == null || source.getColumn() == null || source.getEndLine() == null
                || source.getEndColumnExclusive() == null || !text(source.getNodeKind(), 128)) return false;
        String identity = AuditRunContext.digest(source);
        if (cache.containsKey(identity)) return cache.get(identity);
        if (cache.size() >= 20000 || !reserveRead(session, source.getFile(), remainingReadBytes)) {
            failures.add("SOURCE_READ_LIMIT"); return false;
        }
        SourceEvidenceBundle read = session.readEntryByteRange(source.getFile(), source.getByteStart(), source.getByteEndExclusive(), 1);
        boolean valid = "FOUND".equals(read.getResolution()) && source.getSourceSha256().equals(read.getSourceSha256())
                && range(source).equals(read.getExtractedRange());
        cache.put(identity, valid);
        if (!valid) failures.add(identity);
        return valid;
    }

    static SourceEvidenceBundle.Range range(BusinessRelationFacts.Source source) {
        return new SourceEvidenceBundle.Range(source.getLine(), source.getColumn(), source.getEndLine(), source.getEndColumnExclusive());
    }

    static boolean contains(SourceEvidenceBundle.Range outer, SourceEvidenceBundle.Range inner) {
        return (outer.getStartLine() < inner.getStartLine() || outer.getStartLine() == inner.getStartLine() && outer.getStartColumn() <= inner.getStartColumn())
                && (outer.getEndLine() > inner.getEndLine() || outer.getEndLine() == inner.getEndLine() && outer.getEndColumnExclusive() >= inner.getEndColumnExclusive());
    }

    private static boolean bounded(Object value, int maximum) { return value instanceof List && ((List<?>) value).size() <= maximum; }
    private static boolean reserveRead(ProjectArchiveSession session, String file, long[] remainingReadBytes) {
        long size = session.sourceEntrySize(file);
        if (size < 0 || size > 16L * 1024 * 1024 || size > remainingReadBytes[0]) return false;
        remainingReadBytes[0] -= size;
        return true;
    }
    private static boolean text(String value, int maximum) { return value != null && !value.trim().isEmpty() && value.length() <= maximum; }
    private static boolean optionalText(String value, int maximum) { return value == null || value.length() <= maximum; }
    private static String key(String file, String method, int line) { return AuditRunContext.digest(Arrays.asList(file, method, line)); }
}
