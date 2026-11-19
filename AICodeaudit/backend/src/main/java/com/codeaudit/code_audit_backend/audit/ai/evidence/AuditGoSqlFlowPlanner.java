package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditGoSqlFlowPlanner {
    static final String VERSION = "go-sql-source-consumer/2";
    static final String SCHEMA = "go-sql-resource-facts/1";
    static final String KIND = "SOURCE_BOUND_GO_SQL_RESOURCE_OPERATION";
    private final ProjectArchiveSession session;
    private final Map<String, byte[]> files = new HashMap<String, byte[]>();
    private final Map<BusinessRelationFacts.Source, Boolean> sourceChecks = new HashMap<BusinessRelationFacts.Source, Boolean>();
    private final Set<String> readerDebts = new TreeSet<String>();
    private int bytesRead;
    private long sourceWork;

    AuditGoSqlFlowPlanner(ProjectArchiveSession session) { this.session = session; }

    @Data
    static class Resource {
        private String resourceId;
        private String tableCandidate;
        private String receiverType;
        private String fieldName;
        private BusinessRelationFacts.Source receiverSource;
    }

    @Data
    static class Operation {
        private String operationId;
        private String resourceId;
        private String methodName;
        private Integer methodLine;
        private String methodRef;
        private String kind;
        private String api;
        private BusinessRelationFacts.Source source;
        private BusinessRelationFacts.Source methodSource;
        private BusinessRelationFacts.Source querySource;
        private String relationship;
    }

    @Data
    static class Facts {
        private String schemaVersion;
        private String adapterVersion;
        private String completeness;
        private List<Resource> resources;
        private List<Operation> operations;
        private List<String> discoveryDebts;
    }

    @Data
    static class CallHop {
        private String callerRef;
        private String calleeRef;
        private String callerName;
        private String calleeName;
        private Integer line;
        private BusinessRelationFacts.Source callerSource;
        private BusinessRelationFacts.Source calleeSource;
        private String resolution;
    }

    static boolean accepts(Map<String, Object> facts) {
        Object raw = facts == null ? null : facts.get(AuditWorkerFacts.BUSINESS_FACTS);
        return raw instanceof Map && SCHEMA.equals(((Map<?, ?>) raw).get("schemaVersion"));
    }

    static List<AuditPlanUnit> plan(AuditRunContext context, Map<String, Object> frozen, ProjectArchiveSession session,
            List<EntryVariant> entries, Set<String> debts) {
        List<AuditPlanUnit> result = new ArrayList<AuditPlanUnit>();
        if (!accepts(frozen)) return result;
        if (context == null || !Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true).equals(frozen.get("_snapshotSourceBinding"))) {
            debts.add("GO_SQL_FACTS_ARTIFACT_UNBOUND"); return result;
        }
        Object raw = frozen.get(AuditWorkerFacts.BUSINESS_FACTS);
        Facts facts;
        try {
            Map<?, ?> map = (Map<?, ?>) raw;
            if (!bounded(map.get("resources"), 4096) || !bounded(map.get("operations"), 10000) || !bounded(map.get("discoveryDebts"), 500) || !integers(raw)) throw new IllegalArgumentException();
            facts = new ObjectMapper().convertValue(raw, Facts.class);
            if (!SCHEMA.equals(facts.schemaVersion) || !"go-database-sql/1".equals(facts.adapterVersion) || !"PARTIAL".equals(facts.completeness)) throw new IllegalArgumentException();
            for (String debt : facts.discoveryDebts) if (!text(debt, 512)) throw new IllegalArgumentException();
        } catch (IllegalArgumentException invalid) { debts.add("GO_SQL_FACTS_CONTRACT_INVALID"); return result; }
        for (String debt : facts.discoveryDebts) if (debt != null && debt.length() <= 512) debts.add("GO_SQL_" + debt);
        AuditGoSqlFlowPlanner reader = new AuditGoSqlFlowPlanner(session);
        Map<String, Resource> resources = new TreeMap<String, Resource>(); Set<String> duplicates = new HashSet<String>();
        for (Resource resource : facts.resources) {
            if (!valid(resource) || resources.containsKey(resource.resourceId)) {
                if (resource != null) duplicates.add(resource.resourceId); debts.add("GO_SQL_RESOURCE_INVALID_OR_DUPLICATE"); continue;
            }
            resources.put(resource.resourceId, resource);
        }
        Map<String, List<Operation>> byMethod = new HashMap<String, List<Operation>>(); Set<String> operationIds = new HashSet<String>();
        Map<String, Map<?, ?>> methods = new HashMap<String, Map<?, ?>>(); Set<String> duplicateMethods = new HashSet<String>();
        if (frozen.get("nodes") instanceof List && ((List<?>) frozen.get("nodes")).size() <= 50000) for (Object rawNode : (List<?>) frozen.get("nodes")) {
            if (!(rawNode instanceof Map)) continue;
            Map<?, ?> node = (Map<?, ?>) rawNode; Object identity = node.get("logicalId") == null ? node.get("id") : node.get("logicalId");
            if (!(identity instanceof String)) continue;
            if (methods.put((String) identity, node) != null) duplicateMethods.add((String) identity);
        }
        Set<String> duplicateOperations = new HashSet<String>();
        for (Operation operation : facts.operations) if (operation != null && !operationIds.add(operation.operationId)) duplicateOperations.add(operation.operationId);
        for (Operation operation : facts.operations) {
            Resource resource = operation == null ? null : resources.get(operation.resourceId);
            if (operation == null || duplicateOperations.contains(operation.operationId) || resource == null || duplicates.contains(operation.resourceId)
                    || duplicateMethods.contains(operation.methodRef) || !method(methods.get(operation.methodRef), operation)
                    || !reader.valid(resource, operation)) { debts.add("GO_SQL_OPERATION_SOURCE_OR_BINDING_UNRESOLVED"); continue; }
            byMethod.computeIfAbsent(key(operation.source.getFile(), operation.methodName, operation.methodLine), ignored -> new ArrayList<Operation>()).add(operation);
        }
        Map<String, Map<String, List<Map<String, Object>>>> groups = new TreeMap<String, Map<String, List<Map<String, Object>>>>();
        AuditFlowCallGraphExpander.Expansion expanded = AuditFlowCallGraphExpander.expand(context, frozen, entries);
        debts.addAll(expanded.debts);
        Map<List<Object>, Integer> edges = new HashMap<List<Object>, Integer>();
        if (frozen.get("edges") instanceof List && ((List<?>) frozen.get("edges")).size() <= 100000) for (Object rawEdge : (List<?>) frozen.get("edges")) {
            if (!(rawEdge instanceof Map)) continue;
            Map<?, ?> edge = (Map<?, ?>) rawEdge;
            if (!(edge.get("line") instanceof Integer || edge.get("line") instanceof Long)) continue;
            List<Object> identity = Arrays.asList(edge.get("callerId"), edge.get("calleeId"), ((Number) edge.get("line")).longValue());
            edges.put(identity, edges.getOrDefault(identity, 0) + 1);
        }
        for (EntryVariant entry : entries) {
            List<AuditFlowCallGraphExpander.Target> locations = new ArrayList<AuditFlowCallGraphExpander.Target>();
            if (entry.getLegacyEntry() != null) locations.add(new AuditFlowCallGraphExpander.Target(entry.getLegacyEntry(), Collections.emptyList()));
            locations.addAll(expanded.targets.getOrDefault(entry.getEntryKey(), Collections.emptyList()));
            Set<String> included = new HashSet<String>();
            for (AuditFlowCallGraphExpander.Target target : locations) {
                EntryRecord location = target.location;
                for (Operation operation : byMethod.getOrDefault(key(location.getFilePath(), location.getMethodName(), location.getLine()), Collections.emptyList())) {
                    if (!included.add(operation.operationId)) continue;
                    Map<String, Object> observation = new TreeMap<String, Object>(); observation.put("kind", KIND); observation.put("entryKey", entry.getEntryKey());
                    observation.put("file", operation.source.getFile()); observation.put("methodName", operation.methodName); observation.put("line", operation.methodLine);
                    observation.put("sourceContract", VERSION); observation.put("goSqlResource", resources.get(operation.resourceId)); observation.put("goSqlOperation", operation);
                    List<CallHop> path = reader.path(target.callPath, methods, duplicateMethods, edges);
                    observation.put("goSqlCallPath", path);
                    if (path == null) debts.add("GO_SQL_CALL_PATH_SOURCE_UNRESOLVED");
                    observation.put("relationship", "SOURCE_BOUND_WORKER_CANDIDATE_NOT_CONNECTION_KEY_POLICY_OR_EXECUTION_PROOF");
                    groups.computeIfAbsent(operation.resourceId, ignored -> new TreeMap<String, List<Map<String, Object>>>())
                            .computeIfAbsent(entry.getEntryKey(), ignored -> new ArrayList<Map<String, Object>>()).add(observation);
                }
            }
        }
        debts.addAll(reader.readerDebts);
        for (Map.Entry<String, Map<String, List<Map<String, Object>>>> group : groups.entrySet()) {
            List<String> members = new ArrayList<String>(group.getValue().keySet());
            for (int start = 0; start < members.size(); start += 12) {
                List<String> shard = members.subList(start, Math.min(members.size(), start + 12));
                if (shard.size() < 2) { debts.add("GO_SQL_SINGLE_ENTRY_OR_SHARD_UNRESOLVED"); continue; }
                AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(context.getSnapshotId()); scope.setKind("FLOW");
                scope.setResourceCandidate(group.getKey()); scope.setEntryKeys(new ArrayList<String>(shard));
                Set<String> scopeDebts = new TreeSet<String>(); scopeDebts.add("GO_SQL_CONNECTION_INSTANCE_KEY_SUBJECT_TENANT_POLICY_AND_EXECUTION_UNRESOLVED");
                scopeDebts.addAll(reader.readerDebts);
                scopeDebts.addAll(expanded.debts);
                scopeDebts.add("GO_SQL_CALL_PATH_NOT_ARGUMENT_MAPPING_OR_EXECUTION_PROOF");
                scopeDebts.add("GO_SQL_ARGUMENT_PREDICATE_STATE_TRANSACTION_AND_IDEMPOTENCY_UNRESOLVED");
                scopeDebts.add("GO_SQL_SOURCE_BINDING_NOT_INDEPENDENT_GO_AST_OR_SQL_SEMANTIC_PROOF");
                if (members.size() > 12) scopeDebts.add("GO_SQL_CROSS_SHARD_RELATION_UNRESOLVED");
                for (String member : shard) for (Map<String, Object> observation : group.getValue().get(member)) {
                    if (scope.getObservations().size() < 960) scope.getObservations().add(observation);
                    else scopeDebts.add("GO_SQL_OBSERVATION_LIMIT");
                }
                scope.setDiscoveryDebts(new ArrayList<String>(scopeDebts)); scope.validate(context.getSnapshotId());
                AuditPlanUnit unit = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, scope.getEntryKeys()); unit.setScopeDefinition(scope); result.add(unit);
            }
        }
        return result;
    }

    List<SourceEvidenceRequirement> requirements(Map<String, Object> observation, EntryVariant owner) {
        try {
            if (!VERSION.equals(observation.get("sourceContract")) || !integers(observation)) throw new IllegalArgumentException();
            Resource resource = new ObjectMapper().convertValue(observation.get("goSqlResource"), Resource.class);
            Operation operation = new ObjectMapper().convertValue(observation.get("goSqlOperation"), Operation.class);
            if (!valid(resource, operation) || !Objects.equals(observation.get("file"), operation.source.getFile())
                    || !Objects.equals(observation.get("methodName"), operation.methodName) || !(observation.get("line") instanceof Number)
                    || ((Number) observation.get("line")).intValue() != operation.methodLine) throw new IllegalArgumentException();
            List<SourceEvidenceRequirement> result = new ArrayList<SourceEvidenceRequirement>();
            result.add(requirement(resource.receiverSource, null)); result.add(requirement(operation.methodSource, operation.methodName));
            Object rawPath = observation.get("goSqlCallPath");
            if (!(rawPath instanceof List) || ((List<?>) rawPath).size() > 6 || owner == null || owner.getLegacyEntry() == null
                    || !Objects.equals(observation.get("entryKey"), owner.getEntryKey())) throw new IllegalArgumentException();
            String expectedRef = null;
            BusinessRelationFacts.Source previous = null;
            for (Object rawHop : (List<?>) rawPath) {
                CallHop hop = new ObjectMapper().convertValue(rawHop, CallHop.class);
                if (!text(hop.callerRef, 2048) || !text(hop.calleeRef, 2048) || !text(hop.callerName, 256) || !text(hop.calleeName, 256)
                        || !"SOURCE_BOUND_FROZEN_GRAPH_EDGE_NOT_ARGUMENT_OR_EXECUTION_PROOF".equals(hop.resolution)
                        || !source(hop.callerSource, "FuncDecl") || !source(hop.calleeSource, "FuncDecl") || hop.line == null
                        || hop.line < hop.callerSource.getLine() || hop.line > hop.callerSource.getEndLine()
                        || expectedRef != null && (!expectedRef.equals(hop.callerRef) || !previous.equals(hop.callerSource))
                        || expectedRef == null && !owner(owner, hop.callerSource, hop.callerName)) throw new IllegalArgumentException();
                result.add(requirement(hop.callerSource, hop.callerName)); result.add(requirement(hop.calleeSource, hop.calleeName));
                expectedRef = hop.calleeRef; previous = hop.calleeSource;
            }
            if (expectedRef == null ? !owner(owner, operation.methodSource, operation.methodName)
                    : !expectedRef.equals(operation.methodRef) || !previous.equals(operation.methodSource)) throw new IllegalArgumentException();
            return result;
        } catch (IllegalArgumentException invalid) {
            SourceEvidenceRequirement gap = new SourceEvidenceRequirement(); gap.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, "SOURCE_INVALID")));
            gap.setReasonCode("GO_SQL_SOURCE_OR_OBSERVATION_INVALID"); return Collections.singletonList(gap);
        }
    }

    private boolean valid(Resource resource, Operation operation) {
        return valid(resource) && operation != null && operation.operationId != null && operation.operationId.matches("go-sql-op:[0-9a-f]{64}")
                && resource.resourceId.equals(operation.resourceId) && text(operation.methodName, 256)
                && operation.methodLine != null && operation.methodLine > 0 && text(operation.methodRef, 2048)
                && Arrays.asList("READ", "WRITE", "DELETE").contains(operation.kind)
                && Arrays.asList("Query", "QueryRow", "Exec", "QueryContext", "QueryRowContext", "ExecContext").contains(operation.api)
                && "WORKER_REPORTED_SQL_RESOURCE_CANDIDATE".equals(operation.relationship)
                && source(resource.receiverSource, "Field") && source(operation.methodSource, "FuncDecl") && source(operation.source, "CallExpr") && source(operation.querySource, "BasicLit")
                && operation.methodLine.equals(operation.methodSource.getLine()) && nested(operation.methodSource, operation.source) && nested(operation.source, operation.querySource);
    }

    private static boolean valid(Resource resource) {
        return resource != null && resource.resourceId != null && resource.resourceId.matches("go-sql:[0-9a-f]{64}")
                && resource.tableCandidate != null && resource.tableCandidate.matches("[a-zA-Z_][a-zA-Z0-9_]*(\\.[a-zA-Z_][a-zA-Z0-9_]*)?") && resource.tableCandidate.length() <= 256
                && text(resource.receiverType, 256) && text(resource.fieldName, 256);
    }

    private List<CallHop> path(List<Map<String, Object>> candidates, Map<String, Map<?, ?>> methods, Set<String> duplicates, Map<List<Object>, Integer> edges) {
        List<CallHop> result = new ArrayList<CallHop>();
        if (candidates.size() > 6) return null;
        for (Map<String, Object> candidate : candidates) {
            CallHop hop = new CallHop(); hop.callerRef = (String) candidate.get("callerRef"); hop.calleeRef = (String) candidate.get("calleeRef");
            if (!text(hop.callerRef, 2048) || !text(hop.calleeRef, 2048) || duplicates.contains(hop.callerRef) || duplicates.contains(hop.calleeRef)
                    || !(candidate.get("line") instanceof Integer)) return null;
            hop.line = (Integer) candidate.get("line");
            if (edges.getOrDefault(Arrays.<Object>asList(hop.callerRef, hop.calleeRef, hop.line.longValue()), 0) != 1) return null;
            Map<?, ?> caller = methods.get(hop.callerRef), callee = methods.get(hop.calleeRef);
            hop.callerSource = methodSource(caller); hop.calleeSource = methodSource(callee);
            if (hop.callerSource == null || hop.calleeSource == null || hop.line < hop.callerSource.getLine() || hop.line > hop.callerSource.getEndLine()) return null;
            hop.callerName = (String) ((Map<?, ?>) caller.get("sourceBoundary")).get("methodName");
            hop.calleeName = (String) ((Map<?, ?>) callee.get("sourceBoundary")).get("methodName");
            hop.resolution = "SOURCE_BOUND_FROZEN_GRAPH_EDGE_NOT_ARGUMENT_OR_EXECUTION_PROOF"; result.add(hop);
        }
        return result;
    }

    private BusinessRelationFacts.Source methodSource(Map<?, ?> node) {
        if (node == null || !(node.get("sourceBoundary") instanceof Map)) return null;
        Map<?, ?> boundary = (Map<?, ?>) node.get("sourceBoundary");
        if (!(boundary.get("byteStart") instanceof Integer) || !(boundary.get("byteEndExclusive") instanceof Integer)
                || !(boundary.get("file") instanceof String) || !text((String) boundary.get("file"), 1024)) return null;
        byte[] content = content((String) boundary.get("file"));
        if (content == null || !charge(content.length)) return null;
        try {
            SourceEvidenceBundle evidence = SourceEvidenceBundle.fromByteRange("go-sql-call-method", (String) boundary.get("file"), content,
                    (Integer) boundary.get("byteStart"), (Integer) boundary.get("byteEndExclusive"), 1);
            BusinessRelationFacts.Source source = new BusinessRelationFacts.Source(); source.setFile((String) boundary.get("file")); source.setSourceSha256(evidence.getSourceSha256());
            source.setByteStart((Integer) boundary.get("byteStart")); source.setByteEndExclusive((Integer) boundary.get("byteEndExclusive")); source.setNodeKind("FuncDecl");
            SourceEvidenceBundle.Range range = evidence.getExtractedRange(); source.setLine(range.getStartLine()); source.setColumn(range.getStartColumn()); source.setEndLine(range.getEndLine()); source.setEndColumnExclusive(range.getEndColumnExclusive());
            Operation method = new Operation(); method.methodName = (String) boundary.get("methodName"); method.methodLine = source.getLine(); method.methodSource = source;
            return method(node, method) && source.getSourceSha256().equals(boundary.get("sourceSha256")) && text(method.methodName, 256) ? source : null;
        } catch (IllegalArgumentException invalid) { return null; }
    }

    private static boolean owner(EntryVariant owner, BusinessRelationFacts.Source source, String method) {
        return Objects.equals(owner.getSourceFile(), source.getFile()) && owner.getStartLine() == source.getLine()
                && Objects.equals(owner.getLegacyEntry().getMethodName(), method);
    }

    private static boolean text(String value, int limit) { return value != null && !value.trim().isEmpty() && value.length() <= limit; }

    private static boolean method(Map<?, ?> node, Operation operation) {
        if (node == null || !"go".equals(node.get("language")) || !(node.get("sourceBoundary") instanceof Map) || operation.methodSource == null) return false;
        Map<?, ?> boundary = (Map<?, ?>) node.get("sourceBoundary"); BusinessRelationFacts.Source source = operation.methodSource;
        return same(2, boundary.get("contractVersion")) && "go/parser".equals(boundary.get("parser")) && "PARSED".equals(boundary.get("parseStatus")) && "BODY_PRESENT".equals(boundary.get("bodyState"))
                && Objects.equals(source.getFile(), node.get("file"))
                && Objects.equals(source.getFile(), boundary.get("file")) && Objects.equals(source.getSourceSha256(), boundary.get("sourceSha256"))
                && Objects.equals(operation.methodName, boundary.get("methodName")) && same(source.getByteStart(), boundary.get("byteStart"))
                && same(source.getByteEndExclusive(), boundary.get("byteEndExclusive")) && same(operation.methodLine, node.get("startLine"));
    }

    private static boolean same(Integer expected, Object actual) { return expected != null && (actual instanceof Integer || actual instanceof Long) && expected.longValue() == ((Number) actual).longValue(); }

    private boolean source(BusinessRelationFacts.Source source, String kind) {
        if (source == null || !kind.equals(source.getNodeKind()) || !text(source.getFile(), 1024) || !source.getFile().endsWith(".go") || source.getSourceSha256() == null
                || !source.getSourceSha256().matches("[0-9a-f]{64}") || source.getByteStart() == null || source.getByteEndExclusive() == null
                || source.getByteStart() < 0 || source.getByteEndExclusive() <= source.getByteStart() || source.getLine() == null || source.getColumn() == null
                || source.getLine() < 1 || source.getColumn() < 1 || source.getEndLine() == null || source.getEndLine() < 1
                || source.getEndColumnExclusive() == null || source.getEndColumnExclusive() < 1) return false;
        if (sourceChecks.containsKey(source)) return sourceChecks.get(source);
        byte[] content = content(source.getFile());
        if (content == null || source.getByteEndExclusive() > content.length || !charge(content.length)) return false;
        boolean valid = false;
        try {
            SourceEvidenceBundle metadata = SourceEvidenceBundle.fromByteRange("go-sql-source", source.getFile(), content, source.getByteStart(), source.getByteEndExclusive(), 1);
            valid = source.getSourceSha256().equals(metadata.getSourceSha256()) && AuditBusinessRelationGraph.range(source).equals(metadata.getExtractedRange());
        } catch (IllegalArgumentException invalid) { valid = false; }
        sourceChecks.put(source, valid); return valid;
    }

    private byte[] content(String file) {
        if (!text(file, 1024) || !file.endsWith(".go")) return null;
        if (!files.containsKey(file)) {
            if (files.size() >= 64 || bytesRead >= 8 * 1024 * 1024) { readerDebts.add("GO_SQL_SOURCE_READ_LIMIT"); return null; }
            String text = session.readEntryText(file, Math.min(2 * 1024 * 1024, 8 * 1024 * 1024 - bytesRead));
            byte[] content = text == null ? null : text.getBytes(StandardCharsets.UTF_8); files.put(file, content);
            if (content != null) bytesRead += content.length;
        }
        return files.get(file);
    }

    private boolean charge(int bytes) {
        if (sourceWork + bytes > 64L * 1024 * 1024 || sourceChecks.size() >= 50000) {
            readerDebts.add("GO_SQL_SOURCE_RECHECK_WORK_LIMIT"); return false;
        }
        sourceWork += bytes; return true;
    }

    private SourceEvidenceRequirement requirement(BusinessRelationFacts.Source source, String method) {
        SourceEvidenceRequirement result = new SourceEvidenceRequirement(); result.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, source, method)));
        result.setFile(source.getFile()); result.setAnchorLine(source.getLine()); result.setMethodName(method); result.setSourceSha256(source.getSourceSha256());
        result.setRequiredRange(AuditBusinessRelationGraph.range(source)); result.setResolution("RESOLVED"); if (method == null) result.setRangeKind("DECLARATION"); return result;
    }

    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) {
        return Objects.equals(outer.getFile(), inner.getFile()) && Objects.equals(outer.getSourceSha256(), inner.getSourceSha256())
                && outer.getByteStart() <= inner.getByteStart() && outer.getByteEndExclusive() >= inner.getByteEndExclusive();
    }
    private static String key(String file, String method, Integer line) { return file + "#" + method + ":" + line; }
    private static boolean bounded(Object value, int limit) { return value instanceof List && ((List<?>) value).size() <= limit; }
    private static boolean integers(Object value) {
        if (value instanceof Map) for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
            if (Arrays.asList("byteStart", "byteEndExclusive", "line", "column", "endLine", "endColumnExclusive", "methodLine").contains(entry.getKey())
                    && !(entry.getValue() instanceof Integer || entry.getValue() instanceof Long)) return false;
            if (!integers(entry.getValue())) return false;
        }
        if (value instanceof List) for (Object child : (List<?>) value) if (!integers(child)) return false;
        return true;
    }
}
