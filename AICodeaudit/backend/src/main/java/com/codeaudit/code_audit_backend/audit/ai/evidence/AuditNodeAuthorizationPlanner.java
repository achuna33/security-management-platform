package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditNodeAuthorizationPlanner {
    static final String VERSION = "node-express-prisma-source-consumer/4";
    static final String KIND = "SOURCE_BOUND_EXPRESS_PRISMA_OPERATION";
    private static final Set<String> APIS = new HashSet<String>(Arrays.asList("findUnique", "findUniqueOrThrow", "findFirst", "findFirstOrThrow", "findMany", "update", "updateMany", "delete", "deleteMany", "create", "createMany", "upsert", "count"));
    private static final Set<String> SOURCE_KEYS = new HashSet<String>(Arrays.asList("file", "sourceSha256", "byteStart", "byteEndExclusive", "line", "column", "endLine", "endColumnExclusive", "nodeKind"));
    private final ProjectArchiveSession session;
    private final Map<String, byte[]> files = new HashMap<String, byte[]>();
    private final Map<BusinessRelationFacts.Source, Boolean> checked = new HashMap<BusinessRelationFacts.Source, Boolean>();
    private int bytesRead;
    private long sourceWork;
    private int remainingQueryNodes = 20000;
    private final int[] remainingQueryGrammarBytes = {64 * 1024 * 1024};
    private final Map<String, Map<String, Object>> queryChecks = new HashMap<String, Map<String, Object>>();
    private int remainingValueNodes = 20000;
    private final int[] remainingValueBytes = {64 * 1024 * 1024};
    private final int[] remainingLexicalBytes = {64 * 1024 * 1024};
    private final Map<String, Map<String, Object>> valueChecks = new HashMap<String, Map<String, Object>>();

    AuditNodeAuthorizationPlanner(ProjectArchiveSession session) { this.session = session; }

    static boolean accepts(Map<String, Object> facts) {
        Object raw = facts == null ? null : facts.get(AuditWorkerFacts.BUSINESS_FACTS);
        return raw instanceof Map && NodeAuthorizationFacts.supports(((Map<?, ?>) raw).get("schemaVersion"));
    }

    static boolean executableDiscovery(AuditScopeDefinition scope) {
        return scope != null && "FLOW_DISCOVERY".equals(scope.getKind()) && scope.getEntryKeys().size() == 1 && scope.getResourceCandidate() != null
                && scope.getResourceCandidate().startsWith("node-prisma:") && !scope.getObservations().isEmpty()
                && scope.getObservations().stream().allMatch(observation -> KIND.equals(observation.get("kind")) && VERSION.equals(observation.get("sourceContract"))
                && NodeAuthorizationFacts.supports(observation.get("nodeFactsSchema"))
                && (NodeAuthorizationFacts.SCHEMA.equals(observation.get("nodeFactsSchema")) || observation.get("nodeQueryRecheck") instanceof Map
                && AuditPrismaQueryConstraints.VERSION.equals(((Map<?, ?>) observation.get("nodeQueryRecheck")).get("schemaVersion")))
                && (!NodeAuthorizationFacts.VALUE_SCHEMA.equals(observation.get("nodeFactsSchema")) || observation.get("nodeValueRecheck") instanceof Map
                && AuditValueRelations.VERSION.equals(((Map<?, ?>) observation.get("nodeValueRecheck")).get("schemaVersion")))
                && scope.getEntryKeys().contains(observation.get("entryKey")));
    }

    static List<AuditPlanUnit> plan(AuditRunContext context, Map<String, Object> frozen, ProjectArchiveSession session,
            List<EntryVariant> entries, Set<String> debts) {
        List<AuditPlanUnit> result = new ArrayList<AuditPlanUnit>();
        if (!accepts(frozen)) return result;
        if (context == null || !Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true).equals(frozen.get("_snapshotSourceBinding"))) {
            debts.add("NODE_AUTHZ_FACTS_ARTIFACT_UNBOUND"); return result;
        }
        NodeAuthorizationFacts facts;
        try { facts = decode(frozen.get(AuditWorkerFacts.BUSINESS_FACTS)); }
        catch (IllegalArgumentException invalid) { debts.add("NODE_AUTHZ_FACTS_CONTRACT_INVALID"); return result; }
        for (String debt : facts.getDiscoveryDebts()) debts.add("NODE_AUTHZ_" + debt);
        AuditNodeAuthorizationPlanner reader = new AuditNodeAuthorizationPlanner(session);
        Map<String, NodeAuthorizationFacts.Resource> resources = new LinkedHashMap<String, NodeAuthorizationFacts.Resource>();
        Set<String> resourceIds = new HashSet<String>();
        for (NodeAuthorizationFacts.Resource resource : facts.getResources()) {
            if (!resourceIds.add(resource.getResourceId()) || !reader.resource(resource)) { debts.add("NODE_AUTHZ_RESOURCE_INVALID_OR_DUPLICATE"); return result; }
            resources.put(resource.getResourceId(), resource);
        }
        Map<String, NodeAuthorizationFacts.Route> routes = new LinkedHashMap<String, NodeAuthorizationFacts.Route>();
        Map<String, List<Map<?, ?>>> nodes = nodes(frozen);
        for (NodeAuthorizationFacts.Route route : facts.getRoutes()) {
            if (routes.put(route.getRouteId(), route) != null || !reader.route(route)) { debts.add("NODE_AUTHZ_ROUTE_INVALID_OR_DUPLICATE"); return result; }
            if (!method(nodes, route)) { debts.add("NODE_AUTHZ_HANDLER_BOUNDARY_UNRESOLVED"); routes.remove(route.getRouteId()); }
        }
        Set<String> operationIds = new HashSet<String>();
        Map<String, List<Map<String, Object>>> grouped = new TreeMap<String, List<Map<String, Object>>>();
        int work = 0;
        int observations = 0;
        for (NodeAuthorizationFacts.Operation operation : facts.getOperations()) {
            NodeAuthorizationFacts.Resource resource = resources.get(operation.getResourceId());
            if (!operationIds.add(operation.getOperationId()) || resource == null || !reader.operation(operation) || !sameFile(resource.getClientSource(), operation.getSource())) {
                debts.add("NODE_AUTHZ_OPERATION_INVALID_OR_DUPLICATE"); continue;
            }
            for (NodeAuthorizationFacts.Route route : routes.values()) {
                if (++work > 1000000) { debts.add("NODE_AUTHZ_BINDING_WORK_LIMIT"); break; }
                if (!operation.getHandlerRef().equals(route.getHandlerRef()) || !operation.getHandlerSource().equals(route.getHandlerSource())) continue;
                for (EntryVariant entry : entries) {
                    if (++work > 1000000) { debts.add("NODE_AUTHZ_BINDING_WORK_LIMIT"); break; }
                    if (!owner(entry, route)) continue;
                    Map<String, Object> observed = new TreeMap<String, Object>();
                    observed.put("entryKey", entry.getEntryKey()); observed.put("kind", KIND); observed.put("file", route.getFile());
                    observed.put("methodName", route.getHandlerName()); observed.put("line", route.getHandlerLine());
                    observed.put("sourceContract", VERSION); observed.put("nodeResource", resource); observed.put("nodeOperation", operation); observed.put("nodeRoute", route);
                    observed.put("nodeFactsSchema", facts.getSchemaVersion());
                    if (operation.getQueryConstraints() != null) observed.put("nodeQueryRecheck", reader.query(operation));
                    if (operation.getValueRelations() != null) observed.put("nodeValueRecheck", reader.values(operation));
                    List<Map<String, Object>> group = grouped.computeIfAbsent(resource.getResourceId(), ignored -> new ArrayList<Map<String, Object>>());
                    if (observations < 10000) { group.add(observed); observations++; } else debts.add("NODE_AUTHZ_OBSERVATION_LIMIT");
                }
            }
        }
        for (Map.Entry<String, List<Map<String, Object>>> resource : grouped.entrySet()) {
            Map<String, List<Map<String, Object>>> byEntry = new TreeMap<String, List<Map<String, Object>>>();
            for (Map<String, Object> observation : resource.getValue()) byEntry.computeIfAbsent((String) observation.get("entryKey"), ignored -> new ArrayList<Map<String, Object>>()).add(observation);
            List<String> entryKeys = new ArrayList<String>(byEntry.keySet());
            for (int start = 0; start < entryKeys.size(); start += 12) {
                List<String> shard = new ArrayList<String>(entryKeys.subList(start, Math.min(start + 12, entryKeys.size())));
                AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(context.getSnapshotId()); scope.setKind(shard.size() > 1 ? "FLOW" : "FLOW_DISCOVERY");
                scope.setResourceCandidate(resource.getKey()); scope.setEntryKeys(shard);
                Set<String> scopeDebts = new TreeSet<String>();
                scopeDebts.add("NODE_AUTHZ_RUNTIME_INSTANCE_SUBJECT_TENANT_POLICY_AND_CONTROL_EFFECT_UNRESOLVED");
                scopeDebts.add("NODE_AUTHZ_SOURCE_RECHECK_NOT_TYPESCRIPT_AST_OR_EXECUTION_PROOF");
                if (!NodeAuthorizationFacts.SCHEMA.equals(facts.getSchemaVersion())) scopeDebts.add("NODE_AUTHZ_QUERY_VALUES_TYPES_SCHEMA_AND_RUNTIME_EFFECT_UNRESOLVED");
                if (NodeAuthorizationFacts.VALUE_SCHEMA.equals(facts.getSchemaVersion())) {
                    scopeDebts.add("NODE_AUTHZ_VALUE_BINDINGS_NOT_HEAP_POLICY_OR_RUNTIME_PROOF");
                    if (resource.getValue().stream().anyMatch(observation -> !(observation.get("nodeValueRecheck") instanceof Map)
                            || !AuditNodeLexicalRecheck.VERIFIED.equals(((Map<?, ?>) observation.get("nodeValueRecheck")).get("independentLexicalSemantics"))))
                        scopeDebts.add("NODE_AUTHZ_VALUE_BINDINGS_WORKER_REPORTED_NOT_INDEPENDENT_LEXICAL_OR_RUNTIME_PROOF");
                }
                for (String entryKey : shard) for (Map<String, Object> observation : byEntry.get(entryKey)) {
                    if (scope.getObservations().size() >= 960) { scopeDebts.add("NODE_AUTHZ_OBSERVATION_LIMIT"); break; }
                    scope.getObservations().add(observation);
                }
                for (String debt : debts) if (debt.startsWith("NODE_AUTHZ_") && scopeDebts.size() < 499) scopeDebts.add(debt);
                scope.setDiscoveryDebts(new ArrayList<String>(scopeDebts)); scope.validate(context.getSnapshotId());
                AuditPlanUnit unit = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, shard); unit.setScopeDefinition(scope); result.add(unit);
            }
        }
        if (!facts.getOperations().isEmpty() && grouped.isEmpty()) debts.add("NODE_AUTHZ_OPERATION_ENTRY_BINDING_UNRESOLVED");
        return result;
    }

    List<SourceEvidenceRequirement> requirements(Map<String, Object> observation, EntryVariant owner) {
        try {
            if (!VERSION.equals(observation.get("sourceContract"))) throw new IllegalArgumentException();
            Map<String, Object> wrapper = new LinkedHashMap<String, Object>();
            Object schema = observation.get("nodeFactsSchema");
            if (!NodeAuthorizationFacts.supports(schema)) throw new IllegalArgumentException();
            wrapper.put("schemaVersion", schema); wrapper.put("adapterVersion", NodeAuthorizationFacts.VALUE_SCHEMA.equals(schema) ? NodeAuthorizationFacts.VALUE_ADAPTER : NodeAuthorizationFacts.QUERY_SCHEMA.equals(schema) ? NodeAuthorizationFacts.QUERY_ADAPTER : NodeAuthorizationFacts.ADAPTER); wrapper.put("completeness", "PARTIAL");
            wrapper.put("resources", Collections.singletonList(observation.get("nodeResource"))); wrapper.put("operations", Collections.singletonList(observation.get("nodeOperation")));
            wrapper.put("routes", Collections.singletonList(observation.get("nodeRoute"))); wrapper.put("discoveryDebts", Collections.emptyList());
            NodeAuthorizationFacts facts = decode(new ObjectMapper().convertValue(wrapper, Map.class));
            NodeAuthorizationFacts.Resource resource = facts.getResources().get(0); NodeAuthorizationFacts.Operation operation = facts.getOperations().get(0); NodeAuthorizationFacts.Route route = facts.getRoutes().get(0);
            if (!resource(resource) || !operation(operation) || !route(route) || !owner(owner, route) || !resource.getResourceId().equals(operation.getResourceId())
                    || !sameFile(resource.getClientSource(), operation.getSource()) || !operation.getHandlerRef().equals(route.getHandlerRef()) || !operation.getHandlerSource().equals(route.getHandlerSource())) throw new IllegalArgumentException();
            if (operation.getQueryConstraints() == null ? observation.containsKey("nodeQueryRecheck") : !Objects.equals(query(operation), observation.get("nodeQueryRecheck"))) throw new IllegalArgumentException();
            if (operation.getValueRelations() == null ? observation.containsKey("nodeValueRecheck") : !Objects.equals(values(operation), observation.get("nodeValueRecheck"))) throw new IllegalArgumentException();
            List<BusinessRelationFacts.Source> sources = new ArrayList<BusinessRelationFacts.Source>(Arrays.asList(resource.getClientSource(), resource.getImportSource(), route.getSource(), route.getHandlerSource(), route.getRouterSource(), route.getExpressImportSource(), operation.getSource(), operation.getArgumentSource()));
            sources.addAll(route.getMountSources()); sources.addAll(route.getMiddlewareSources());
            if (operation.getWhereSource() != null) sources.add(operation.getWhereSource()); if (operation.getDataSource() != null) sources.add(operation.getDataSource());
            if (operation.getQueryConstraints() != null) sources.addAll(queryReader().sources(operation.getQueryConstraints()));
            if (operation.getValueRelations() != null) sources.addAll(AuditValueRelations.sources(operation.getValueRelations()));
            LinkedHashMap<String, SourceEvidenceRequirement> result = new LinkedHashMap<String, SourceEvidenceRequirement>();
            for (BusinessRelationFacts.Source source : sources) {
                SourceEvidenceRequirement target = new SourceEvidenceRequirement(); target.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, source)));
                target.setFile(source.getFile()); target.setSourceSha256(source.getSourceSha256()); target.setAnchorLine(source.getLine());
                target.setRequiredRange(AuditBusinessRelationGraph.range(source)); target.setResolution("RESOLVED"); target.setRangeKind("DECLARATION");
                result.put(target.getTargetId(), target);
            }
            return new ArrayList<SourceEvidenceRequirement>(result.values());
        } catch (IllegalArgumentException invalid) {
            SourceEvidenceRequirement gap = new SourceEvidenceRequirement(); gap.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, "INVALID")));
            gap.setReasonCode("NODE_AUTHZ_SOURCE_OR_OBSERVATION_INVALID"); return Collections.singletonList(gap);
        }
    }

    static NodeAuthorizationFacts decode(Object raw) {
        if (!(raw instanceof Map)) throw new IllegalArgumentException();
        Map<?, ?> map = (Map<?, ?>) raw;
        keys(map, "schemaVersion", "adapterVersion", "completeness", "resources", "operations", "routes", "discoveryDebts");
        boolean valueVersion = NodeAuthorizationFacts.VALUE_SCHEMA.equals(map.get("schemaVersion"));
        boolean queryVersion = valueVersion || NodeAuthorizationFacts.QUERY_SCHEMA.equals(map.get("schemaVersion"));
        if (!NodeAuthorizationFacts.supports(map.get("schemaVersion")) || !(valueVersion ? NodeAuthorizationFacts.VALUE_ADAPTER : queryVersion ? NodeAuthorizationFacts.QUERY_ADAPTER : NodeAuthorizationFacts.ADAPTER).equals(map.get("adapterVersion")) || !"PARTIAL".equals(map.get("completeness"))) throw new IllegalArgumentException();
        for (Object item : bounded(map.get("resources"), 4096)) {
            Map<?, ?> row = object(item); keys(row, "resourceId", "clientName", "delegate", "clientSource", "importSource");
            sourceWire(row.get("clientSource")); sourceWire(row.get("importSource"));
            strings(row, "resourceId", "clientName", "delegate");
        }
        int queryNodes = 0; int valueNodes = 0;
        for (Object item : bounded(map.get("operations"), 10000)) {
            Map<?, ?> row = object(item);
            if (valueVersion) keys(row, "operationId", "resourceId", "api", "handlerRef", "handlerName", "handlerLine", "handlerSource", "source", "argumentSource", "whereSource", "dataSource", "awaited", "relationship", "queryConstraints", "valueRelations");
            else if (queryVersion) keys(row, "operationId", "resourceId", "api", "handlerRef", "handlerName", "handlerLine", "handlerSource", "source", "argumentSource", "whereSource", "dataSource", "awaited", "relationship", "queryConstraints");
            else keys(row, "operationId", "resourceId", "api", "handlerRef", "handlerName", "handlerLine", "handlerSource", "source", "argumentSource", "whereSource", "dataSource", "awaited", "relationship");
            strings(row, "operationId", "resourceId", "api", "handlerRef", "handlerName", "relationship"); positive(row.get("handlerLine"));
            for (String name : Arrays.asList("handlerSource", "source", "argumentSource")) sourceWire(row.get(name));
            for (String name : Arrays.asList("whereSource", "dataSource")) if (row.get(name) != null) sourceWire(row.get(name));
            if (!(row.get("awaited") instanceof Boolean)) throw new IllegalArgumentException();
            if (queryVersion) {
                queryNodes += AuditPrismaQueryConstraints.wire(row.get("queryConstraints"), row.get("argumentSource"), AuditNodeAuthorizationPlanner::sourceWire);
                if (queryNodes > 20000) throw new IllegalArgumentException();
            }
            if (valueVersion) {
                valueNodes += AuditValueRelations.wire(row.get("valueRelations"), row.get("handlerSource"), row.get("source"), row.get("argumentSource"), (Map<String, Object>) row.get("queryConstraints"), AuditNodeAuthorizationPlanner::sourceWire);
                if (valueNodes > 20000) throw new IllegalArgumentException();
            }
        }
        for (Object item : bounded(map.get("routes"), 5000)) {
            Map<?, ?> row = object(item); keys(row, "routeId", "file", "method", "path", "handlerRef", "handlerName", "handlerLine", "source", "handlerSource", "routerSource", "expressImportSource", "mountSources", "middlewareSources", "resolution");
            strings(row, "routeId", "file", "method", "path", "handlerRef", "handlerName", "resolution"); positive(row.get("handlerLine"));
            for (String name : Arrays.asList("source", "handlerSource", "routerSource", "expressImportSource")) sourceWire(row.get(name));
            for (Object value : bounded(row.get("mountSources"), 6)) sourceWire(value);
            for (Object value : bounded(row.get("middlewareSources"), 128)) sourceWire(value);
        }
        for (Object debt : bounded(map.get("discoveryDebts"), 500)) if (!(debt instanceof String) || !text((String) debt, 512)) throw new IllegalArgumentException();
        return new ObjectMapper().convertValue(raw, NodeAuthorizationFacts.class);
    }

    private boolean resource(NodeAuthorizationFacts.Resource resource) {
        return resource != null && matches(resource.getResourceId(), "node-prisma:") && text(resource.getClientName(), 256) && text(resource.getDelegate(), 256)
                && source(resource.getClientSource()) && "VariableDeclaration".equals(resource.getClientSource().getNodeKind()) && source(resource.getImportSource())
                && sameFile(resource.getClientSource(), resource.getImportSource())
                && Arrays.asList("ImportDeclaration", "VariableDeclaration").contains(resource.getImportSource().getNodeKind());
    }

    private boolean operation(NodeAuthorizationFacts.Operation operation) {
        return operation != null && matches(operation.getOperationId(), "node-prisma-op:") && matches(operation.getResourceId(), "node-prisma:")
                && APIS.contains(operation.getApi()) && handler(operation.getHandlerRef(), operation.getHandlerName(), operation.getHandlerLine(), operation.getHandlerSource())
                && "WORKER_REPORTED_PRISMA_OPERATION_NOT_OBJECT_OR_POLICY_PROOF".equals(operation.getRelationship()) && operation.getAwaited() != null
                && source(operation.getSource()) && "CallExpression".equals(operation.getSource().getNodeKind())
                && source(operation.getArgumentSource()) && "ObjectLiteralExpression".equals(operation.getArgumentSource().getNodeKind())
                && nested(operation.getHandlerSource(), operation.getSource()) && nested(operation.getSource(), operation.getArgumentSource())
                && (operation.getWhereSource() == null || source(operation.getWhereSource()) && nested(operation.getArgumentSource(), operation.getWhereSource()))
                && (operation.getDataSource() == null || source(operation.getDataSource()) && nested(operation.getArgumentSource(), operation.getDataSource()))
                && (operation.getQueryConstraints() == null || query(operation) != null)
                && (operation.getValueRelations() == null || values(operation) != null);
    }

    private Map<String, Object> values(NodeAuthorizationFacts.Operation operation) {
        Map<String, Object> graph = operation.getValueRelations();
        String identity = AuditRunContext.digest(Arrays.asList(graph, operation.getHandlerSource(), operation.getSource(), operation.getArgumentSource(), operation.getQueryConstraints()));
        if (valueChecks.containsKey(identity)) return valueChecks.get(identity);
        int count = graph.get("nodes") instanceof List ? ((List<?>) graph.get("nodes")).size() : 20001;
        if (count > remainingValueNodes) return null; remainingValueNodes -= count;
        try {
            Map<String, Object> checked = AuditValueRelations.recheck(graph, this::source, location -> {
                byte[] bytes = content(location.getFile());
                return bytes == null ? null : new String(bytes, location.getByteStart(), location.getByteEndExclusive() - location.getByteStart(), StandardCharsets.UTF_8);
            }, remainingValueBytes, remainingLexicalBytes);
            if (valueChecks.size() < 10000) valueChecks.put(identity, checked); return checked;
        } catch (IllegalArgumentException invalid) { return null; }
    }

    private Map<String, Object> query(NodeAuthorizationFacts.Operation operation) {
        Map<String, Object> raw = operation.getQueryConstraints(); if (raw == null) return null;
        String identity = AuditRunContext.digest(Arrays.asList(raw, operation.getArgumentSource())); if (queryChecks.containsKey(identity)) return queryChecks.get(identity);
        int count = raw.get("nodes") instanceof List ? ((List<?>) raw.get("nodes")).size() : 20001;
        if (count > remainingQueryNodes) return null; remainingQueryNodes -= count;
        try {
            Map<String, Object> checked = queryReader().recheck(raw, operation.getArgumentSource());
            if (queryChecks.size() < 10000) queryChecks.put(identity, checked); return checked;
        } catch (IllegalArgumentException invalid) { return null; }
    }

    private AuditPrismaQueryConstraints queryReader() {
        return new AuditPrismaQueryConstraints(this::source, location -> {
            byte[] bytes = content(location.getFile());
            return bytes == null ? null : new String(bytes, location.getByteStart(), location.getByteEndExclusive() - location.getByteStart(), StandardCharsets.UTF_8);
        }, remainingQueryGrammarBytes);
    }

    private boolean route(NodeAuthorizationFacts.Route route) {
        if (route == null || !matches(route.getRouteId(), "node-route:") || !text(route.getPath(), 2048) || !route.getPath().startsWith("/")
                || !Arrays.asList("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ALL").contains(route.getMethod())
                || !handler(route.getHandlerRef(), route.getHandlerName(), route.getHandlerLine(), route.getHandlerSource()) || !Objects.equals(route.getFile(), route.getHandlerSource().getFile())
                || !"SOURCE_BOUND_REGISTRATION_CANDIDATE_NOT_CONTROL_PROOF".equals(route.getResolution()) || !source(route.getSource()) || !"CallExpression".equals(route.getSource().getNodeKind())
                || !source(route.getRouterSource()) || !source(route.getExpressImportSource()) || !sameFile(route.getSource(), route.getHandlerSource())
                || !sameFile(route.getSource(), route.getRouterSource()) || !sameFile(route.getSource(), route.getExpressImportSource())
                || !"VariableDeclaration".equals(route.getRouterSource().getNodeKind()) || !Arrays.asList("ImportDeclaration", "VariableDeclaration").contains(route.getExpressImportSource().getNodeKind())) return false;
        for (BusinessRelationFacts.Source target : route.getMountSources()) if (!source(target) || !sameFile(route.getSource(), target) || !"CallExpression".equals(target.getNodeKind())) return false;
        for (BusinessRelationFacts.Source target : route.getMiddlewareSources()) if (!source(target) || !sameFile(route.getSource(), target)) return false;
        return true;
    }

    private boolean handler(String reference, String name, Integer line, BusinessRelationFacts.Source source) {
        return text(reference, 2048) && text(name, 256) && source(source) && line != null && line.equals(source.getLine())
                && Arrays.asList("FunctionDeclaration", "FunctionExpression", "ArrowFunction").contains(source.getNodeKind());
    }

    private static boolean owner(EntryVariant entry, NodeAuthorizationFacts.Route route) {
        return entry.getLegacyEntry() != null && Objects.equals(entry.getSourceFile(), route.getFile()) && entry.getStartLine() == route.getHandlerLine()
                && Objects.equals(entry.getHandlerRef(), route.getHandlerRef()) && Objects.equals(entry.getLegacyEntry().getMethodName(), route.getHandlerName())
                && Objects.equals(entry.getTransportBinding().get("httpMethod"), route.getMethod()) && Objects.equals(entry.getTransportBinding().get("route"), route.getPath());
    }

    private static Map<String, List<Map<?, ?>>> nodes(Map<String, Object> frozen) {
        Map<String, List<Map<?, ?>>> result = new HashMap<String, List<Map<?, ?>>>();
        if (!(frozen.get("nodes") instanceof List) || ((List<?>) frozen.get("nodes")).size() > 50000) return result;
        for (Object raw : (List<?>) frozen.get("nodes")) if (raw instanceof Map && ((Map<?, ?>) raw).get("logicalId") instanceof String) {
            Map<?, ?> node = (Map<?, ?>) raw; result.computeIfAbsent((String) node.get("logicalId"), ignored -> new ArrayList<Map<?, ?>>()).add(node);
        }
        return result;
    }

    private static boolean method(Map<String, List<Map<?, ?>>> nodes, NodeAuthorizationFacts.Route route) {
        int matches = 0;
        for (Map<?, ?> node : nodes.getOrDefault(route.getHandlerRef(), Collections.emptyList())) {
            if (!(node.get("sourceBoundary") instanceof Map)) return false;
            Map<?, ?> boundary = (Map<?, ?>) node.get("sourceBoundary"); BusinessRelationFacts.Source source = route.getHandlerSource();
            if (!Objects.equals(2, boundary.get("contractVersion")) || !"typescript-api".equals(boundary.get("parser")) || !"PARSED".equals(boundary.get("parseStatus")) || !"BODY_PRESENT".equals(boundary.get("bodyState"))
                    || !Objects.equals(source.getSourceSha256(), boundary.get("sourceSha256")) || !Objects.equals(source.getFile(), boundary.get("file"))
                    || !Objects.equals(source.getByteStart(), boundary.get("byteStart")) || !Objects.equals(source.getByteEndExclusive(), boundary.get("byteEndExclusive"))
                    || !Objects.equals(route.getHandlerName(), boundary.get("methodName"))) return false;
            matches++;
        }
        return matches == 1;
    }

    private boolean source(BusinessRelationFacts.Source source) {
        if (source == null || !text(source.getFile(), 1024) || !source.getFile().matches(".*\\.(?:js|mjs|cjs|ts|mts|cts|jsx|tsx)$") || source.getSourceSha256() == null || !source.getSourceSha256().matches("[0-9a-f]{64}")
                || source.getByteStart() == null || source.getByteEndExclusive() == null || source.getByteStart() < 0 || source.getByteEndExclusive() <= source.getByteStart()
                || source.getLine() == null || source.getColumn() == null || source.getEndLine() == null || source.getEndColumnExclusive() == null
                || source.getLine() < 1 || source.getColumn() < 1 || source.getEndLine() < 1 || source.getEndColumnExclusive() < 1) return false;
        if (checked.containsKey(source)) return checked.get(source);
        if (checked.size() >= 50000) return false;
        byte[] bytes = content(source.getFile());
        if (bytes == null || source.getByteEndExclusive() > bytes.length || sourceWork + bytes.length > 64L * 1024 * 1024) return false;
        sourceWork += bytes.length;
        SourceEvidenceBundle evidence = SourceEvidenceBundle.fromByteRange("node-authz-source", source.getFile(), bytes, source.getByteStart(), source.getByteEndExclusive(), 1);
        boolean valid = "FOUND".equals(evidence.getResolution()) && source.getSourceSha256().equals(evidence.getSourceSha256()) && AuditBusinessRelationGraph.range(source).equals(evidence.getExtractedRange());
        checked.put(source, valid); return valid;
    }

    private byte[] content(String file) {
        if (!files.containsKey(file)) {
            if (session == null || files.size() >= 64 || bytesRead >= 8 * 1024 * 1024) return null;
            String text = session.readEntryText(file, 2 * 1024 * 1024); byte[] bytes = text == null ? null : text.getBytes(StandardCharsets.UTF_8);
            if (bytes != null && (bytes.length > 2 * 1024 * 1024 || bytesRead + bytes.length > 8 * 1024 * 1024)) bytes = null;
            files.put(file, bytes); if (bytes != null) bytesRead += bytes.length;
        }
        return files.get(file);
    }

    private static void sourceWire(Object value) {
        Map<?, ?> source = object(value); if (!source.keySet().equals(SOURCE_KEYS)) throw new IllegalArgumentException();
        strings(source, "file", "sourceSha256", "nodeKind");
        for (String key : Arrays.asList("byteStart", "byteEndExclusive", "line", "column", "endLine", "endColumnExclusive")) {
            Object number = source.get(key); if (!(number instanceof Integer || number instanceof Long) || ((Number) number).longValue() < ("byteStart".equals(key) ? 0 : 1) || ((Number) number).longValue() > Integer.MAX_VALUE) throw new IllegalArgumentException();
        }
    }
    private static void positive(Object value) { if (!(value instanceof Integer || value instanceof Long) || ((Number) value).longValue() < 1 || ((Number) value).longValue() > Integer.MAX_VALUE) throw new IllegalArgumentException(); }
    private static Map<?, ?> object(Object value) { if (!(value instanceof Map)) throw new IllegalArgumentException(); return (Map<?, ?>) value; }
    private static List<?> bounded(Object value, int maximum) { if (!(value instanceof List) || ((List<?>) value).size() > maximum) throw new IllegalArgumentException(); return (List<?>) value; }
    private static void keys(Map<?, ?> value, String... names) { if (!value.keySet().equals(new HashSet<String>(Arrays.asList(names)))) throw new IllegalArgumentException(); }
    private static void strings(Map<?, ?> value, String... names) { for (String name : names) if (!(value.get(name) instanceof String) || !text((String) value.get(name), 2048)) throw new IllegalArgumentException(); }
    private static boolean text(String value, int maximum) { return value != null && !value.trim().isEmpty() && value.length() <= maximum; }
    private static boolean matches(String value, String prefix) { return value != null && value.matches(prefix + "[0-9a-f]{64}"); }
    private static boolean sameFile(BusinessRelationFacts.Source first, BusinessRelationFacts.Source second) { return Objects.equals(first.getFile(), second.getFile()) && Objects.equals(first.getSourceSha256(), second.getSourceSha256()); }
    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) { return sameFile(outer, inner) && outer.getByteStart() <= inner.getByteStart() && outer.getByteEndExclusive() >= inner.getByteEndExclusive(); }
}
