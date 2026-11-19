package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditPhpAuthorizationPlanner {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    static final String VERSION = "php-laravel-eloquent-source-consumer/1";
    static final String KIND = "SOURCE_BOUND_LARAVEL_ELOQUENT_OPERATION";
    private final ProjectArchiveSession session;
    private final Map<String, byte[]> files = new HashMap<String, byte[]>();
    private final Map<BusinessRelationFacts.Source, Boolean> checked = new HashMap<BusinessRelationFacts.Source, Boolean>();
    private int bytesRead;
    private long sourceWork;

    AuditPhpAuthorizationPlanner(ProjectArchiveSession session) { this.session = session; }

    static boolean accepts(Map<String, Object> facts) {
        Object raw = facts == null ? null : facts.get(AuditWorkerFacts.BUSINESS_FACTS);
        return raw instanceof Map && PhpAuthorizationFacts.SCHEMA.equals(((Map<?, ?>) raw).get("schemaVersion"));
    }

    static boolean executableDiscovery(AuditScopeDefinition scope) {
        return scope != null && "FLOW_DISCOVERY".equals(scope.getKind()) && scope.getEntryKeys().size() == 1
                && scope.getResourceCandidate() != null && scope.getResourceCandidate().startsWith("php-eloquent:") && !scope.getObservations().isEmpty()
                && scope.getObservations().stream().allMatch(observed -> KIND.equals(observed.get("kind")) && VERSION.equals(observed.get("sourceContract"))
                && scope.getEntryKeys().contains(observed.get("entryKey")));
    }

    static List<AuditPlanUnit> plan(AuditRunContext context, Map<String, Object> frozen, ProjectArchiveSession session,
            List<EntryVariant> entries, Set<String> debts) {
        List<AuditPlanUnit> result = new ArrayList<AuditPlanUnit>();
        if (!accepts(frozen)) return result;
        if (context == null || !Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true).equals(frozen.get("_snapshotSourceBinding"))) {
            debts.add("PHP_AUTHZ_FACTS_ARTIFACT_UNBOUND"); return result;
        }
        PhpAuthorizationFacts facts;
        try { facts = PhpAuthorizationFacts.decode(frozen.get(AuditWorkerFacts.BUSINESS_FACTS)); }
        catch (IllegalArgumentException invalid) { debts.add("PHP_AUTHZ_FACTS_CONTRACT_INVALID"); return result; }
        for (String debt : facts.getDiscoveryDebts()) debts.add("PHP_AUTHZ_" + debt);
        if (facts.getDiscoveryDebts().contains("INCREMENTAL_FACTS_NOT_A_COMPLETE_SCOPE")) return result;
        AuditPhpAuthorizationPlanner reader = new AuditPhpAuthorizationPlanner(session);
        Map<String, PhpAuthorizationFacts.Resource> resources = new LinkedHashMap<String, PhpAuthorizationFacts.Resource>();
        for (PhpAuthorizationFacts.Resource resource : facts.getResources()) {
            if (resources.put(resource.getResourceId(), resource) != null || !reader.resource(resource)) { debts.add("PHP_AUTHZ_RESOURCE_INVALID_OR_DUPLICATE"); return result; }
        }
        Map<String, PhpAuthorizationFacts.Route> routes = new LinkedHashMap<String, PhpAuthorizationFacts.Route>();
        Map<String, List<Map<?, ?>>> nodes = nodes(frozen);
        for (PhpAuthorizationFacts.Route route : facts.getRoutes()) {
            if (routes.put(route.getRouteId(), route) != null || !reader.route(route)) { debts.add("PHP_AUTHZ_ROUTE_INVALID_OR_DUPLICATE"); return result; }
            if (!method(nodes, route)) { debts.add("PHP_AUTHZ_HANDLER_BOUNDARY_UNRESOLVED"); routes.remove(route.getRouteId()); }
        }
        Set<String> operationIds = new HashSet<String>();
        Map<String, Map<String, List<Map<String, Object>>>> groups = new TreeMap<String, Map<String, List<Map<String, Object>>>>();
        int work = 0; int observations = 0;
        for (PhpAuthorizationFacts.Operation operation : facts.getOperations()) {
            PhpAuthorizationFacts.Resource resource = resources.get(operation.getResourceId());
            if (!operationIds.add(operation.getOperationId()) || resource == null || !reader.operation(operation)) { debts.add("PHP_AUTHZ_OPERATION_INVALID_OR_DUPLICATE"); continue; }
            for (PhpAuthorizationFacts.Route route : routes.values()) {
                if (++work > 1000000) { debts.add("PHP_AUTHZ_BINDING_WORK_LIMIT"); break; }
                if (!operation.getHandlerRef().equals(route.getHandlerRef()) || !operation.getHandlerSource().equals(route.getHandlerSource())) continue;
                for (EntryVariant entry : entries) {
                    if (++work > 1000000) { debts.add("PHP_AUTHZ_BINDING_WORK_LIMIT"); break; }
                    if (!owner(entry, route)) continue;
                    if (++observations > 10000) { debts.add("PHP_AUTHZ_OBSERVATION_LIMIT"); break; }
                    Map<String, Object> observed = new TreeMap<String, Object>();
                    observed.put("entryKey", entry.getEntryKey()); observed.put("kind", KIND); observed.put("sourceContract", VERSION);
                    observed.put("file", route.getFile()); observed.put("methodName", route.getHandlerName()); observed.put("line", route.getHandlerLine());
                    observed.put("phpResource", MAPPER.convertValue(resource, Map.class)); observed.put("phpOperation", MAPPER.convertValue(operation, Map.class)); observed.put("phpRoute", MAPPER.convertValue(route, Map.class));
                    groups.computeIfAbsent(resource.getResourceId(), ignored -> new TreeMap<String, List<Map<String, Object>>>())
                            .computeIfAbsent(entry.getEntryKey(), ignored -> new ArrayList<Map<String, Object>>()).add(observed);
                }
            }
        }
        for (Map.Entry<String, Map<String, List<Map<String, Object>>>> resource : groups.entrySet()) {
            List<String> members = new ArrayList<String>(resource.getValue().keySet());
            for (int offset = 0; offset < members.size(); offset += 12) {
                List<String> shard = new ArrayList<String>(members.subList(offset, Math.min(members.size(), offset + 12)));
                AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(context.getSnapshotId()); scope.setKind(shard.size() > 1 ? "FLOW" : "FLOW_DISCOVERY");
                scope.setResourceCandidate(resource.getKey()); scope.setEntryKeys(shard);
                Set<String> residual = new TreeSet<String>();
                residual.add("PHP_AUTHZ_RUNTIME_INSTANCE_SUBJECT_TENANT_POLICY_AND_CONTROL_EFFECT_UNRESOLVED");
                residual.add("PHP_AUTHZ_SOURCE_RECHECK_NOT_INDEPENDENT_PHP_AST_OR_EXECUTION_PROOF");
                if (members.size() > 12) residual.add("FLOW_CROSS_SHARD_RELATIONS_UNRESOLVED");
                for (String member : shard) for (Map<String, Object> observed : resource.getValue().get(member)) {
                    if (scope.getObservations().size() >= 960) { residual.add("PHP_AUTHZ_SCOPE_OBSERVATION_LIMIT"); break; }
                    scope.getObservations().add(observed);
                }
                for (String debt : debts) if (debt.startsWith("PHP_AUTHZ_") && residual.size() < 499) residual.add(debt);
                scope.setDiscoveryDebts(new ArrayList<String>(residual)); scope.validate(context.getSnapshotId());
                AuditPlanUnit unit = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, shard); unit.setScopeDefinition(scope); result.add(unit);
            }
        }
        if (!facts.getOperations().isEmpty() && groups.isEmpty()) debts.add("PHP_AUTHZ_OPERATION_ENTRY_BINDING_UNRESOLVED");
        return result;
    }

    List<SourceEvidenceRequirement> requirements(Map<String, Object> observed, EntryVariant owner) {
        try {
            if (!VERSION.equals(observed.get("sourceContract"))) throw new IllegalArgumentException();
            Map<String, Object> wrapper = new LinkedHashMap<String, Object>(); wrapper.put("schemaVersion", PhpAuthorizationFacts.SCHEMA);
            wrapper.put("adapterVersion", PhpAuthorizationFacts.ADAPTER); wrapper.put("completeness", "PARTIAL");
            wrapper.put("resources", Collections.singletonList(observed.get("phpResource"))); wrapper.put("operations", Collections.singletonList(observed.get("phpOperation")));
            wrapper.put("routes", Collections.singletonList(observed.get("phpRoute"))); wrapper.put("discoveryDebts", Collections.emptyList());
            PhpAuthorizationFacts facts = PhpAuthorizationFacts.decode(new ObjectMapper().convertValue(wrapper, Map.class));
            PhpAuthorizationFacts.Resource resource = facts.getResources().get(0); PhpAuthorizationFacts.Operation operation = facts.getOperations().get(0); PhpAuthorizationFacts.Route route = facts.getRoutes().get(0);
            if (!resource(resource) || !operation(operation) || !route(route) || !owner(owner, route) || !resource.getResourceId().equals(operation.getResourceId())
                    || !operation.getHandlerRef().equals(route.getHandlerRef()) || !operation.getHandlerSource().equals(route.getHandlerSource())) throw new IllegalArgumentException();
            LinkedHashMap<String, SourceEvidenceRequirement> requirements = new LinkedHashMap<String, SourceEvidenceRequirement>();
            for (BusinessRelationFacts.Source source : sources(resource, operation, route)) {
                SourceEvidenceRequirement target = new SourceEvidenceRequirement(); target.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, source)));
                target.setFile(source.getFile()); target.setAnchorLine(source.getLine()); target.setSourceSha256(source.getSourceSha256());
                target.setRequiredRange(AuditBusinessRelationGraph.range(source)); target.setResolution("RESOLVED"); target.setRangeKind("DECLARATION"); requirements.put(target.getTargetId(), target);
            }
            return new ArrayList<SourceEvidenceRequirement>(requirements.values());
        } catch (IllegalArgumentException invalid) {
            SourceEvidenceRequirement target = new SourceEvidenceRequirement(); target.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, "INVALID")));
            target.setReasonCode("PHP_AUTHZ_SOURCE_OR_OBSERVATION_INVALID"); return Collections.singletonList(target);
        }
    }

    private List<BusinessRelationFacts.Source> sources(PhpAuthorizationFacts.Resource resource, PhpAuthorizationFacts.Operation operation, PhpAuthorizationFacts.Route route) {
        List<BusinessRelationFacts.Source> result = new ArrayList<BusinessRelationFacts.Source>(Arrays.asList(resource.getDeclarationSource(), resource.getTableSource(), resource.getModelImportSource(),
                operation.getHandlerSource(), operation.getSource(), operation.getModelImportSource(), route.getSource(), route.getHandlerSource(), route.getFacadeImportSource()));
        if (resource.getConnectionSource() != null) result.add(resource.getConnectionSource());
        result.addAll(operation.getArgumentSources()); result.addAll(operation.getScopeSources());
        if (operation.getDataSource() != null) result.add(operation.getDataSource());
        for (PhpAuthorizationFacts.Predicate predicate : operation.getPredicates()) { result.add(predicate.getSource()); result.addAll(predicate.getArguments()); }
        result.addAll(route.getGroupSources()); result.addAll(route.getMiddlewareSources()); result.addAll(route.getBindingSources()); return result;
    }

    private boolean resource(PhpAuthorizationFacts.Resource resource) {
        return source(resource.getDeclarationSource()) && source(resource.getTableSource()) && source(resource.getModelImportSource())
                && "StmtClass".equals(resource.getDeclarationSource().getNodeKind()) && "StmtProperty".equals(resource.getTableSource().getNodeKind())
                && "StmtUse".equals(resource.getModelImportSource().getNodeKind()) && nested(resource.getDeclarationSource(), resource.getTableSource())
                && sameFile(resource.getDeclarationSource(), resource.getModelImportSource())
                && (resource.getConnectionSource() == null || source(resource.getConnectionSource()) && nested(resource.getDeclarationSource(), resource.getConnectionSource()));
    }

    private boolean operation(PhpAuthorizationFacts.Operation operation) {
        if (!source(operation.getHandlerSource()) || !"StmtClassMethod".equals(operation.getHandlerSource().getNodeKind())
                || !source(operation.getSource()) || !nested(operation.getHandlerSource(), operation.getSource())
                || !source(operation.getModelImportSource()) || !sameFile(operation.getHandlerSource(), operation.getModelImportSource())
                || !"StmtUse".equals(operation.getModelImportSource().getNodeKind()) || !Objects.equals(operation.getHandlerLine(), operation.getHandlerSource().getLine())) return false;
        for (BusinessRelationFacts.Source source : operation.getArgumentSources()) if (!source(source) || !nested(operation.getSource(), source)) return false;
        for (BusinessRelationFacts.Source source : operation.getScopeSources()) if (!source(source) || !nested(operation.getSource(), source)) return false;
        if (operation.getDataSource() != null && (!source(operation.getDataSource()) || !nested(operation.getSource(), operation.getDataSource()))) return false;
        for (PhpAuthorizationFacts.Predicate predicate : operation.getPredicates()) {
            if (!source(predicate.getSource()) || !nested(operation.getSource(), predicate.getSource())) return false;
            for (BusinessRelationFacts.Source argument : predicate.getArguments()) if (!source(argument) || !nested(predicate.getSource(), argument)) return false;
        }
        return true;
    }

    private boolean route(PhpAuthorizationFacts.Route route) {
        if (!route.getFile().equals(route.getHandlerSource().getFile()) || !source(route.getSource()) || !source(route.getHandlerSource())
                || !"StmtClassMethod".equals(route.getHandlerSource().getNodeKind()) || !source(route.getFacadeImportSource())
                || !"StmtUse".equals(route.getFacadeImportSource().getNodeKind()) || !sameFile(route.getSource(), route.getFacadeImportSource())
                || !Objects.equals(route.getHandlerLine(), route.getHandlerSource().getLine())) return false;
        List<BusinessRelationFacts.Source> registrations = new ArrayList<BusinessRelationFacts.Source>(route.getGroupSources());
        registrations.addAll(route.getMiddlewareSources()); registrations.addAll(route.getBindingSources());
        for (BusinessRelationFacts.Source source : registrations) if (!source(source) || !sameFile(route.getSource(), source)) return false;
        return true;
    }

    private static boolean owner(EntryVariant entry, PhpAuthorizationFacts.Route route) {
        return route.getHandlerRef().equals(entry.getHandlerRef()) && route.getFile().equals(entry.getSourceFile())
                && Objects.equals(route.getHandlerLine(), entry.getStartLine()) && entry.getLegacyEntry() != null
                && route.getHandlerName().equals(entry.getLegacyEntry().getMethodName()) && route.getMethod().equals(entry.getLegacyEntry().getHttpMethod())
                && route.getPath().equals(entry.getLegacyEntry().getRoute());
    }

    private static Map<String, List<Map<?, ?>>> nodes(Map<String, Object> frozen) {
        Map<String, List<Map<?, ?>>> result = new HashMap<String, List<Map<?, ?>>>(); Object nodes = frozen.get("nodes");
        if (nodes instanceof List && ((List<?>) nodes).size() <= 50000) for (Object raw : (List<?>) nodes) if (raw instanceof Map) {
            Map<?, ?> node = (Map<?, ?>) raw; if (node.get("logicalId") instanceof String) result.computeIfAbsent((String) node.get("logicalId"), ignored -> new ArrayList<Map<?, ?>>()).add(node);
        }
        return result;
    }

    private static boolean method(Map<String, List<Map<?, ?>>> nodes, PhpAuthorizationFacts.Route route) {
        List<Map<?, ?>> candidates = nodes.get(route.getHandlerRef()); if (candidates == null || candidates.size() != 1) return false;
        Map<?, ?> node = candidates.get(0); Object raw = node.get("sourceBoundary");
        if (raw == null && node.get("properties") instanceof Map) raw = ((Map<?, ?>) node.get("properties")).get("sourceBoundary");
        if (!(raw instanceof Map)) return false;
        Map<?, ?> boundary = (Map<?, ?>) raw; BusinessRelationFacts.Source source = route.getHandlerSource();
        return Objects.equals(2, boundary.get("contractVersion")) && "PARSED".equals(boundary.get("parseStatus")) && "BODY_PRESENT".equals(boundary.get("bodyState"))
                && "nikic/php-parser".equals(boundary.get("parser")) && Objects.equals(route.getHandlerName(), boundary.get("methodName"))
                && Objects.equals(source.getSourceSha256(), boundary.get("sourceSha256")) && Objects.equals(source.getFile(), boundary.get("file"))
                && Objects.equals(source.getByteStart(), boundary.get("byteStart")) && Objects.equals(source.getByteEndExclusive(), boundary.get("byteEndExclusive"))
                && Objects.equals(route.getHandlerLine(), node.get("startLine"));
    }

    private boolean source(BusinessRelationFacts.Source source) {
        if (source == null) return false;
        if (checked.containsKey(source)) return checked.get(source);
        if (checked.size() >= 50000) return false;
        byte[] bytes = content(source.getFile());
        if (bytes == null || source.getByteEndExclusive() > bytes.length || sourceWork + bytes.length > 64L * 1024 * 1024) return false;
        sourceWork += bytes.length;
        SourceEvidenceBundle actual = SourceEvidenceBundle.fromByteRange("php-authz-source", source.getFile(), bytes, source.getByteStart(), source.getByteEndExclusive(), 1);
        boolean valid = "FOUND".equals(actual.getResolution()) && source.getSourceSha256().equals(actual.getSourceSha256())
                && AuditBusinessRelationGraph.range(source).equals(actual.getExtractedRange()); checked.put(source, valid); return valid;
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

    private static boolean sameFile(BusinessRelationFacts.Source first, BusinessRelationFacts.Source second) {
        return Objects.equals(first.getFile(), second.getFile()) && Objects.equals(first.getSourceSha256(), second.getSourceSha256());
    }
    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) {
        return sameFile(outer, inner) && outer.getByteStart() <= inner.getByteStart() && outer.getByteEndExclusive() >= inner.getByteEndExclusive();
    }
}
