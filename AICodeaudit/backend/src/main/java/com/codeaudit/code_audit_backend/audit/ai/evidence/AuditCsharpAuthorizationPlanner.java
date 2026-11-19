package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditCsharpAuthorizationPlanner {
    static final String VERSION = "csharp-aspnet-ef-source-consumer/1";
    static final String KIND = "SOURCE_BOUND_ASPNET_DECLARED_DBSET_OPERATION";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final ProjectArchiveSession session;
    private final Map<String, byte[]> files = new HashMap<String, byte[]>();
    private final Map<BusinessRelationFacts.Source, Boolean> checked = new HashMap<BusinessRelationFacts.Source, Boolean>();
    private int bytesRead;
    private long sourceWork;

    AuditCsharpAuthorizationPlanner(ProjectArchiveSession session) { this.session = session; }

    static boolean accepts(Map<String, Object> facts) {
        Object raw = facts == null ? null : facts.get(AuditWorkerFacts.BUSINESS_FACTS);
        return raw instanceof Map && CsharpAuthorizationFacts.SCHEMA.equals(((Map<?, ?>) raw).get("schemaVersion"));
    }

    static boolean executableDiscovery(AuditScopeDefinition scope) {
        return scope != null && "FLOW_DISCOVERY".equals(scope.getKind()) && scope.getEntryKeys().size() == 1
                && scope.getResourceCandidate() != null && scope.getResourceCandidate().startsWith("csharp-dbset:") && !scope.getObservations().isEmpty()
                && scope.getObservations().stream().allMatch(observation -> KIND.equals(observation.get("kind")) && VERSION.equals(observation.get("sourceContract"))
                && scope.getEntryKeys().contains(observation.get("entryKey")));
    }

    static List<AuditPlanUnit> plan(AuditRunContext context, Map<String, Object> frozen, ProjectArchiveSession session, List<EntryVariant> entries, Set<String> debts) {
        List<AuditPlanUnit> result = new ArrayList<AuditPlanUnit>(); if (!accepts(frozen)) return result;
        if (context == null || !Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true).equals(frozen.get("_snapshotSourceBinding"))) {
            debts.add("CSHARP_AUTHZ_FACTS_ARTIFACT_UNBOUND"); return result;
        }
        CsharpAuthorizationFacts facts;
        try { facts = CsharpAuthorizationFacts.decode(frozen.get(AuditWorkerFacts.BUSINESS_FACTS)); }
        catch (IllegalArgumentException invalid) { debts.add("CSHARP_AUTHZ_FACTS_CONTRACT_INVALID"); return result; }
        for (String debt : facts.getDiscoveryDebts()) debts.add("CSHARP_AUTHZ_" + debt);
        if (facts.getDiscoveryDebts().contains("INCREMENTAL_FACTS_NOT_A_COMPLETE_SCOPE")) return result;
        AuditCsharpAuthorizationPlanner reader = new AuditCsharpAuthorizationPlanner(session);
        Map<String, CsharpAuthorizationFacts.Resource> resources = new LinkedHashMap<String, CsharpAuthorizationFacts.Resource>();
        for (CsharpAuthorizationFacts.Resource resource : facts.getResources()) {
            if (resources.put(resource.getResourceId(), resource) != null || !reader.resource(resource)) { debts.add("CSHARP_AUTHZ_RESOURCE_INVALID_OR_DUPLICATE"); return result; }
        }
        Map<String, CsharpAuthorizationFacts.Route> routes = new LinkedHashMap<String, CsharpAuthorizationFacts.Route>();
        Map<String, List<Map<?, ?>>> nodes = nodes(frozen);
        for (CsharpAuthorizationFacts.Route route : facts.getRoutes()) {
            if (routes.put(route.getRouteId(), route) != null || !reader.route(route)) { debts.add("CSHARP_AUTHZ_ROUTE_INVALID_OR_DUPLICATE"); return result; }
            if (!method(nodes, route)) { routes.remove(route.getRouteId()); debts.add("CSHARP_AUTHZ_HANDLER_BOUNDARY_UNRESOLVED"); }
        }
        Set<String> operationIds = new HashSet<String>(); int work = 0; int observations = 0;
        Map<String, Map<String, List<Map<String, Object>>>> groups = new TreeMap<String, Map<String, List<Map<String, Object>>>>();
        for (CsharpAuthorizationFacts.Operation operation : facts.getOperations()) {
            CsharpAuthorizationFacts.Resource resource = resources.get(operation.getResourceId());
            if (!operationIds.add(operation.getOperationId()) || resource == null || !reader.operation(operation)) { debts.add("CSHARP_AUTHZ_OPERATION_INVALID_OR_DUPLICATE"); continue; }
            for (CsharpAuthorizationFacts.Route route : routes.values()) {
                if (++work > 1000000) { debts.add("CSHARP_AUTHZ_BINDING_WORK_LIMIT"); break; }
                if (!operation.getHandlerRef().equals(route.getHandlerRef()) || !operation.getHandlerSource().equals(route.getHandlerSource())
                        || !nested(route.getControllerSource(), operation.getReceiverSource())) continue;
                for (EntryVariant entry : entries) {
                    if (++work > 1000000) { debts.add("CSHARP_AUTHZ_BINDING_WORK_LIMIT"); break; }
                    if (!owner(entry, route)) continue;
                    if (++observations > 10000) { debts.add("CSHARP_AUTHZ_OBSERVATION_LIMIT"); break; }
                    Map<String, Object> observation = new TreeMap<String, Object>(); observation.put("entryKey", entry.getEntryKey()); observation.put("kind", KIND);
                    observation.put("sourceContract", VERSION); observation.put("file", route.getFile()); observation.put("methodName", route.getHandlerName()); observation.put("line", route.getHandlerLine());
                    observation.put("csharpResource", MAPPER.convertValue(resource, Map.class)); observation.put("csharpOperation", MAPPER.convertValue(operation, Map.class)); observation.put("csharpRoute", MAPPER.convertValue(route, Map.class));
                    groups.computeIfAbsent(resource.getResourceId(), ignored -> new TreeMap<String, List<Map<String, Object>>>())
                            .computeIfAbsent(entry.getEntryKey(), ignored -> new ArrayList<Map<String, Object>>()).add(observation);
                }
            }
        }
        for (Map.Entry<String, Map<String, List<Map<String, Object>>>> resource : groups.entrySet()) {
            List<String> members = new ArrayList<String>(resource.getValue().keySet());
            for (int offset = 0; offset < members.size(); offset += 12) {
                List<String> shard = new ArrayList<String>(members.subList(offset, Math.min(members.size(), offset + 12)));
                AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(context.getSnapshotId()); scope.setKind(shard.size() > 1 ? "FLOW" : "FLOW_DISCOVERY");
                scope.setResourceCandidate(resource.getKey()); scope.setEntryKeys(shard);
                Set<String> residual = new TreeSet<String>(); residual.add("CSHARP_AUTHZ_RUNTIME_INSTANCE_SUBJECT_TENANT_OBJECT_POLICY_AND_CONTROL_EFFECT_UNRESOLVED");
                residual.add("CSHARP_AUTHZ_SOURCE_RECHECK_NOT_INDEPENDENT_CSHARP_AST_OR_EXECUTION_PROOF");
                if (members.size() > 12) residual.add("FLOW_CROSS_SHARD_RELATIONS_UNRESOLVED");
                for (String member : shard) for (Map<String, Object> observation : resource.getValue().get(member)) {
                    if (scope.getObservations().size() >= 960) { residual.add("CSHARP_AUTHZ_SCOPE_OBSERVATION_LIMIT"); break; }
                    scope.getObservations().add(observation);
                }
                for (String debt : debts) if (debt.startsWith("CSHARP_AUTHZ_") && residual.size() < 499) residual.add(debt);
                scope.setDiscoveryDebts(new ArrayList<String>(residual)); scope.validate(context.getSnapshotId());
                AuditPlanUnit unit = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, shard); unit.setScopeDefinition(scope); result.add(unit);
            }
        }
        if (!facts.getOperations().isEmpty() && groups.isEmpty()) debts.add("CSHARP_AUTHZ_OPERATION_ENTRY_BINDING_UNRESOLVED");
        return result;
    }

    List<SourceEvidenceRequirement> requirements(Map<String, Object> observation, EntryVariant entry) {
        try {
            if (!VERSION.equals(observation.get("sourceContract"))) throw new IllegalArgumentException();
            Map<String, Object> wrapper = new LinkedHashMap<String, Object>(); wrapper.put("schemaVersion", CsharpAuthorizationFacts.SCHEMA);
            wrapper.put("adapterVersion", CsharpAuthorizationFacts.ADAPTER); wrapper.put("completeness", "PARTIAL");
            wrapper.put("resources", Collections.singletonList(observation.get("csharpResource"))); wrapper.put("operations", Collections.singletonList(observation.get("csharpOperation")));
            wrapper.put("routes", Collections.singletonList(observation.get("csharpRoute"))); wrapper.put("discoveryDebts", Collections.emptyList());
            CsharpAuthorizationFacts facts = CsharpAuthorizationFacts.decode(wrapper);
            CsharpAuthorizationFacts.Resource resource = facts.getResources().get(0); CsharpAuthorizationFacts.Operation operation = facts.getOperations().get(0); CsharpAuthorizationFacts.Route route = facts.getRoutes().get(0);
            if (!resource(resource) || !operation(operation) || !route(route) || !owner(entry, route) || !resource.getResourceId().equals(operation.getResourceId())
                    || !operation.getHandlerRef().equals(route.getHandlerRef()) || !operation.getHandlerSource().equals(route.getHandlerSource())
                    || !nested(route.getControllerSource(), operation.getReceiverSource())) throw new IllegalArgumentException();
            LinkedHashMap<String, SourceEvidenceRequirement> requirements = new LinkedHashMap<String, SourceEvidenceRequirement>();
            for (BusinessRelationFacts.Source source : sources(resource, operation, route)) {
                SourceEvidenceRequirement target = new SourceEvidenceRequirement(); target.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, source)));
                target.setFile(source.getFile()); target.setAnchorLine(source.getLine()); target.setSourceSha256(source.getSourceSha256());
                target.setRequiredRange(AuditBusinessRelationGraph.range(source)); target.setResolution("RESOLVED"); target.setRangeKind("DECLARATION"); requirements.put(target.getTargetId(), target);
            }
            return new ArrayList<SourceEvidenceRequirement>(requirements.values());
        } catch (IllegalArgumentException invalid) {
            SourceEvidenceRequirement target = new SourceEvidenceRequirement(); target.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, "INVALID")));
            target.setReasonCode("CSHARP_AUTHZ_SOURCE_OR_OBSERVATION_INVALID"); return Collections.singletonList(target);
        }
    }

    private List<BusinessRelationFacts.Source> sources(CsharpAuthorizationFacts.Resource resource, CsharpAuthorizationFacts.Operation operation, CsharpAuthorizationFacts.Route route) {
        List<BusinessRelationFacts.Source> result = new ArrayList<BusinessRelationFacts.Source>(Arrays.asList(resource.getDeclarationSource(), resource.getDbSetSource(), resource.getEntitySource(), resource.getFrameworkImportSource(),
                operation.getHandlerSource(), operation.getSource(), operation.getReceiverSource(), route.getHandlerSource(), route.getSource(), route.getControllerSource(), route.getMvcImportSource()));
        result.addAll(resource.getContextImportSources()); result.addAll(operation.getHandlerImportSources()); result.addAll(operation.getArgumentSources());
        result.addAll(operation.getScopeSources()); result.addAll(operation.getSaveSources());
        for (CsharpAuthorizationFacts.Predicate predicate : operation.getPredicates()) { result.add(predicate.getSource()); result.addAll(predicate.getArguments()); }
        result.addAll(route.getPrefixSources()); result.addAll(route.getAuthorizationSources()); return result;
    }

    private boolean resource(CsharpAuthorizationFacts.Resource resource) {
        if (!source(resource.getDeclarationSource()) || !"ClassDeclaration".equals(resource.getDeclarationSource().getNodeKind())
                || !source(resource.getDbSetSource()) || !"PropertyDeclaration".equals(resource.getDbSetSource().getNodeKind()) || !nested(resource.getDeclarationSource(), resource.getDbSetSource())
                || !source(resource.getEntitySource()) || !"ClassDeclaration".equals(resource.getEntitySource().getNodeKind())
                || !source(resource.getFrameworkImportSource()) || !"UsingDirective".equals(resource.getFrameworkImportSource().getNodeKind())
                || !sameFile(resource.getDeclarationSource(), resource.getFrameworkImportSource())) return false;
        for (BusinessRelationFacts.Source source : resource.getContextImportSources())
            if (!source(source) || !"UsingDirective".equals(source.getNodeKind()) || !sameFile(resource.getDeclarationSource(), source)) return false;
        return true;
    }

    private boolean operation(CsharpAuthorizationFacts.Operation operation) {
        if (!source(operation.getHandlerSource()) || !"MethodDeclaration".equals(operation.getHandlerSource().getNodeKind())
                || !source(operation.getSource()) || !"InvocationExpression".equals(operation.getSource().getNodeKind()) || !nested(operation.getHandlerSource(), operation.getSource())
                || !source(operation.getReceiverSource()) || !Arrays.asList("FieldDeclaration", "PropertyDeclaration").contains(operation.getReceiverSource().getNodeKind())
                || !sameFile(operation.getHandlerSource(), operation.getReceiverSource()) || !Objects.equals(operation.getHandlerLine(), operation.getHandlerSource().getLine())) return false;
        for (BusinessRelationFacts.Source source : operation.getHandlerImportSources()) if (!source(source) || !sameFile(operation.getHandlerSource(), source) || !"UsingDirective".equals(source.getNodeKind())) return false;
        for (BusinessRelationFacts.Source source : operation.getArgumentSources()) if (!source(source) || !nested(operation.getSource(), source)) return false;
        for (BusinessRelationFacts.Source source : operation.getScopeSources()) if (!source(source) || !nested(operation.getSource(), source)) return false;
        for (BusinessRelationFacts.Source source : operation.getSaveSources()) if (!source(source) || !nested(operation.getHandlerSource(), source) || !"InvocationExpression".equals(source.getNodeKind())) return false;
        for (CsharpAuthorizationFacts.Predicate predicate : operation.getPredicates()) {
            if (!source(predicate.getSource()) || !nested(operation.getSource(), predicate.getSource())) return false;
            for (BusinessRelationFacts.Source argument : predicate.getArguments()) if (!source(argument) || !nested(predicate.getSource(), argument)) return false;
        }
        return true;
    }

    private boolean route(CsharpAuthorizationFacts.Route route) {
        if (!route.getFile().equals(route.getHandlerSource().getFile()) || !source(route.getHandlerSource()) || !"MethodDeclaration".equals(route.getHandlerSource().getNodeKind())
                || !source(route.getSource()) || !"Attribute".equals(route.getSource().getNodeKind()) || !nested(route.getHandlerSource(), route.getSource())
                || !source(route.getControllerSource()) || !"ClassDeclaration".equals(route.getControllerSource().getNodeKind()) || !nested(route.getControllerSource(), route.getHandlerSource())
                || !source(route.getMvcImportSource()) || !"UsingDirective".equals(route.getMvcImportSource().getNodeKind()) || !sameFile(route.getSource(), route.getMvcImportSource())
                || !Objects.equals(route.getHandlerLine(), route.getHandlerSource().getLine())) return false;
        List<BusinessRelationFacts.Source> attributes = new ArrayList<BusinessRelationFacts.Source>(route.getPrefixSources()); attributes.addAll(route.getAuthorizationSources());
        for (BusinessRelationFacts.Source source : attributes) if (!source(source) || !nested(route.getControllerSource(), source) || !"Attribute".equals(source.getNodeKind())) return false;
        return true;
    }

    private static boolean owner(EntryVariant entry, CsharpAuthorizationFacts.Route route) {
        return route.getHandlerRef().equals(entry.getHandlerRef()) && route.getFile().equals(entry.getSourceFile()) && Objects.equals(route.getHandlerLine(), entry.getStartLine())
                && entry.getLegacyEntry() != null && route.getHandlerName().equals(entry.getLegacyEntry().getMethodName())
                && route.getMethod().equals(entry.getLegacyEntry().getHttpMethod()) && route.getPath().equals(entry.getLegacyEntry().getRoute());
    }

    private static Map<String, List<Map<?, ?>>> nodes(Map<String, Object> frozen) {
        Map<String, List<Map<?, ?>>> result = new HashMap<String, List<Map<?, ?>>>(); Object nodes = frozen.get("nodes");
        if (nodes instanceof List && ((List<?>) nodes).size() <= 50000) for (Object raw : (List<?>) nodes) if (raw instanceof Map) {
            Map<?, ?> node = (Map<?, ?>) raw; if (node.get("logicalId") instanceof String) result.computeIfAbsent((String) node.get("logicalId"), ignored -> new ArrayList<Map<?, ?>>()).add(node);
        }
        return result;
    }

    private static boolean method(Map<String, List<Map<?, ?>>> nodes, CsharpAuthorizationFacts.Route route) {
        List<Map<?, ?>> candidates = nodes.get(route.getHandlerRef()); if (candidates == null || candidates.size() != 1) return false;
        Map<?, ?> node = candidates.get(0); Object raw = node.get("sourceBoundary");
        if (raw == null && node.get("properties") instanceof Map) raw = ((Map<?, ?>) node.get("properties")).get("sourceBoundary");
        if (!(raw instanceof Map)) return false;
        Map<?, ?> boundary = (Map<?, ?>) raw; BusinessRelationFacts.Source source = route.getHandlerSource();
        return Objects.equals(2, boundary.get("contractVersion")) && "PARSED".equals(boundary.get("parseStatus")) && "BODY_PRESENT".equals(boundary.get("bodyState"))
                && "roslyn".equals(boundary.get("parser")) && Objects.equals(route.getHandlerName(), boundary.get("methodName"))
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
        SourceEvidenceBundle actual = SourceEvidenceBundle.fromByteRange("csharp-authz-source", source.getFile(), bytes, source.getByteStart(), source.getByteEndExclusive(), 1);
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
    private static boolean sameFile(BusinessRelationFacts.Source first, BusinessRelationFacts.Source second) { return Objects.equals(first.getFile(), second.getFile()) && Objects.equals(first.getSourceSha256(), second.getSourceSha256()); }
    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) { return sameFile(outer, inner) && outer.getByteStart() <= inner.getByteStart() && outer.getByteEndExclusive() >= inner.getByteEndExclusive(); }
}
