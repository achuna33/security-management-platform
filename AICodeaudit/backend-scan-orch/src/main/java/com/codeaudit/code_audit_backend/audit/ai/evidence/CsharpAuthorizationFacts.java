package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import java.util.*;

@Data
public class CsharpAuthorizationFacts {
    public static final String SCHEMA = "csharp-aspnet-ef-facts/1";
    public static final String ADAPTER = "csharp-aspnet-ef/1";
    private String schemaVersion;
    private String adapterVersion;
    private String completeness;
    private List<Resource> resources;
    private List<Operation> operations;
    private List<Route> routes;
    private List<String> discoveryDebts;

    @Data
    public static class Resource {
        private String resourceId;
        private String contextFqcn;
        private String entityFqcn;
        private String dbSetName;
        private BusinessRelationFacts.Source declarationSource;
        private BusinessRelationFacts.Source dbSetSource;
        private BusinessRelationFacts.Source entitySource;
        private BusinessRelationFacts.Source frameworkImportSource;
        private List<BusinessRelationFacts.Source> contextImportSources;
        private String relationship;
    }

    @Data
    public static class Predicate {
        private String operator;
        private BusinessRelationFacts.Source source;
        private List<BusinessRelationFacts.Source> arguments;
    }

    @Data
    public static class Operation {
        private String operationId;
        private String resourceId;
        private String api;
        private String handlerRef;
        private String handlerName;
        private Integer handlerLine;
        private BusinessRelationFacts.Source handlerSource;
        private BusinessRelationFacts.Source source;
        private BusinessRelationFacts.Source receiverSource;
        private List<BusinessRelationFacts.Source> handlerImportSources;
        private List<BusinessRelationFacts.Source> argumentSources;
        private List<Predicate> predicates;
        private List<BusinessRelationFacts.Source> scopeSources;
        private List<BusinessRelationFacts.Source> saveSources;
        private String relationship;
    }

    @Data
    public static class Route {
        private String routeId;
        private String file;
        private String method;
        private String path;
        private String handlerRef;
        private String handlerName;
        private Integer handlerLine;
        private BusinessRelationFacts.Source handlerSource;
        private BusinessRelationFacts.Source source;
        private BusinessRelationFacts.Source controllerSource;
        private BusinessRelationFacts.Source mvcImportSource;
        private List<BusinessRelationFacts.Source> prefixSources;
        private List<BusinessRelationFacts.Source> authorizationSources;
        private String resolution;
    }

    public static CsharpAuthorizationFacts decode(Object raw) {
        Map<?, ?> document = object(raw);
        keys(document, "schemaVersion", "adapterVersion", "completeness", "resources", "operations", "routes", "discoveryDebts");
        if (!SCHEMA.equals(document.get("schemaVersion")) || !ADAPTER.equals(document.get("adapterVersion")) || !"PARTIAL".equals(document.get("completeness"))) invalid();
        int references = 0;
        for (Object item : list(document.get("resources"), 4096)) {
            Map<?, ?> resource = object(item);
            keys(resource, "resourceId", "contextFqcn", "entityFqcn", "dbSetName", "declarationSource", "dbSetSource", "entitySource", "frameworkImportSource", "contextImportSources", "relationship");
            identifier(resource.get("resourceId"), "csharp-dbset:"); strings(resource, "contextFqcn", "entityFqcn");
            if (!text(resource.get("dbSetName"), 256) || !"WORKER_REPORTED_DECLARED_DBSET_NOT_RUNTIME_ENTITY_OR_TABLE_PROOF".equals(resource.get("relationship"))) invalid();
            references += sources(resource, "declarationSource", "dbSetSource", "entitySource", "frameworkImportSource") + sourceList(resource.get("contextImportSources"));
            if (references > 100000) invalid();
        }
        for (Object item : list(document.get("operations"), 10000)) {
            Map<?, ?> operation = object(item);
            keys(operation, "operationId", "resourceId", "api", "handlerRef", "handlerName", "handlerLine", "handlerSource", "source", "receiverSource", "handlerImportSources", "argumentSources", "predicates", "scopeSources", "saveSources", "relationship");
            identifier(operation.get("operationId"), "csharp-ef-op:"); identifier(operation.get("resourceId"), "csharp-dbset:");
            strings(operation, "handlerRef", "handlerName"); integer(operation.get("handlerLine"), 1);
            if (!Arrays.asList("ToList", "ToListAsync", "First", "FirstAsync", "FirstOrDefault", "FirstOrDefaultAsync", "Single", "SingleAsync", "SingleOrDefault", "SingleOrDefaultAsync", "Any", "AnyAsync", "Count", "CountAsync", "Find", "FindAsync", "Add", "AddAsync", "AddRange", "Update", "UpdateRange", "Remove", "RemoveRange", "ExecuteUpdateAsync", "ExecuteDeleteAsync").contains(operation.get("api"))
                    || !"WORKER_REPORTED_EF_CHAIN_NOT_OBJECT_POLICY_OR_EXECUTION_PROOF".equals(operation.get("relationship"))) invalid();
            references += sources(operation, "handlerSource", "source", "receiverSource") + sourceList(operation.get("handlerImportSources"))
                    + sourceList(operation.get("argumentSources")) + sourceList(operation.get("scopeSources")) + sourceList(operation.get("saveSources"));
            for (Object value : list(operation.get("predicates"), 128)) {
                Map<?, ?> predicate = object(value); keys(predicate, "operator", "source", "arguments");
                if (!"Where".equals(predicate.get("operator")) || list(predicate.get("arguments"), 128).isEmpty()) invalid();
                references += sources(predicate, "source") + sourceList(predicate.get("arguments"));
            }
            if (references > 100000) invalid();
        }
        for (Object item : list(document.get("routes"), 5000)) {
            Map<?, ?> route = object(item);
            keys(route, "routeId", "file", "method", "path", "handlerRef", "handlerName", "handlerLine", "handlerSource", "source", "controllerSource", "mvcImportSource", "prefixSources", "authorizationSources", "resolution");
            identifier(route.get("routeId"), "csharp-route:"); strings(route, "path", "handlerRef", "handlerName"); integer(route.get("handlerLine"), 1);
            if (!text(route.get("file"), 1024) || !Arrays.asList("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS").contains(route.get("method"))
                    || !"WORKER_REPORTED_ATTRIBUTE_ROUTE_NOT_AUTHORIZATION_PIPELINE_PROOF".equals(route.get("resolution"))) invalid();
            references += sources(route, "handlerSource", "source", "controllerSource", "mvcImportSource") + sourceList(route.get("prefixSources")) + sourceList(route.get("authorizationSources"));
            if (references > 100000) invalid();
        }
        for (Object debt : list(document.get("discoveryDebts"), 500)) if (!text(debt, 512)) invalid();
        return new ObjectMapper().convertValue(raw, CsharpAuthorizationFacts.class);
    }

    private static int sources(Map<?, ?> object, String... names) { for (String name : names) source(object.get(name)); return names.length; }
    private static int sourceList(Object raw) { List<?> values = list(raw, 128); for (Object value : values) source(value); return values.size(); }
    private static void source(Object raw) {
        Map<?, ?> source = object(raw);
        keys(source, "file", "sourceSha256", "byteStart", "byteEndExclusive", "line", "column", "endLine", "endColumnExclusive", "nodeKind");
        if (!text(source.get("file"), 1024) || !((String) source.get("file")).endsWith(".cs") || !text(source.get("sourceSha256"), 64)
                || !((String) source.get("sourceSha256")).matches("[0-9a-f]{64}") || !text(source.get("nodeKind"), 64)
                || !((String) source.get("nodeKind")).matches("[A-Za-z][A-Za-z0-9]{0,63}")) invalid();
        integer(source.get("byteStart"), 0);
        for (String name : Arrays.asList("byteEndExclusive", "line", "column", "endLine", "endColumnExclusive")) integer(source.get(name), 1);
        if (((Number) source.get("byteStart")).longValue() >= ((Number) source.get("byteEndExclusive")).longValue()) invalid();
    }
    private static void integer(Object raw, int minimum) { if (!(raw instanceof Integer || raw instanceof Long) || ((Number) raw).longValue() < minimum || ((Number) raw).longValue() > Integer.MAX_VALUE) invalid(); }
    private static void identifier(Object raw, String prefix) { if (!(raw instanceof String) || !((String) raw).matches(prefix + "[0-9a-f]{64}")) invalid(); }
    private static void strings(Map<?, ?> raw, String... names) { for (String name : names) if (!text(raw.get(name), 2048)) invalid(); }
    private static boolean text(Object value, int maximum) { return value instanceof String && !((String) value).trim().isEmpty() && ((String) value).length() <= maximum; }
    private static Map<?, ?> object(Object raw) { if (!(raw instanceof Map)) invalid(); return (Map<?, ?>) raw; }
    private static List<?> list(Object raw, int maximum) { if (!(raw instanceof List) || ((List<?>) raw).size() > maximum) invalid(); return (List<?>) raw; }
    private static void keys(Map<?, ?> raw, String... names) { if (!raw.keySet().equals(new HashSet<String>(Arrays.asList(names)))) invalid(); }
    private static void invalid() { throw new IllegalArgumentException("CSHARP_AUTHZ_FACTS_CONTRACT_INVALID"); }
}
