package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import java.util.*;

@Data
public class PhpAuthorizationFacts {
    public static final String SCHEMA = "php-laravel-eloquent-facts/1";
    public static final String ADAPTER = "php-laravel-eloquent/1";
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
        private String modelFqcn;
        private String table;
        private String connection;
        private BusinessRelationFacts.Source declarationSource;
        private BusinessRelationFacts.Source tableSource;
        private BusinessRelationFacts.Source connectionSource;
        private BusinessRelationFacts.Source modelImportSource;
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
        private BusinessRelationFacts.Source modelImportSource;
        private List<BusinessRelationFacts.Source> argumentSources;
        private List<Predicate> predicates;
        private List<BusinessRelationFacts.Source> scopeSources;
        private BusinessRelationFacts.Source dataSource;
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
        private BusinessRelationFacts.Source source;
        private BusinessRelationFacts.Source handlerSource;
        private BusinessRelationFacts.Source facadeImportSource;
        private List<BusinessRelationFacts.Source> groupSources;
        private List<BusinessRelationFacts.Source> middlewareSources;
        private List<BusinessRelationFacts.Source> bindingSources;
        private String resolution;
    }

    public static PhpAuthorizationFacts decode(Object raw) {
        Map<?, ?> document = object(raw);
        keys(document, "schemaVersion", "adapterVersion", "completeness", "resources", "operations", "routes", "discoveryDebts");
        if (!SCHEMA.equals(document.get("schemaVersion")) || !ADAPTER.equals(document.get("adapterVersion")) || !"PARTIAL".equals(document.get("completeness"))) invalid();
        int references = 0;
        for (Object item : list(document.get("resources"), 4096)) {
            Map<?, ?> resource = object(item); keys(resource, "resourceId", "modelFqcn", "table", "connection", "declarationSource", "tableSource", "connectionSource", "modelImportSource");
            identifier(resource.get("resourceId"), "php-eloquent:"); strings(resource, "modelFqcn");
            if (!text(resource.get("table"), 256)) invalid();
            if (resource.get("connection") != null && !text(resource.get("connection"), 256)) invalid();
            references += sources(resource, "declarationSource", "tableSource", "modelImportSource");
            if (resource.get("connectionSource") != null) references += sources(resource, "connectionSource");
            if ((resource.get("connection") == null) != (resource.get("connectionSource") == null)) invalid();
        }
        for (Object item : list(document.get("operations"), 10000)) {
            Map<?, ?> operation = object(item);
            keys(operation, "operationId", "resourceId", "api", "handlerRef", "handlerName", "handlerLine", "handlerSource", "source", "modelImportSource", "argumentSources", "predicates", "scopeSources", "dataSource", "relationship");
            identifier(operation.get("operationId"), "php-eloquent-op:"); identifier(operation.get("resourceId"), "php-eloquent:");
            strings(operation, "handlerRef", "handlerName"); integer(operation.get("handlerLine"), 1);
            if (!Arrays.asList("get", "first", "firstOrFail", "find", "findOrFail", "count", "update", "delete", "create").contains(operation.get("api"))
                    || !"WORKER_REPORTED_ELOQUENT_CHAIN_NOT_OBJECT_OR_POLICY_PROOF".equals(operation.get("relationship"))) invalid();
            references += sources(operation, "handlerSource", "source", "modelImportSource");
            references += sourceList(operation.get("argumentSources"), 128) + sourceList(operation.get("scopeSources"), 128);
            for (Object predicate : list(operation.get("predicates"), 128)) {
                Map<?, ?> condition = object(predicate); keys(condition, "operator", "source", "arguments");
                if (!Arrays.asList("where", "orWhere", "whereKey").contains(condition.get("operator"))) invalid();
                references += sources(condition, "source") + sourceList(condition.get("arguments"), 3);
                if (((List<?>) condition.get("arguments")).isEmpty()) invalid();
            }
            if (operation.get("dataSource") != null) references += sources(operation, "dataSource");
            if (references > 100000) invalid();
        }
        for (Object item : list(document.get("routes"), 5000)) {
            Map<?, ?> route = object(item);
            keys(route, "routeId", "file", "method", "path", "handlerRef", "handlerName", "handlerLine", "source", "handlerSource", "facadeImportSource", "groupSources", "middlewareSources", "bindingSources", "resolution");
            identifier(route.get("routeId"), "php-route:"); strings(route, "file", "path", "handlerRef", "handlerName"); integer(route.get("handlerLine"), 1);
            if (!text(route.get("file"), 1024)) invalid();
            if (!Arrays.asList("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS").contains(route.get("method"))
                    || !"WORKER_REPORTED_STATIC_REGISTRATION_NOT_MIDDLEWARE_OR_BINDING_EFFECT".equals(route.get("resolution"))) invalid();
            references += sources(route, "source", "handlerSource", "facadeImportSource");
            references += sourceList(route.get("groupSources"), 128) + sourceList(route.get("middlewareSources"), 128) + sourceList(route.get("bindingSources"), 128);
            if (references > 100000) invalid();
        }
        for (Object debt : list(document.get("discoveryDebts"), 500)) if (!text(debt, 512)) invalid();
        return new ObjectMapper().convertValue(raw, PhpAuthorizationFacts.class);
    }

    private static int sources(Map<?, ?> object, String... names) {
        for (String name : names) source(object.get(name)); return names.length;
    }
    private static int sourceList(Object raw, int maximum) {
        List<?> values = list(raw, maximum); for (Object value : values) source(value); return values.size();
    }
    private static void source(Object raw) {
        Map<?, ?> source = object(raw);
        keys(source, "file", "sourceSha256", "byteStart", "byteEndExclusive", "line", "column", "endLine", "endColumnExclusive", "nodeKind");
        strings(source, "file", "sourceSha256", "nodeKind");
        if (!text(source.get("file"), 1024)) invalid();
        if (!((String) source.get("file")).endsWith(".php") || !((String) source.get("sourceSha256")).matches("[0-9a-f]{64}")
                || !((String) source.get("nodeKind")).matches("[A-Za-z][A-Za-z0-9]{0,63}")) invalid();
        integer(source.get("byteStart"), 0);
        for (String name : Arrays.asList("byteEndExclusive", "line", "column", "endLine", "endColumnExclusive")) integer(source.get(name), 1);
        if (((Number) source.get("byteStart")).longValue() >= ((Number) source.get("byteEndExclusive")).longValue()) invalid();
    }
    private static void integer(Object raw, int minimum) {
        if (!(raw instanceof Integer || raw instanceof Long) || ((Number) raw).longValue() < minimum || ((Number) raw).longValue() > Integer.MAX_VALUE) invalid();
    }
    private static void identifier(Object raw, String prefix) { if (!(raw instanceof String) || !((String) raw).matches(prefix + "[0-9a-f]{64}")) invalid(); }
    private static void strings(Map<?, ?> raw, String... names) { for (String name : names) if (!text(raw.get(name), 2048)) invalid(); }
    private static boolean text(Object value, int maximum) { return value instanceof String && !((String) value).trim().isEmpty() && ((String) value).length() <= maximum; }
    private static Map<?, ?> object(Object raw) { if (!(raw instanceof Map)) invalid(); return (Map<?, ?>) raw; }
    private static List<?> list(Object raw, int maximum) { if (!(raw instanceof List) || ((List<?>) raw).size() > maximum) invalid(); return (List<?>) raw; }
    private static void keys(Map<?, ?> raw, String... names) { if (!raw.keySet().equals(new HashSet<String>(Arrays.asList(names)))) invalid(); }
    private static void invalid() { throw new IllegalArgumentException("PHP_AUTHZ_FACTS_CONTRACT_INVALID"); }
}
