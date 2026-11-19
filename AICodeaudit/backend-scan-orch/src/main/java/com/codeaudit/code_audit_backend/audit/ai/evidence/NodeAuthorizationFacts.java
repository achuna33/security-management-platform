package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.util.List;

@Data
public class NodeAuthorizationFacts {
    public static final String SCHEMA = "node-express-prisma-facts/1";
    public static final String ADAPTER = "node-express-prisma/1";
    public static final String QUERY_SCHEMA = "node-express-prisma-facts/2";
    public static final String QUERY_ADAPTER = "node-express-prisma/2";
    public static final String VALUE_SCHEMA = "node-express-prisma-facts/3";
    public static final String VALUE_ADAPTER = "node-express-prisma/3";
    public static boolean supports(Object version) { return SCHEMA.equals(version) || QUERY_SCHEMA.equals(version) || VALUE_SCHEMA.equals(version); }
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
        private String clientName;
        private String delegate;
        private BusinessRelationFacts.Source clientSource;
        private BusinessRelationFacts.Source importSource;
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
        private BusinessRelationFacts.Source argumentSource;
        private BusinessRelationFacts.Source whereSource;
        private BusinessRelationFacts.Source dataSource;
        private Boolean awaited;
        private String relationship;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private java.util.Map<String, Object> queryConstraints;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private java.util.Map<String, Object> valueRelations;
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
        private BusinessRelationFacts.Source routerSource;
        private BusinessRelationFacts.Source expressImportSource;
        private List<BusinessRelationFacts.Source> mountSources;
        private List<BusinessRelationFacts.Source> middlewareSources;
        private String resolution;
    }
}
