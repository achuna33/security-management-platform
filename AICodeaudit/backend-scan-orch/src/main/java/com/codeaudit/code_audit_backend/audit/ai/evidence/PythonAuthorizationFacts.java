package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.util.List;
import java.util.Map;

@Data
public class PythonAuthorizationFacts {
    public static final String SCHEMA = "python-fastapi-sqlalchemy-facts/1";
    public static final String ADAPTER = "python-fastapi-sqlalchemy/1";
    public static final String SCHEMA_V2 = "python-fastapi-sqlalchemy-facts/2";
    public static final String ADAPTER_V2 = "python-fastapi-sqlalchemy/2";
    public static final String SCHEMA_V3 = "python-fastapi-sqlalchemy-facts/3";
    public static final String ADAPTER_V3 = "python-fastapi-sqlalchemy/3";
    public static final String SCHEMA_V4 = "python-fastapi-sqlalchemy-facts/4";
    public static final String ADAPTER_V4 = "python-fastapi-sqlalchemy/4";
    public static final String SCHEMA_V5 = "python-fastapi-sqlalchemy-facts/5";
    public static final String ADAPTER_V5 = "python-fastapi-sqlalchemy/5";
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
        private String bindingName;
        private String tableName;
        private BusinessRelationFacts.Source declarationSource;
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
        private BusinessRelationFacts.Source querySource;
        private BusinessRelationFacts.Source whereSource;
        private BusinessRelationFacts.Source dataSource;
        private List<BusinessRelationFacts.Source> supportSources;
        private List<Predicate> predicates;
        private List<Integer> predicateRoots;
        private List<ValueUse> valueUses;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private java.util.Map<String, Object> dependencyGraph;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private java.util.Map<String, Object> writeBindings;
        private String relationship;
    }

    @Data
    public static class Predicate {
        private String kind;
        private String operator;
        private BusinessRelationFacts.Source source;
        private BusinessRelationFacts.Source leftSource;
        private BusinessRelationFacts.Source rightSource;
        private List<Integer> children;
    }

    @Data
    public static class ValueUse {
        private BusinessRelationFacts.Source source;
        private BusinessRelationFacts.Source parameterSource;
        private BusinessRelationFacts.Source dependencySource;
        private BusinessRelationFacts.Source providerSource;
        private String resolution;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private ValueOrigin valueOrigin;
    }

    @Data
    public static class ValueOrigin {
        private String schemaVersion;
        private String resolution;
        private String reasonCode;
        private String rootName;
        private List<String> accessPath;
        private String parameterName;
        private List<String> parameterPath;
        private List<ValueBinding> bindings;
        private String relationship;
    }

    @Data
    public static class ValueBinding {
        private String name;
        private String inputName;
        private List<String> inputPath;
        private BusinessRelationFacts.Source source;
        private BusinessRelationFacts.Source targetSource;
        private BusinessRelationFacts.Source valueSource;
    }

    @Data
    public static class Route {
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private Map<String, Object> assemblyBinding;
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
        private BusinessRelationFacts.Source fastapiImportSource;
        private List<BusinessRelationFacts.Source> mountSources;
        private List<BusinessRelationFacts.Source> dependencySources;
        private String resolution;
    }
}
