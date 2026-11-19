package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.util.ArrayList;
import java.util.List;

@Data
public class BusinessRelationFacts {
    public static final String VERSION = "business-relation-graph/1";
    public static final String VALUE_VERSION = "business-relation-graph/2";
    public static final String CONTROL_VERSION = "business-relation-graph/3";
    public static final String INPUT_VERSION = "business-relation-graph/4";
    private String schemaVersion;
    private String adapterVersion;
    private String completeness;
    private List<Resource> resources = new ArrayList<Resource>();
    private List<Operation> operations = new ArrayList<Operation>();
    private List<String> discoveryDebts = new ArrayList<String>();
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<Value> values;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<KeyBinding> keyBindings;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<Predicate> predicates;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<ControlBinding> controlBindings;

    @Data
    public static class Predicate {
        private String predicateId;
        private String methodRef;
        private String methodName;
        private Integer methodLine;
        private Source source;
        private Source statementSource;
        private String operator;
        private String inputResolution;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private List<PredicateInput> inputs;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private String inputReasonCode;
    }

    @Data
    public static class PredicateInput {
        private String valueId;
        private Source source;
    }

    @Data
    public static class ControlBinding {
        private String bindingId;
        private String operationId;
        private String predicateId;
        private String kind;
        private String requiredOutcome;
        private String resolution;
        private Source source;
    }

    @Data
    public static class Source {
        private String file;
        private String sourceSha256;
        private Integer byteStart;
        private Integer byteEndExclusive;
        private Integer line;
        private Integer column;
        private Integer endLine;
        private Integer endColumnExclusive;
        private String nodeKind;
    }

    @Data
    public static class Resource {
        private String resourceId;
        private String entitySymbol;
        private String table;
        private String schema;
        private String catalog;
        private String connectionResolution;
        private Source source;
        private List<Key> keys = new ArrayList<Key>();
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private String keyResolution;
    }

    @Data
    public static class Key {
        private String field;
        private String declaredType;
        private String kind;
        private Source source;
    }

    @Data
    public static class Operation {
        private String operationId;
        private String resourceId;
        private String repositorySymbol;
        private String kind;
        private String methodName;
        private Integer methodLine;
        private Source source;
        private Source repositorySource;
        private List<String> arguments = new ArrayList<String>();
        private String relationship;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private List<String> argumentValueRefs;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private String argumentBindingResolution;
    }

    @Data
    public static class Value {
        private String valueId;
        private String methodRef;
        private String methodName;
        private Integer methodLine;
        private String lexicalScopeRef;
        private Integer assignmentVersion;
        private String kind;
        private Source source;
        private List<String> inputs;
        private String resolution;
        private String reasonCode;
    }

    @Data
    public static class KeyBinding {
        private String bindingId;
        private String operationId;
        private String resourceId;
        private Integer argumentIndex;
        private String valueId;
        private String role;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private String keyField;
        private String resolution;
        private Source source;
    }
}
