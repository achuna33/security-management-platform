package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;

final class AuditValueRelations {
    static final String WIRE_VERSION = "audit-value-relations/1";
    static final String VERSION = "node-value-source-recheck/2";
    private static final String REPORTED = "WORKER_REPORTED_LEXICAL_CANDIDATES_NOT_RUNTIME_PROOF";
    private static final Set<String> KINDS = set("PARAMETER", "DECLARATION", "ASSIGNMENT", "READ", "EXPRESSION");
    private static final Map<String, Set<String>> RESOLUTIONS = new HashMap<String, Set<String>>();
    static {
        RESOLUTIONS.put("PARAMETER", set("SOURCE_PARAMETER_BINDING_ONLY"));
        RESOLUTIONS.put("DECLARATION", set("SOURCE_UNINITIALIZED_DECLARATION", "WORKER_REPORTED_INITIALIZER"));
        RESOLUTIONS.put("ASSIGNMENT", set("WORKER_REPORTED_ASSIGNMENT", "UNRESOLVED_COMPOUND_WRITE"));
        RESOLUTIONS.put("READ", set("WORKER_REPORTED_SINGLE_DEFINITION", "WORKER_REPORTED_CANDIDATE_DEFINITIONS", "UNRESOLVED_BINDING_OR_INITIALIZATION"));
        RESOLUTIONS.put("EXPRESSION", set("UNRESOLVED_EXPRESSION_EFFECT", "SOURCE_EXPRESSION_NOT_RUNTIME_VALUE"));
    }

    static int wire(Object raw, Object handler, Object operation, Object argument, Map<String, Object> query, Consumer<Object> sourceWire) {
        Map<?, ?> graph = object(raw);
        keys(graph, "schemaVersion", "handlerSource", "operationSource", "argumentSource", "resolution", "nodes", "queryBindings", "reasonCode", "policyAndPrincipalTrust", "heapAndRuntimeValues", "controlAndReachability");
        require(WIRE_VERSION.equals(graph.get("schemaVersion")) && Objects.equals(handler, graph.get("handlerSource"))
                && Objects.equals(operation, graph.get("operationSource")) && Objects.equals(argument, graph.get("argumentSource")));
        for (String key : Arrays.asList("handlerSource", "operationSource", "argumentSource")) sourceWire.accept(graph.get(key));
        for (String key : Arrays.asList("policyAndPrincipalTrust", "heapAndRuntimeValues", "controlAndReachability")) require("UNRESOLVED".equals(graph.get(key)));
        List<?> nodes = list(graph.get("nodes"), 256), bindings = list(graph.get("queryBindings"), 256);
        if ("UNRESOLVED".equals(graph.get("resolution"))) {
            require(nodes.isEmpty() && bindings.isEmpty() && text(graph.get("reasonCode"), 128)); return 0;
        }
        require(REPORTED.equals(graph.get("resolution")) && graph.get("reasonCode") == null && !"UNRESOLVED".equals(query.get("resolution")));
        Map<String, Map<?, ?>> indexed = new LinkedHashMap<String, Map<?, ?>>(); int edges = 0;
        for (Object item : nodes) {
            Map<?, ?> node = object(item); keys(node, "nodeId", "kind", "source", "symbolRef", "name", "declarationSource", "inputRefs", "path", "resolution");
            require(("v" + indexed.size()).equals(node.get("nodeId")) && KINDS.contains(node.get("kind")) && RESOLUTIONS.get(node.get("kind")).contains(node.get("resolution")));
            sourceWire.accept(node.get("source"));
            String kind = (String) node.get("kind"); List<?> inputs = list(node.get("inputRefs"), 256), path = list(node.get("path"), 8);
            edges += inputs.size(); require(edges <= 512 && new HashSet<Object>(inputs).size() == inputs.size());
            for (Object reference : inputs) require(reference instanceof String && indexed.containsKey(reference));
            if ("EXPRESSION".equals(kind)) require(node.get("symbolRef") == null && node.get("name") == null && node.get("declarationSource") == null && inputs.isEmpty() && path.isEmpty());
            else {
                if (node.get("symbolRef") == null) require("READ".equals(kind) && node.get("name") == null && node.get("declarationSource") == null && inputs.isEmpty());
                else {
                    require(identifier(node.get("name"))); sourceWire.accept(node.get("declarationSource"));
                    Map<?, ?> declaration = object(node.get("declarationSource"));
                    require(("s" + declaration.get("byteStart")).equals(node.get("symbolRef")) && "Identifier".equals(declaration.get("nodeKind")));
                }
                if ("READ".equals(kind)) {
                    require(!path.isEmpty()); for (Object part : path) require(identifier(part));
                    if (node.get("name") != null) require(node.get("name").equals(path.get(0)));
                    require((inputs.isEmpty() ? "UNRESOLVED_BINDING_OR_INITIALIZATION" : inputs.size() == 1 ? "WORKER_REPORTED_SINGLE_DEFINITION" : "WORKER_REPORTED_CANDIDATE_DEFINITIONS").equals(node.get("resolution")));
                    for (Object reference : inputs) {
                        Map<?, ?> definition = indexed.get(reference);
                        require(set("PARAMETER", "DECLARATION", "ASSIGNMENT").contains(definition.get("kind")) && Objects.equals(node.get("symbolRef"), definition.get("symbolRef"))
                                && Objects.equals(node.get("declarationSource"), definition.get("declarationSource")));
                    }
                } else {
                    require(path.isEmpty());
                    boolean initialized = set("WORKER_REPORTED_INITIALIZER", "WORKER_REPORTED_ASSIGNMENT").contains(node.get("resolution"));
                    require(inputs.size() == (initialized ? 1 : 0));
                }
            }
            indexed.put((String) node.get("nodeId"), node);
        }
        List<Map<?, ?>> leaves = new ArrayList<Map<?, ?>>();
        for (Object item : list(query.get("nodes"), 256)) if ("SOURCE_PROPERTY_PATH_NOT_VALUE_OR_TRUST_PROOF".equals(object(item).get("valueForm"))) leaves.add(object(item));
        require(bindings.size() == leaves.size());
        for (int index = 0; index < bindings.size(); index++) {
            Map<?, ?> binding = object(bindings.get(index)), leaf = leaves.get(index); keys(binding, "queryNodeRef", "readRef", "resolution");
            require(leaf.get("nodeId").equals(binding.get("queryNodeRef")));
            Object reference = binding.get("readRef");
            if (reference == null) require("UNRESOLVED_QUERY_READ".equals(binding.get("resolution")));
            else {
                Map<?, ?> read = indexed.get(reference);
                require(read != null && "READ".equals(read.get("kind")) && "SOURCE_QUERY_READ_CANDIDATE".equals(binding.get("resolution"))
                        && leaf.get("source").equals(read.get("source")) && leaf.get("path").equals(read.get("path")));
            }
        }
        return nodes.size();
    }

    static Map<String, Object> recheck(Map<String, Object> graph, Predicate<BusinessRelationFacts.Source> validSource,
            Function<BusinessRelationFacts.Source, String> text, int[] remainingBytes) {
        return recheck(graph, validSource, text, remainingBytes, new int[]{0});
    }

    static Map<String, Object> recheck(Map<String, Object> graph, Predicate<BusinessRelationFacts.Source> validSource,
            Function<BusinessRelationFacts.Source, String> text, int[] remainingBytes, int[] remainingLexicalBytes) {
        BusinessRelationFacts.Source handler = source(graph.get("handlerSource"));
        Set<BusinessRelationFacts.Source> locations = new LinkedHashSet<BusinessRelationFacts.Source>(sources(graph));
        for (BusinessRelationFacts.Source location : locations) {
            require(validSource.test(location) && nested(handler, location));
            int bytes = location.getByteEndExclusive() - location.getByteStart(); require(bytes <= remainingBytes[0]); remainingBytes[0] -= bytes;
        }
        require("CallExpression".equals(source(graph.get("operationSource")).getNodeKind())
                && "ObjectLiteralExpression".equals(source(graph.get("argumentSource")).getNodeKind())
                && nested(source(graph.get("operationSource")), source(graph.get("argumentSource"))));
        for (Object item : list(graph.get("nodes"), 256)) {
            Map<?, ?> node = object(item); BusinessRelationFacts.Source location = source(node.get("source")); String kind = (String) node.get("kind");
            if (node.get("declarationSource") != null) require(node.get("name").equals(text.apply(source(node.get("declarationSource")))));
            if ("READ".equals(kind)) {
                require(set("Identifier", "PropertyAccessExpression").contains(location.getNodeKind()));
                int expressionBytes = location.getByteEndExclusive() - location.getByteStart();
                require(expressionBytes <= remainingBytes[0]); remainingBytes[0] -= expressionBytes;
                List<String> path = AuditNodeLexicalRecheck.sourcePath(text.apply(location)); require(path != null && path.equals(node.get("path")));
            } else if ("PARAMETER".equals(kind) || "DECLARATION".equals(kind)) {
                require(("PARAMETER".equals(kind) ? "Parameter" : "VariableDeclaration").equals(location.getNodeKind())
                        && nested(location, source(node.get("declarationSource"))));
            } else if ("ASSIGNMENT".equals(kind)) require(set("BinaryExpression", "PrefixUnaryExpression", "PostfixUnaryExpression").contains(location.getNodeKind()));
        }
        Map<String, Object> lexical = AuditNodeLexicalRecheck.check(graph, text.apply(handler), remainingLexicalBytes);
        boolean independentlyChecked = AuditNodeLexicalRecheck.VERIFIED.equals(lexical.get("resolution"));
        Map<String, Object> result = new TreeMap<String, Object>(); result.put("schemaVersion", VERSION); result.put("graphDigest", AuditRunContext.digest(graph));
        result.put("resolution", "UNRESOLVED".equals(graph.get("resolution")) ? "UNRESOLVED" : independentlyChecked ? "FINITE_LEXICAL_BINDINGS_AND_SOURCE_REFERENCES_RECHECKED" : "SOURCE_RANGES_AND_REFERENCES_RECHECKED_BINDINGS_WORKER_REPORTED");
        result.put("reasonCode", graph.get("reasonCode")); result.put("policyAndPrincipalTrust", "UNRESOLVED"); result.put("heapAndRuntimeValues", "UNRESOLVED");
        result.put("controlAndReachability", "UNRESOLVED"); result.put("independentLexicalSemantics", lexical.get("resolution")); result.put("lexicalRecheck", lexical); return result;
    }

    static List<BusinessRelationFacts.Source> sources(Map<String, Object> graph) {
        List<BusinessRelationFacts.Source> result = new ArrayList<BusinessRelationFacts.Source>();
        for (String key : Arrays.asList("handlerSource", "operationSource", "argumentSource")) result.add(source(graph.get(key)));
        for (Object item : list(graph.get("nodes"), 256)) {
            Map<?, ?> node = object(item); result.add(source(node.get("source"))); if (node.get("declarationSource") != null) result.add(source(node.get("declarationSource")));
        }
        return result;
    }
    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) {
        return Objects.equals(outer.getFile(), inner.getFile()) && Objects.equals(outer.getSourceSha256(), inner.getSourceSha256())
                && outer.getByteStart() <= inner.getByteStart() && outer.getByteEndExclusive() >= inner.getByteEndExclusive();
    }
    private static BusinessRelationFacts.Source source(Object value) { return new ObjectMapper().convertValue(value, BusinessRelationFacts.Source.class); }
    private static Set<String> set(String... values) { return new HashSet<String>(Arrays.asList(values)); }
    private static boolean identifier(Object value) { return value instanceof String && ((String) value).matches("[A-Za-z_$][A-Za-z0-9_$]{0,127}"); }
    private static boolean text(Object value, int limit) { return value instanceof String && !((String) value).trim().isEmpty() && ((String) value).length() <= limit; }
    private static Map<?, ?> object(Object value) { require(value instanceof Map); return (Map<?, ?>) value; }
    private static List<?> list(Object value, int maximum) { require(value instanceof List && ((List<?>) value).size() <= maximum); return (List<?>) value; }
    private static void keys(Map<?, ?> value, String... names) { require(value.keySet().equals(set(names))); }
    private static void require(boolean condition) { if (!condition) throw new IllegalArgumentException("NODE_VALUE_RELATION_INVALID"); }
}
