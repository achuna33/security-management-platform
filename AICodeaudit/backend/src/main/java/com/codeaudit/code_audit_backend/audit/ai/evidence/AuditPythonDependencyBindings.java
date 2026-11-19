package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Predicate;

final class AuditPythonDependencyBindings {
    static final String VERSION = "python-dependency-source-recheck/1";
    static final String SCHEMA = "python-dependency-bindings/1";
    static final String RELATIONSHIP = "WORKER_REPORTED_DEPENDENCY_AND_EXIT_SOURCES_NOT_IDENTITY_POLICY_OR_CONTROL_PROOF";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> REASONS = new HashSet<String>(Arrays.asList("CONFLICTING_DEPENDENCY_DECLARATIONS", "DEPENDENCY_OPTIONS_UNRESOLVED",
            "IMPLICIT_PROVIDER_UNRESOLVED", "EXTERNAL_OR_DYNAMIC_PROVIDER_UNRESOLVED", "DEPENDENCY_DEPTH_LIMIT", "DEPENDENCY_CYCLE_UNRESOLVED",
            "PROVIDER_DECORATOR_EFFECT_UNRESOLVED", "PROVIDER_FLOW_LIMIT", "PROVIDER_CONTROL_SHAPE_UNRESOLVED", "PROVIDER_SOURCE_UNRESOLVED", "DEPENDENCY_GRAPH_LIMIT", "DEPENDENCY_GRAPH_IDENTIFIER_UNRESOLVED"));

    static int wire(Object raw) {
        Map<?, ?> graph = map(raw);
        keys(graph, "schemaVersion", "resolution", "reasonCodes", "roots", "bindings", "relationship");
        if (!SCHEMA.equals(graph.get("schemaVersion")) || !RELATIONSHIP.equals(graph.get("relationship"))) throw new IllegalArgumentException();
        choice(graph, "resolution", "SOURCE_BOUND_DEPENDENCY_CANDIDATES", "PARTIAL", "UNRESOLVED");
        for (Object reason : list(graph.get("reasonCodes"), 32)) if (!REASONS.contains(reason)) throw new IllegalArgumentException();
        for (Object item : list(graph.get("roots"), 64)) {
            Map<?, ?> root = map(item); keys(root, "parameterName", "parameterSource", "bindingRef");
            name(root.get("parameterName")); ref(root.get("bindingRef")); sourceWire(root.get("parameterSource"));
        }
        int exits = 0;
        for (Object item : list(graph.get("bindings"), 64)) {
            Map<?, ?> binding = map(item);
            keys(binding, "bindingRef", "parameterName", "parameterSource", "ownerSource", "declarationKind", "annotationSource", "annotationImportSource", "typeSource", "dependencySource", "dependencyImportSource", "api", "providerExpressionSource", "providerName", "providerSource", "providerImportSources", "options", "dependencyRefs", "providerFlow", "resolution", "reasonCode");
            ref(binding.get("bindingRef")); name(binding.get("parameterName"));
            if (binding.get("providerName") != null) name(binding.get("providerName"));
            choice(binding, "declarationKind", "DEFAULT", "ANNOTATED"); choice(binding, "api", "Depends", "Security");
            choice(binding, "resolution", "LOCAL_PROVIDER_CANDIDATE", "UNRESOLVED"); reason(binding);
            for (String key : Arrays.asList("parameterSource", "ownerSource", "dependencySource", "dependencyImportSource")) sourceWire(binding.get(key));
            for (String key : Arrays.asList("annotationSource", "annotationImportSource", "typeSource", "providerExpressionSource", "providerSource")) if (binding.get(key) != null) sourceWire(binding.get(key));
            for (Object value : list(binding.get("providerImportSources"), 32)) sourceWire(value);
            Set<Object> options = new HashSet<Object>();
            for (Object option : list(binding.get("options"), 8)) {
                Map<?, ?> row = map(option); keys(row, "name", "source"); choice(row, "name", "use_cache", "scope", "scopes");
                if (!options.add(row.get("name"))) throw new IllegalArgumentException(); sourceWire(row.get("source"));
            }
            Set<Object> children = new HashSet<Object>();
            for (Object child : list(binding.get("dependencyRefs"), 64)) { ref(child); if (!children.add(child)) throw new IllegalArgumentException(); }
            Map<?, ?> flow = map(binding.get("providerFlow")); keys(flow, "resolution", "reasonCode", "exits");
            choice(flow, "resolution", "SOURCE_BOUND_RETURN_RAISE_CANDIDATES", "UNRESOLVED"); reason(flow);
            for (Object exit : list(flow.get("exits"), 32)) {
                if (++exits > 128) throw new IllegalArgumentException();
                Map<?, ?> row = map(exit); keys(row, "kind", "source", "valueSource", "guards"); choice(row, "kind", "RETURN", "RAISE");
                sourceWire(row.get("source")); if (row.get("valueSource") != null) sourceWire(row.get("valueSource"));
                for (Object guard : list(row.get("guards"), 8)) {
                    Map<?, ?> branch = map(guard); keys(branch, "source", "testSource", "branch"); choice(branch, "branch", "BODY", "ELSE");
                    sourceWire(branch.get("source")); sourceWire(branch.get("testSource"));
                }
            }
        }
        return sources(graph).size();
    }

    static boolean valid(PythonAuthorizationFacts.Operation operation, Predicate<BusinessRelationFacts.Source> check) {
        Map<String, Object> graph = operation.getDependencyGraph();
        if (graph == null) return true;
        for (BusinessRelationFacts.Source source : sources(graph)) if (!check.test(source) || !same(operation.getSource(), source)) return false;
        List<?> roots = list(graph.get("roots"), 64); List<?> bindings = list(graph.get("bindings"), 64);
        List<?> reasons = list(graph.get("reasonCodes"), 32);
        if ("UNRESOLVED".equals(graph.get("resolution"))) return roots.isEmpty() && bindings.isEmpty() && reasons.size() == 1 && Arrays.asList("DEPENDENCY_GRAPH_LIMIT", "DEPENDENCY_GRAPH_IDENTIFIER_UNRESOLVED").contains(reasons.get(0));
        if ("PARTIAL".equals(graph.get("resolution")) != !reasons.isEmpty() || new HashSet<Object>(reasons).size() != reasons.size()) return false;
        Map<String, Map<?, ?>> nodes = new LinkedHashMap<String, Map<?, ?>>();
        for (Object item : bindings) {
            Map<?, ?> binding = map(item); BusinessRelationFacts.Source parameter = source(binding.get("parameterSource"));
            String expected = "python-dependency:" + SourceEvidenceBundle.sha256((parameter.getFile() + "#" + parameter.getByteStart() + ":" + parameter.getByteEndExclusive()).getBytes(StandardCharsets.UTF_8));
            if (!expected.equals(binding.get("bindingRef")) || nodes.put(expected, binding) != null || !binding(binding, reasons)) return false;
        }
        Set<Object> rootNames = new HashSet<Object>(); Set<String> reached = new HashSet<String>();
        for (Object item : roots) {
            Map<?, ?> root = map(item); Map<?, ?> binding = nodes.get(root.get("bindingRef"));
            if (binding == null || !rootNames.add(root.get("parameterName")) || !Objects.equals(root.get("parameterName"), binding.get("parameterName"))
                    || !Objects.equals(root.get("parameterSource"), binding.get("parameterSource")) || !operation.getHandlerSource().equals(source(binding.get("ownerSource")))) return false;
            if (!traverse((String) root.get("bindingRef"), nodes, reached, new HashSet<String>())) return false;
        }
        if (reached.size() != nodes.size()) return false;
        for (PythonAuthorizationFacts.ValueUse use : operation.getValueUses()) {
            if (use.getValueOrigin() == null || "UNRESOLVED".equals(use.getValueOrigin().getResolution())) continue;
            Map<?, ?> root = root(graph, use.getParameterSource());
            if (root == null) { if ("DEPENDENCY_RESULT".equals(use.getResolution())) return false; continue; }
            Map<?, ?> binding = nodes.get(root.get("bindingRef"));
            if (!Objects.equals(root.get("parameterName"), use.getValueOrigin().getParameterName()) || !"DEPENDENCY_RESULT".equals(use.getResolution())
                    || !Objects.equals(use.getDependencySource(), source(binding.get("dependencySource")))
                    || !Objects.equals(use.getProviderSource(), nullableSource(binding.get("providerSource")))) return false;
        }
        return true;
    }

    private static boolean binding(Map<?, ?> binding, List<?> reasons) {
        BusinessRelationFacts.Source parameter = source(binding.get("parameterSource"));
        BusinessRelationFacts.Source owner = source(binding.get("ownerSource"));
        BusinessRelationFacts.Source dependency = source(binding.get("dependencySource"));
        if (!"arg".equals(parameter.getNodeKind()) || !function(owner) || !nested(owner, parameter) || !nested(owner, dependency) || !"Call".equals(dependency.getNodeKind())
                || !"ImportFrom".equals(source(binding.get("dependencyImportSource")).getNodeKind())) return false;
        BusinessRelationFacts.Source annotation = nullableSource(binding.get("annotationSource"));
        BusinessRelationFacts.Source type = nullableSource(binding.get("typeSource"));
        if (annotation != null && !nested(parameter, annotation) || type != null && (annotation == null || !nested(annotation, type))) return false;
        if ("ANNOTATED".equals(binding.get("declarationKind")) && (annotation == null || !nested(annotation, dependency) || binding.get("annotationImportSource") == null)) return false;
        if (binding.get("annotationImportSource") != null && !"ImportFrom".equals(source(binding.get("annotationImportSource")).getNodeKind())) return false;
        for (Object value : list(binding.get("providerImportSources"), 32)) if (!"ImportFrom".equals(source(value).getNodeKind())) return false;
        BusinessRelationFacts.Source provider = nullableSource(binding.get("providerSource"));
        BusinessRelationFacts.Source expression = nullableSource(binding.get("providerExpressionSource"));
        if (expression != null && !nested(dependency, expression) || provider != null && (!function(provider) || expression == null || !"Name".equals(expression.getNodeKind()) || binding.get("providerName") == null)
                || provider == null && binding.get("providerName") != null) return false;
        if ("LOCAL_PROVIDER_CANDIDATE".equals(binding.get("resolution")) ? binding.get("reasonCode") != null || provider == null : binding.get("reasonCode") == null || !reasons.contains(binding.get("reasonCode"))) return false;
        for (Object item : list(binding.get("options"), 8)) {
            Map<?, ?> option = map(item);
            if (!nested(dependency, source(option.get("source"))) || "Security".equals(binding.get("api")) && "scope".equals(option.get("name"))
                    || "Depends".equals(binding.get("api")) && "scopes".equals(option.get("name"))) return false;
        }
        Map<?, ?> flow = map(binding.get("providerFlow"));
        if ("UNRESOLVED".equals(flow.get("resolution"))) return flow.get("reasonCode") != null && reasons.contains(flow.get("reasonCode")) && list(flow.get("exits"), 32).isEmpty();
        if (provider == null || flow.get("reasonCode") != null) return false;
        Set<BusinessRelationFacts.Source> seen = new HashSet<BusinessRelationFacts.Source>();
        for (Object item : list(flow.get("exits"), 32)) {
            Map<?, ?> exit = map(item); BusinessRelationFacts.Source range = source(exit.get("source"));
            if (!seen.add(range) || !("RETURN".equals(exit.get("kind")) ? "Return" : "Raise").equals(range.getNodeKind()) || !nested(provider, range)
                    || exit.get("valueSource") != null && !nested(range, source(exit.get("valueSource")))) return false;
            BusinessRelationFacts.Source outer = provider;
            for (Object branch : list(exit.get("guards"), 8)) {
                Map<?, ?> guard = map(branch); BusinessRelationFacts.Source conditional = source(guard.get("source"));
                if (!"If".equals(conditional.getNodeKind()) || !nested(outer, conditional) || outer.equals(conditional)
                        || !nested(conditional, source(guard.get("testSource"))) || !nested(conditional, range)) return false;
                outer = conditional;
            }
        }
        return true;
    }

    private static boolean traverse(String ref, Map<String, Map<?, ?>> nodes, Set<String> reached, Set<String> active) {
        if (active.contains(ref)) return false;
        if (reached.contains(ref)) return true;
        Map<?, ?> binding = nodes.get(ref); if (binding == null) return false;
        active.add(ref);
        for (Object child : list(binding.get("dependencyRefs"), 64)) {
            Map<?, ?> nested = nodes.get(child);
            if (nested == null || binding.get("providerSource") == null || !Objects.equals(binding.get("providerSource"), nested.get("ownerSource"))
                    || !traverse((String) child, nodes, reached, active)) return false;
        }
        active.remove(ref); reached.add(ref); return true;
    }

    static Map<String, Object> recheck(PythonAuthorizationFacts.Operation operation) {
        Map<String, Object> result = new LinkedHashMap<String, Object>(); result.put("schemaVersion", VERSION);
        result.put("resolution", "SOURCE_REFERENCES_AND_QUERY_PARAMETER_JOINS_RECHECKED_DEPENDENCY_EXECUTION_WORKER_REPORTED");
        result.put("relationship", "NOT_INDEPENDENT_PYTHON_CONTROL_IDENTITY_POLICY_OR_EXECUTION_PROOF");
        result.put("graphDigest", AuditRunContext.digest(operation.getDependencyGraph()));
        List<Map<String, Object>> joins = new ArrayList<Map<String, Object>>();
        for (int index = 0; index < operation.getValueUses().size(); index++) {
            PythonAuthorizationFacts.ValueUse use = operation.getValueUses().get(index);
            Map<?, ?> root = root(operation.getDependencyGraph(), use.getParameterSource());
            if (root != null) { Map<String, Object> join = new LinkedHashMap<String, Object>(); join.put("valueUseIndex", index); join.put("bindingRef", root.get("bindingRef")); joins.add(join); }
        }
        result.put("valueUseBindings", joins); return result;
    }

    private static Map<?, ?> root(Map<String, Object> graph, BusinessRelationFacts.Source parameter) {
        if (parameter != null) for (Object item : list(graph.get("roots"), 64)) {
            Map<?, ?> root = map(item); if (parameter.equals(source(root.get("parameterSource")))) return root;
        }
        return null;
    }

    static List<BusinessRelationFacts.Source> sources(Object raw) {
        List<BusinessRelationFacts.Source> result = new ArrayList<BusinessRelationFacts.Source>(); collect(raw, result); return result;
    }
    private static void collect(Object value, List<BusinessRelationFacts.Source> result) {
        if (value instanceof Map) {
            Map<?, ?> row = (Map<?, ?>) value;
            if (row.containsKey("sourceSha256")) result.add(source(row)); else for (Object item : row.values()) collect(item, result);
        } else if (value instanceof List) for (Object item : (List<?>) value) collect(item, result);
    }
    private static BusinessRelationFacts.Source nullableSource(Object value) { return value == null ? null : source(value); }
    private static BusinessRelationFacts.Source source(Object value) { return MAPPER.convertValue(value, BusinessRelationFacts.Source.class); }
    private static boolean function(BusinessRelationFacts.Source source) { return Arrays.asList("FunctionDef", "AsyncFunctionDef").contains(source.getNodeKind()); }
    private static boolean same(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) { return Objects.equals(outer.getFile(), inner.getFile()) && Objects.equals(outer.getSourceSha256(), inner.getSourceSha256()); }
    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) { return same(outer, inner) && outer.getByteStart() <= inner.getByteStart() && outer.getByteEndExclusive() >= inner.getByteEndExclusive(); }
    private static Map<?, ?> map(Object value) { if (!(value instanceof Map)) throw new IllegalArgumentException(); return (Map<?, ?>) value; }
    private static List<?> list(Object value, int limit) { if (!(value instanceof List) || ((List<?>) value).size() > limit) throw new IllegalArgumentException(); return (List<?>) value; }
    private static void keys(Map<?, ?> value, String... keys) { if (!value.keySet().equals(new HashSet<String>(Arrays.asList(keys)))) throw new IllegalArgumentException(); }
    private static void choice(Map<?, ?> value, String key, String... options) { if (!Arrays.asList(options).contains(value.get(key))) throw new IllegalArgumentException(); }
    private static void name(Object value) { if (!(value instanceof String) || !AuditPythonValueOrigins.identifier((String) value)) throw new IllegalArgumentException(); }
    private static void ref(Object value) { if (!(value instanceof String) || !((String) value).matches("python-dependency:[0-9a-f]{64}")) throw new IllegalArgumentException(); }
    private static void reason(Map<?, ?> value) { if (value.get("reasonCode") != null && !REASONS.contains(value.get("reasonCode"))) throw new IllegalArgumentException(); }
    private static void sourceWire(Object value) { AuditPythonAuthorizationPlanner.sourceWire(value); }
}
