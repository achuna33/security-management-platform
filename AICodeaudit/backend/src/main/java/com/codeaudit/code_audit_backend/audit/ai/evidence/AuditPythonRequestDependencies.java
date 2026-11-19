package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;

final class AuditPythonRequestDependencies {
    static final String VERSION = "python-observed-request-dependencies/1";
    static final String DECLARATION_VERSION = "python-observed-request-dependencies/2";
    static final String BOUNDARY = "CONDITIONAL_DEFAULT_DEPENDENCY_SELECTION_NOT_ROUTE_REGISTRATION_RUNTIME_IDENTITY_SUBJECT_OR_POLICY_PROOF";
    static final String DECLARATION_BOUNDARY = "CONDITIONAL_DEFAULT_AND_EAGER_ANNOTATED_SELECTION_NOT_COMPLETE_REGISTRATION_RUNTIME_IDENTITY_SUBJECT_OR_POLICY_PROOF";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    static Map<String, Object> project(Map<String, Object> initialization, Map<String, Object> control, PythonAuthorizationFacts.Route route) {
        return project(initialization, control, route, null, false);
    }

    static Map<String, Object> project(Map<String, Object> initialization, Map<String, Object> control, PythonAuthorizationFacts.Route route, Map<String, Object> declarations) {
        return project(initialization, control, route, declarations, true);
    }

    private static Map<String, Object> project(Map<String, Object> initialization, Map<String, Object> control, PythonAuthorizationFacts.Route route, Map<String, Object> declarations, boolean enriched) {
        try {
            if (initialization == null || control == null || route == null
                    || !AuditPythonInitialization.VERSION.equals(initialization.get("version")) || !"PARTIAL".equals(initialization.get("status"))
                    || !AuditPythonInitializationControlState.VERSION.equals(control.get("version")) || !"PARTIAL".equals(control.get("status"))
                    || !AuditRunContext.digest(initialization).equals(control.get("initializationDigest"))
                    || !AuditRunContext.digest(route).equals(control.get("routeBindingDigest"))) return failure("REQUEST_INITIALIZATION_OR_CONTROL_BINDING_UNAVAILABLE", enriched);
            Map<String, Map<String, Object>> declarationRoots = new HashMap<String, Map<String, Object>>();
            if (enriched) {
                if (declarations == null || !AuditPythonDependencyDeclarations.VERSION.equals(declarations.get("version")) || !"PARTIAL".equals(declarations.get("status"))
                        || !AuditRunContext.digest(initialization).equals(declarations.get("initializationDigest"))) return failure("REQUEST_DECLARATION_BINDING_UNAVAILABLE", true);
                for (Object value : list(declarations.get("scenarios"), 32)) {
                    Map<String, Object> root = map(value);
                    if (!"IMPORT_MODULE_HYPOTHESIS".equals(root.get("rootMode")) || declarationRoots.put(text(root.get("rootFile")), root) != null) throw new IllegalArgumentException();
                }
            }
            Map<String, Map<String, Object>> states = new HashMap<String, Map<String, Object>>();
            for (Object value : list(control.get("scenarios"), 32)) {
                Map<String, Object> state = map(value);
                if (states.put(text(state.get("rootFile")), state) != null) throw new IllegalArgumentException();
            }
            List<Object> scenarios = new ArrayList<Object>();
            Set<String> roots = new HashSet<String>();
            int totalEvents = 0;
            for (Object value : list(initialization.get("scenarios"), 32)) {
                Map<String, Object> scenario = map(value);
                String root = text(scenario.get("rootFile"));
                if (!roots.add(root) || !"IMPORT_MODULE_HYPOTHESIS".equals(scenario.get("rootMode"))) throw new IllegalArgumentException();
                totalEvents += list(scenario.get("events"), 512).size();
                if (totalEvents > 4096 || !states.containsKey(root)) throw new IllegalArgumentException();
                if (enriched && !declarationRoots.containsKey(root)) throw new IllegalArgumentException();
                scenarios.add(new Projection(root, scenario, states.get(root), route, declarationRoots.get(root)).project());
            }
            if (!roots.equals(states.keySet())) throw new IllegalArgumentException();
            if (enriched && !roots.equals(declarationRoots.keySet())) throw new IllegalArgumentException();
            Map<String, Object> result = row("version", enriched ? DECLARATION_VERSION : VERSION, "boundary", enriched ? DECLARATION_BOUNDARY : BOUNDARY, "status", "PARTIAL",
                    "initializationDigest", AuditRunContext.digest(initialization), "controlStateDigest", AuditRunContext.digest(control),
                    "routeBindingDigest", AuditRunContext.digest(route), "scenarios", scenarios,
                    "eventReferenceContract", "Resolve same-input pythonInitializationRecheck (including flow.sourceFactTable) with matching initializationDigest; rootFile and sequence select the full event and source.",
                    "declarationCoverage", "OBSERVED_DEFAULT_CALLS_ONLY_NOT_COMPLETE_DEPENDENCY_OR_SIGNATURE_GRAPH",
                    "reasonCodes", Arrays.asList("REQUEST_EFFECTIVE_STARTUP_REGISTRATION_AND_RUNTIME_FUNCTION_EQUALITY_UNRESOLVED",
                            "REQUEST_ANNOTATED_DECORATOR_CONSTRUCTOR_AND_DYNAMIC_DEPENDENCIES_UNRESOLVED",
                            "REQUEST_STANDARD_FASTAPI_LOOKUP_AND_NORMAL_RETURN_ASSUMPTIONS_NOT_VERIFIED_RUNTIME",
                            "REQUEST_PROVIDER_RETURN_EXIT_CACHE_AND_TRUSTED_SUBJECT_POLICY_UNRESOLVED"));
            if (enriched) {
                result.put("declarationDigest", AuditRunContext.digest(declarations));
                result.put("annotationEvaluationHypothesis", declarations.get("annotationEvaluationHypothesis"));
                result.put("declarationCoverage", "OBSERVED_DEFAULTS_AND_EAGER_ANNOTATED_HYPOTHESIS_NOT_COMPLETE_REGISTRATION_OR_DEFERRED_SIGNATURE_GRAPH");
                List<String> reasons = new ArrayList<String>((List<String>) result.get("reasonCodes"));
                reasons.add("REQUEST_ANNOTATION_EAGER_HYPOTHESIS_ONLY_DEFERRED_RESOLUTION_AND_TARGET_RUNTIME_UNRESOLVED");
                result.put("reasonCodes", reasons);
                result.put("declarationReferenceContract", "dependencyReference resolves initialization:<sequence> in the same root of pythonInitializationRecheck, or annotation:<definition>:<parameter>:<metadata> in same-root pythonDependencyDeclarationRecheck; neither reference proves runtime evaluation.");
            }
            if (MAPPER.writeValueAsBytes(result).length > 65536) return failure("REQUEST_PRESENTATION_BYTES_LIMIT", enriched);
            return MAPPER.convertValue(result, Map.class);
        } catch (java.io.IOException | IllegalArgumentException invalid) {
            return failure("REQUEST_INPUT_INVALID_OR_LIMIT", enriched);
        }
    }

    private static final class Projection {
        final String root;
        final Map<String, Object> scenario;
        final Map<String, Object> state;
        final PythonAuthorizationFacts.Route route;
        final Map<String, Object> declarations;
        final Map<Integer, String> declarationReferences = new HashMap<Integer, String>();
        final Map<String, Map<String, Object>> definitions = new LinkedHashMap<String, Map<String, Object>>();
        final Map<String, List<Map<String, Object>>> defaults = new LinkedHashMap<String, List<Map<String, Object>>>();
        final List<Map<String, Object>> events = new ArrayList<Map<String, Object>>();
        final Set<String> reasons = new TreeSet<String>();
        int work;

        Projection(String root, Map<String, Object> scenario, Map<String, Object> state, PythonAuthorizationFacts.Route route, Map<String, Object> declarations) {
            this.root = root; this.scenario = scenario; this.state = state; this.route = route; this.declarations = declarations;
        }

        Map<String, Object> project() {
            if (!Objects.equals(scenario.get("prefixOnly"), state.get("prefixOnly")) || !(scenario.get("prefixOnly") instanceof Boolean)) throw new IllegalArgumentException();
            for (Object raw : list(scenario.get("events"), 512)) {
                Map<String, Object> event = map(raw);
                if (number(event.get("sequence")) != events.size()) throw new IllegalArgumentException();
                events.add(event);
                if ("FUNCTION_DEFINITION".equals(event.get("kind"))) {
                    Map<String, Object> source = map(event.get("source"));
                    Map<String, Object> candidate = row("file", source.get("file"), "byteStart", source.get("byteStart"),
                            "byteEndExclusive", source.get("byteEndExclusive"), "activationId", event.get("activationId"));
                    if (definitions.size() >= 128 || definitions.put(reference(candidate), event) != null) throw new IllegalArgumentException();
                } else if ("CALL_CANDIDATE".equals(event.get("kind")) && dependencyApi(map(event.get("callee")))) {
                    Map<String, Object> owner = null;
                    for (Map<String, Object> definition : definitions.values()) {
                        if (Objects.equals(definition.get("activationId"), event.get("activationId")) && nested(definition.get("source"), event.get("source"))) {
                            if (owner != null) throw new IllegalArgumentException();
                            owner = definition;
                        }
                    }
                    if (owner != null) defaults.computeIfAbsent(String.valueOf(owner.get("sequence")), ignored -> new ArrayList<Map<String, Object>>()).add(event);
                }
            }
            if (declarations != null) addAnnotatedDeclarations();
            List<Map<String, Object>> handlers = new ArrayList<Map<String, Object>>();
            for (Map<String, Object> definition : definitions.values()) if (sameSource(definition.get("source"), route.getHandlerSource())) handlers.add(definition);
            Map<String, Map<String, Object>> applications = new LinkedHashMap<String, Map<String, Object>>();
            for (Object raw : list(state.get("candidateInstances"), 128)) {
                Map<String, Object> application = map(raw);
                if ("FastAPI".equals(application.get("constructor"))) applications.put(text(application.get("candidateId")), application);
            }
            Set<String> bound = new TreeSet<String>();
            for (Object raw : list(state.get("routeApplicationCandidateIds"), 128)) {
                String id = text(raw);
                if (!applications.containsKey(id)) throw new IllegalArgumentException();
                bound.add(id);
            }
            for (Map<String, Object> event : events) if ("BINDING_WRITE".equals(event.get("kind")) && sameSource(event.get("source"), route.getRouterSource())) {
                Map<String, Object> value = map(event.get("value"));
                if ("CALL_RESULT_CANDIDATE".equals(value.get("kind"))) for (Map<String, Object> application : applications.values()) {
                    int constructorSequence = number(application.get("constructorSequence"));
                    if (constructorSequence >= events.size()) throw new IllegalArgumentException();
                    Map<String, Object> constructor = events.get(constructorSequence);
                    Map<String, Object> source = map(constructor.get("source"));
                    if (Objects.equals(reference(value), reference(row("file", source.get("file"), "byteStart", source.get("byteStart"), "activationId", constructor.get("activationId"))))) bound.add(text(application.get("candidateId")));
                }
            }
            List<Object> graphs = new ArrayList<Object>();
            for (String id : bound) {
                List<Object> edges = new ArrayList<Object>();
                for (Map<String, Object> handler : handlers) for (Map<String, Object> dependency : defaults.getOrDefault(String.valueOf(handler.get("sequence")), Collections.<Map<String, Object>>emptyList())) {
                    traverse(dependency, applications.get(id), null, new HashSet<Integer>(), 0, edges);
                }
                graphs.add(row("applicationCandidateId", id, "handlerDefinitionSequences", sequences(handlers), "dependencies", edges,
                        "declarationCompleteness", "NO_OBSERVED_CHILD_IS_NOT_COMPLETE_LEAF_PROOF"));
            }
            if (bound.isEmpty()) reasons.add("REQUEST_APPLICATION_BINDING_UNRESOLVED");
            if (handlers.isEmpty()) reasons.add("REQUEST_HANDLER_DEFINITION_NOT_OBSERVED_IN_ROOT");
            return row("rootFile", root, "rootMode", "IMPORT_MODULE_HYPOTHESIS", "prefixOnly", scenario.get("prefixOnly"),
                    "applicationGraphs", graphs, "reasonCodes", new ArrayList<String>(reasons));
        }

        void addAnnotatedDeclarations() {
            int syntheticSequence = events.size();
            Set<String> seen = new HashSet<String>();
            for (Object raw : list(declarations.get("functions"), 128)) {
                Map<String, Object> function = map(raw);
                int sequence = number(function.get("functionDefinitionSequence"));
                if (sequence >= events.size() || !"FUNCTION_DEFINITION".equals(events.get(sequence).get("kind")) || !sameSource(events.get(sequence).get("source"), function.get("source"))) throw new IllegalArgumentException();
                List<Map<String, Object>> dependencies = defaults.computeIfAbsent(String.valueOf(sequence), ignored -> new ArrayList<Map<String, Object>>());
                for (Object parameter : list(function.get("parameters"), 128)) for (Object value : list(map(parameter).get("dependencies"), 128)) {
                    Map<String, Object> annotation = map(value);
                    String id = text(annotation.get("declarationId"));
                    if (!seen.add(id) || syntheticSequence >= events.size() + 256 || number(annotation.get("functionDefinitionSequence")) != sequence) throw new IllegalArgumentException();
                    if (annotation.containsKey("conflictingDefaultSource")) dependencies.removeIf(dependency -> nested(annotation.get("conflictingDefaultSource"), dependency.get("source")));
                    Map<String, Object> dependency = row("sequence", syntheticSequence, "annotationResolution", annotation.get("resolution"),
                            "source", annotation.get("source"), "arguments", annotation.getOrDefault("arguments", Collections.emptyList()),
                            "keywords", annotation.getOrDefault("keywords", Collections.emptyMap()));
                    declarationReferences.put(syntheticSequence++, id);
                    dependencies.add(dependency);
                }
            }
        }

        void traverse(Map<String, Object> dependency, Map<String, Object> application, Integer parent, Set<Integer> active, int depth, List<Object> edges) {
            if (++work > 512 || edges.size() >= 64) throw new IllegalArgumentException();
            int sequence = number(dependency.get("sequence"));
            Map<String, Object> edge = row("dependencySequence", sequence, "parentDependencySequence", parent,
                    "originalDefinitionSequence", null, "selectedDefinitionSequence", null, "overrideWriteSequence", null,
                    "resolution", "REQUEST_ORIGINAL_PROVIDER_UNRESOLVED");
            edges.add(edge);
            if (declarations != null) {
                edge.put("dependencyReference", declarationReferences.getOrDefault(sequence, "initialization:" + sequence));
                edge.put("parentDependencyReference", parent == null ? null : declarationReferences.getOrDefault(parent, "initialization:" + parent));
                if (declarationReferences.containsKey(sequence)) edge.put("dependencySequence", null);
                if (parent != null && declarationReferences.containsKey(parent)) edge.put("parentDependencySequence", null);
            }
            if (depth >= 8 || !active.add(sequence)) { edge.put("resolution", "REQUEST_DEPENDENCY_CYCLE_OR_DEPTH_LIMIT"); return; }
            try {
                if (dependency.containsKey("annotationResolution") && !"EAGER_ANNOTATED_STANDARD_API_HYPOTHESIS".equals(dependency.get("annotationResolution"))) {
                    edge.put("resolution", "REQUEST_" + dependency.get("annotationResolution")); return;
                }
                List<?> arguments = list(dependency.get("arguments"), 128);
                Map<String, Object> keywords = map(dependency.get("keywords"));
                if (arguments.size() > 1 || !arguments.isEmpty() && keywords.containsKey("dependency")
                        || !new HashSet<String>(Arrays.asList("dependency", "use_cache", "scope", "scopes")).containsAll(keywords.keySet())) return;
                Object original = arguments.isEmpty() ? keywords.get("dependency") : arguments.get(0);
                Map<String, Object> originalDefinition = function(original);
                if (originalDefinition == null) return;
                edge.put("originalDefinitionSequence", originalDefinition.get("sequence"));
                Map<String, Object> selected = originalDefinition;
                edge.put("resolution", "ORIGINAL_BRANCH_ONLY_OVERRIDE_ABSENCE_UNRESOLVED");
                Map<String, Object> snapshot = map(application.get("stateAtObservedPrefixEnd"));
                if (Boolean.TRUE.equals(scenario.get("prefixOnly"))) { edge.put("resolution", "REQUEST_PREFIX_NOT_FINAL_SELECTION"); return; }
                String identity = functionIdentity(map(original));
                Map<String, Object> write = null;
                for (Object raw : list(snapshot.get("lastObservedWrites"), 128)) {
                    Map<String, Object> candidate = map(raw);
                    if (identity.equals(candidate.get("keyCandidateId"))) {
                        if (write != null) throw new IllegalArgumentException();
                        write = candidate;
                    }
                }
                if (write != null) {
                    edge.put("overrideWriteSequence", write.get("sequence"));
                    selected = function(write.get("value"));
                    edge.put("resolution", selected == null ? "REQUEST_REPLACEMENT_FUNCTION_UNRESOLVED" : "OBSERVED_REPLACEMENT_UNDER_SAME_ROOT_NORMAL_RETURN_ASSUMPTIONS");
                    if (selected == null) return;
                } else if (!list(snapshot.get("unknownMutationSequences"), 256).isEmpty()) {
                    edge.put("resolution", "REQUEST_UNKNOWN_MUTATION_NOT_FINAL_SELECTION"); return;
                }
                edge.put("selectedDefinitionSequence", selected.get("sequence"));
                edge.put("selectionMeaning", "CONDITIONAL_BRANCH_NOT_ACTUAL_REQUEST_OR_FUNCTION_EQUALITY_PROOF");
                for (Map<String, Object> child : defaults.getOrDefault(String.valueOf(selected.get("sequence")), Collections.<Map<String, Object>>emptyList())) {
                    traverse(child, application, sequence, active, depth + 1, edges);
                }
            } finally {
                active.remove(sequence);
            }
        }

        Map<String, Object> function(Object raw) {
            if (!(raw instanceof Map) || !"FUNCTION".equals(map(raw).get("kind"))) return null;
            Map<String, Object> candidate = map(raw);
            Map<String, Object> definition = definitions.get(reference(candidate));
            if (definition == null) return null;
            return definition;
        }
    }

    private static boolean dependencyApi(Map<String, Object> callee) {
        String module = null;
        String name = null;
        if ("EXTERNAL_SYMBOL".equals(callee.get("kind"))) { module = text(callee.get("module")); name = text(callee.get("name")); }
        else if ("ATTRIBUTE_CANDIDATE".equals(callee.get("kind")) && callee.get("owner") instanceof Map && "EXTERNAL_MODULE".equals(map(callee.get("owner")).get("kind"))) {
            module = text(map(callee.get("owner")).get("name")); name = text(callee.get("name"));
        }
        return Arrays.asList("fastapi", "fastapi.param_functions").contains(module) && Arrays.asList("Depends", "Security").contains(name);
    }

    private static String reference(Map<String, Object> value) {
        return AuditRunContext.digest(Arrays.asList(text(value.get("file")), (long) number(value.get("byteStart")), text(value.get("activationId"))));
    }
    private static String functionIdentity(Map<String, Object> value) { return AuditRunContext.digest(Arrays.asList(value.get("kind"), reference(value))); }
    private static boolean nested(Object owner, Object child) {
        Map<String, Object> first = map(owner), second = map(child);
        return Objects.equals(first.get("file"), second.get("file")) && Objects.equals(first.get("sourceSha256"), second.get("sourceSha256"))
                && number(first.get("byteStart")) <= number(second.get("byteStart")) && number(first.get("byteEndExclusive")) >= number(second.get("byteEndExclusive"));
    }
    private static boolean sameSource(Object first, Object second) {
        if (first == null || second == null) return false;
        Map<String, Object> left = MAPPER.convertValue(first, Map.class), right = MAPPER.convertValue(second, Map.class);
        return Arrays.asList("file", "sourceSha256", "byteStart", "byteEndExclusive", "nodeKind").stream().allMatch(key -> Objects.equals(String.valueOf(left.get(key)), String.valueOf(right.get(key))));
    }
    private static List<Object> sequences(List<Map<String, Object>> definitions) { List<Object> result = new ArrayList<Object>(); for (Map<String, Object> definition : definitions) result.add(definition.get("sequence")); return result; }
    private static int number(Object raw) { if (!(raw instanceof Number) || ((Number) raw).longValue() < 0 || ((Number) raw).longValue() > Integer.MAX_VALUE) throw new IllegalArgumentException(); return ((Number) raw).intValue(); }
    private static String text(Object raw) { if (!(raw instanceof String) || ((String) raw).isEmpty()) throw new IllegalArgumentException(); return (String) raw; }
    private static Map<String, Object> map(Object raw) { if (!(raw instanceof Map)) throw new IllegalArgumentException(); return (Map<String, Object>) raw; }
    private static List<?> list(Object raw, int limit) { if (!(raw instanceof List) || ((List<?>) raw).size() > limit) throw new IllegalArgumentException(); return (List<?>) raw; }
    private static Map<String, Object> row(Object... values) { Map<String, Object> result = new TreeMap<String, Object>(); for (int index = 0; index < values.length; index += 2) result.put((String) values[index], values[index + 1]); return result; }
    private static Map<String, Object> failure(String reason) { return row("version", VERSION, "boundary", BOUNDARY, "status", "UNRESOLVED", "reasonCode", reason); }
    private static Map<String, Object> failure(String reason, boolean enriched) { Map<String, Object> result = failure(reason); if (enriched) { result.put("version", DECLARATION_VERSION); result.put("boundary", DECLARATION_BOUNDARY); } return result; }
}
