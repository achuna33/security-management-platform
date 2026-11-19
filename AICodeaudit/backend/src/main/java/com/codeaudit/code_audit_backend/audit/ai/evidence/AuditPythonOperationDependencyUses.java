package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;

final class AuditPythonOperationDependencyUses {
    static final String VERSION = "python-operation-dependency-use-relations/1";
    static final String BOUNDARY = "FINITE_PATH_PARAMETER_ORIGIN_AND_CONDITIONAL_DEPENDENCY_RELATION_NOT_TRUSTED_SUBJECT_CONNECTION_OBJECT_POLICY_OR_EFFECT_PROOF";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    static Map<String, Object> project(PythonAuthorizationFacts.Operation operation, PythonAuthorizationFacts.Route route,
            Map<String, Object> control, Map<String, Object> initialization, Map<String, Object> declarations, Map<String, Object> requests) {
        try {
            if (operation == null || route == null || control == null || initialization == null || declarations == null || requests == null
                    || operation.getHandlerSource() == null || operation.getQuerySource() == null || !operation.getHandlerSource().equals(route.getHandlerSource())
                    || !AuditPythonOperationControl.VERSION.equals(control.get("version"))
                    || !Arrays.asList("FINITE_HANDLER_PATH_RELATIONS", "PARTIAL").contains(control.get("status"))
                    || !operation.getQuerySource().getSourceSha256().equals(control.get("sourceSha256"))
                    || !AuditPythonInitialization.VERSION.equals(initialization.get("version")) || !"PARTIAL".equals(initialization.get("status"))
                    || !AuditPythonDependencyDeclarations.VERSION.equals(declarations.get("version")) || !"PARTIAL".equals(declarations.get("status"))
                    || !AuditPythonRequestDependencies.DECLARATION_VERSION.equals(requests.get("version")) || !"PARTIAL".equals(requests.get("status"))
                    || !AuditRunContext.digest(initialization).equals(declarations.get("initializationDigest"))
                    || !AuditRunContext.digest(initialization).equals(requests.get("initializationDigest"))
                    || !AuditRunContext.digest(declarations).equals(requests.get("declarationDigest"))
                    || !AuditRunContext.digest(route).equals(requests.get("routeBindingDigest"))) return failure("OPERATION_USE_INPUT_BINDING_UNAVAILABLE");
            Projection projection = new Projection(operation, initialization, declarations, requests);
            List<Object> uses = new ArrayList<Object>();
            int pathIndex = 0;
            for (Object raw : list(control.get("executionPaths"), 64)) {
                Map<String, Object> path = map(raw);
                int inputIndex = 0;
                for (Object input : list(path.get("operationInputs"), 64)) {
                    uses.add(projection.use(map(input), pathIndex, inputIndex++, false));
                    if (uses.size() > 512) throw new IllegalArgumentException();
                }
                if (path.get("executionReceiver") instanceof Map) uses.add(projection.use(map(path.get("executionReceiver")), pathIndex, -1, true));
                pathIndex++;
            }
            Map<String, Object> result = row("version", VERSION, "boundary", BOUNDARY, "status", "PARTIAL",
                    "operationId", operation.getOperationId(), "resourceCandidate", operation.getResourceId(),
                    "operationDigest", AuditRunContext.digest(operation), "routeBindingDigest", AuditRunContext.digest(route),
                    "controlDigest", AuditRunContext.digest(control), "initializationDigest", AuditRunContext.digest(initialization),
                    "declarationDigest", AuditRunContext.digest(declarations), "requestSelectionDigest", AuditRunContext.digest(requests),
                    "executionPathCount", pathIndex, "pathCoverage", Boolean.TRUE.equals(control.get("executionPathsTruncated")) ? "TRUNCATED_REMAINDER_UNRESOLVED" : "OBSERVED_FINITE_PATHS_NOT_RUNTIME_COMPLETENESS",
                    "operandUses", uses,
                    "referenceContract", "executionPathIndex selects the same-input pythonOperationControlRecheck.executionPaths. inputIndex selects operationInputs or -1 executionReceiver. declaration root/function/parameter and dependencyReference resolve same-root pythonDependencyDeclarationRecheck and pythonRequestDependencySelection. Full facts may use flow.sourceFactTable references; no merged path or cross-application binding.",
                    "reasonCodes", Arrays.asList("OPERATION_USE_PROVIDER_RETURN_AND_CREDENTIAL_VERIFICATION_UNRESOLVED", "OPERATION_USE_SUBJECT_CONNECTION_TENANT_OBJECT_ACTION_FIELD_POLICY_AND_MANDATORY_CONTROL_UNRESOLVED",
                            "OPERATION_USE_PARAMETER_PATH_SYNTAX_NOT_ATTRIBUTE_IMMUTABILITY_OR_TYPED_VALUE_EQUALITY", "OPERATION_USE_RUNTIME_REGISTRATION_ANNOTATION_MODE_AND_OVERRIDES_UNRESOLVED"));
            if (pathIndex == 0) result.put("coverageReason", "NO_OBSERVED_EXECUTION_PATH_NOT_UNREACHABLE_OR_SAFE_PROOF");
            if (MAPPER.writeValueAsBytes(result).length > 65536) return failure("OPERATION_USE_PRESENTATION_BYTES_LIMIT");
            return MAPPER.convertValue(result, Map.class);
        } catch (java.io.IOException | IllegalArgumentException invalid) {
            return failure("OPERATION_USE_INVALID_OR_LIMIT");
        }
    }

    private static final class Projection {
        final PythonAuthorizationFacts.Operation operation;
        final Map<String, Map<String, Object>> initialRoots = new TreeMap<String, Map<String, Object>>();
        final Map<String, Map<String, Object>> declarationRoots = new TreeMap<String, Map<String, Object>>();
        final Map<String, Map<String, Object>> requestRoots = new TreeMap<String, Map<String, Object>>();
        int work;

        Projection(PythonAuthorizationFacts.Operation operation, Map<String, Object> initialization, Map<String, Object> declarations, Map<String, Object> requests) {
            this.operation = operation;
            index(initialization, initialRoots); index(declarations, declarationRoots); index(requests, requestRoots);
            if (!initialRoots.keySet().equals(declarationRoots.keySet()) || !initialRoots.keySet().equals(requestRoots.keySet())) throw new IllegalArgumentException();
        }

        void index(Map<String, Object> fact, Map<String, Map<String, Object>> target) {
            for (Object raw : list(fact.get("scenarios"), 32)) {
                Map<String, Object> scenario = map(raw);
                if (!"IMPORT_MODULE_HYPOTHESIS".equals(scenario.get("rootMode")) || !(scenario.get("rootFile") instanceof String)
                        || target.put((String) scenario.get("rootFile"), scenario) != null) throw new IllegalArgumentException();
            }
        }

        void charge() { if (++work > 32768) throw new IllegalArgumentException(); }

        Map<String, Object> use(Map<String, Object> input, int pathIndex, int inputIndex, boolean receiver) {
            charge();
            Map<String, Object> source = map(input.get("source"));
            if (!nested(operation.getHandlerSource(), source)) throw new IllegalArgumentException();
            Map<String, Object> origin = map(input.get("origin"));
            Map<String, Object> result = row("executionPathIndex", pathIndex, "inputIndex", inputIndex, "role", receiver ? "EXECUTION_RECEIVER" : input.get("role"),
                    "fieldName", input.get("fieldName"), "inputSource", source, "originResolution", origin.get("resolution"),
                    "originDefinitionReference", origin.get("definitionRef"), "workerComparisons", compareWorker(source, origin), "dependencyBindings", Collections.emptyList());
            if (!"PARAMETER_PATH_SYNTAX".equals(origin.get("resolution")) || !(origin.get("parameterName") instanceof String)) {
                result.put("relation", "UNRESOLVED"); result.put("reasonCode", "OPERATION_INPUT_PARAMETER_ORIGIN_UNRESOLVED"); return result;
            }
            result.put("relation", "SUPPORTED_FINITE_PARAMETER_ORIGIN_SYNTAX");
            result.put("parameterName", origin.get("parameterName")); result.put("parameterPath", list(origin.get("path"), 16));
            List<Object> bindings = new ArrayList<Object>();
            for (String root : initialRoots.keySet()) {
                List<?> events = list(initialRoots.get(root).get("events"), 512);
                for (Object rawFunction : list(declarationRoots.get(root).get("functions"), 128)) {
                    charge();
                    Map<String, Object> function = map(rawFunction);
                    if (!sameSource(function.get("source"), operation.getHandlerSource())) continue;
                    int definition = number(function.get("functionDefinitionSequence"));
                    if (definition >= events.size() || !sameSource(map(events.get(definition)).get("source"), operation.getHandlerSource())) throw new IllegalArgumentException();
                    for (Object rawParameter : list(function.get("parameters"), 128)) {
                        Map<String, Object> parameter = map(rawParameter);
                        if (!Objects.equals(parameter.get("name"), origin.get("parameterName"))) continue;
                        Set<String> references = new TreeSet<String>();
                        for (Object rawDependency : list(parameter.get("dependencies"), 128)) references.add(String.valueOf(map(rawDependency).get("declarationId")));
                        if (parameter.get("defaultSource") instanceof Map) for (Object rawEvent : events) {
                            charge(); Map<String, Object> event = map(rawEvent);
                            if ("CALL_CANDIDATE".equals(event.get("kind")) && sameSource(event.get("source"), parameter.get("defaultSource"))
                                    && Objects.equals(event.get("activationId"), map(events.get(definition)).get("activationId"))) references.add("initialization:" + number(event.get("sequence")));
                        }
                        for (Object rawGraph : list(requestRoots.get(root).get("applicationGraphs"), 128)) {
                            charge(); Map<String, Object> graph = map(rawGraph);
                            if (!list(graph.get("handlerDefinitionSequences"), 128).contains(definition)) continue;
                            for (Object rawEdge : list(graph.get("dependencies"), 64)) {
                                charge(); Map<String, Object> edge = map(rawEdge);
                                if (edge.get("parentDependencyReference") != null || !references.contains(edge.get("dependencyReference"))) continue;
                                Map<String, Object> binding = row("rootFile", root, "applicationCandidateId", graph.get("applicationCandidateId"),
                                        "handlerDefinitionSequence", definition, "parameterSource", parameter.get("source"),
                                        "dependencyReference", edge.get("dependencyReference"), "selectedDefinitionSequence", edge.get("selectedDefinitionSequence"),
                                        "selectionResolution", edge.get("resolution"), "relation", edge.get("selectedDefinitionSequence") instanceof Number ? "SUPPORTED_CONDITIONAL_DECLARATION_JOIN" : "UNRESOLVED");
                                if (edge.get("selectedDefinitionSequence") instanceof Number) {
                                    int selected = number(edge.get("selectedDefinitionSequence"));
                                    if (selected >= events.size() || !"FUNCTION_DEFINITION".equals(map(events.get(selected)).get("kind"))) throw new IllegalArgumentException();
                                }
                                bindings.add(binding);
                                if (bindings.size() > 64) throw new IllegalArgumentException();
                            }
                        }
                    }
                }
            }
            result.put("dependencyBindings", bindings);
            if (bindings.isEmpty()) result.put("reasonCode", "OPERATION_PARAMETER_HAS_NO_BOUND_OBSERVED_DEPENDENCY_NOT_TRUST_OR_REQUEST_TAINT_PROOF");
            return result;
        }

        List<Object> compareWorker(Map<String, Object> source, Map<String, Object> independent) {
            List<Object> comparisons = new ArrayList<Object>();
            List<PythonAuthorizationFacts.ValueUse> uses = operation.getValueUses();
            if (uses == null || uses.size() > 128) throw new IllegalArgumentException();
            for (int index = 0; index < uses.size(); index++) {
                PythonAuthorizationFacts.ValueUse use = uses.get(index);
                if (use.getSource() == null || use.getSource().getByteStart() != number(source.get("start"))
                        || use.getSource().getByteEndExclusive() != number(source.get("end")) || !operation.getHandlerSource().getFile().equals(use.getSource().getFile())
                        || !operation.getHandlerSource().getSourceSha256().equals(use.getSource().getSourceSha256())) continue;
                PythonAuthorizationFacts.ValueOrigin candidate = use.getValueOrigin();
                String relation = "UNRESOLVED";
                if (candidate != null && candidate.getParameterName() != null && !"UNRESOLVED".equals(candidate.getResolution()) && "PARAMETER_PATH_SYNTAX".equals(independent.get("resolution"))) {
                    relation = Objects.equals(candidate.getParameterName(), independent.get("parameterName")) && Objects.equals(candidate.getParameterPath(), independent.get("path")) ? "SUPPORTED" : "REFUTED";
                }
                comparisons.add(row("valueUseIndex", index, "candidateParameterName", candidate == null ? null : candidate.getParameterName(),
                        "candidateParameterPath", candidate == null ? null : candidate.getParameterPath(), "relation", relation,
                        "meaning", "CANDIDATE_PARAMETER_PATH_AGREEMENT_ONLY_NOT_AUTHORIZATION_OR_TYPED_VALUE_EQUALITY"));
            }
            return comparisons;
        }
    }

    private static boolean sameSource(Object first, Object second) {
        if (first == null || second == null) return false;
        Map<String, Object> left = MAPPER.convertValue(first, Map.class), right = MAPPER.convertValue(second, Map.class);
        return Arrays.asList("file", "sourceSha256", "byteStart", "byteEndExclusive", "nodeKind").stream().allMatch(key -> Objects.equals(String.valueOf(left.get(key)), String.valueOf(right.get(key))));
    }
    private static boolean nested(BusinessRelationFacts.Source owner, Map<String, Object> range) { return owner.getByteStart() <= number(range.get("start")) && owner.getByteEndExclusive() >= number(range.get("end")) && number(range.get("start")) < number(range.get("end")); }
    private static int number(Object raw) { if (!(raw instanceof Number) || ((Number) raw).longValue() < 0 || ((Number) raw).longValue() > Integer.MAX_VALUE) throw new IllegalArgumentException(); return ((Number) raw).intValue(); }
    private static Map<String, Object> map(Object raw) { if (!(raw instanceof Map)) throw new IllegalArgumentException(); return (Map<String, Object>) raw; }
    private static List<?> list(Object raw, int maximum) { if (!(raw instanceof List) || ((List<?>) raw).size() > maximum) throw new IllegalArgumentException(); return (List<?>) raw; }
    private static Map<String, Object> row(Object... values) { Map<String, Object> result = new TreeMap<String, Object>(); for (int index = 0; index < values.length; index += 2) result.put((String) values[index], values[index + 1]); return result; }
    private static Map<String, Object> failure(String reason) { return row("version", VERSION, "boundary", BOUNDARY, "status", "UNRESOLVED", "reasonCode", reason); }
}
