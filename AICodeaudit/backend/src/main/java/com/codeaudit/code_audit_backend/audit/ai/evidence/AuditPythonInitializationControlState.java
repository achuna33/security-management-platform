package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;

final class AuditPythonInitializationControlState {
    static final String VERSION = "python-initialization-control-state/1";
    static final String BOUNDARY = "SAME_ROOT_OBSERVED_TRANSFORMS_NOT_EFFECTIVE_APPLICATION_INSTANCE_PROVIDER_SELECTION_OR_POLICY_PROOF";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    static Map<String, Object> project(Map<String, Object> initialization, PythonAuthorizationFacts.Route route) {
        try {
            if (initialization == null || !AuditPythonInitialization.VERSION.equals(initialization.get("version"))
                    || !"PARTIAL".equals(initialization.get("status"))) return failure("CONTROL_STATE_INITIALIZATION_UNAVAILABLE");
            List<Object> projections = new ArrayList<Object>();
            int totalEvents = 0;
            int remainingPresentationBytes = 131072;
            Set<String> roots = new HashSet<String>();
            for (Object raw : list(initialization.get("scenarios"), 32)) {
                Map<String, Object> scenario = map(raw);
                String root = text(scenario.get("rootFile"));
                if (!roots.add(root) || !"IMPORT_MODULE_HYPOTHESIS".equals(scenario.get("rootMode"))) throw new IllegalArgumentException();
                Projection projection = new Projection(root, scenario, route);
                List<?> events = list(scenario.get("events"), 512);
                totalEvents += events.size();
                if (totalEvents > 4096) throw new IllegalArgumentException();
                for (int index = 0; index < events.size(); index++) {
                    Map<String, Object> event = map(events.get(index));
                    if (!(event.get("sequence") instanceof Number) || ((Number) event.get("sequence")).intValue() != index) throw new IllegalArgumentException();
                    projection.observe(event);
                }
                Map<String, Object> projected = projection.finish();
                remainingPresentationBytes -= MAPPER.writeValueAsBytes(projected).length;
                if (remainingPresentationBytes < 0) return failure("CONTROL_STATE_PRESENTATION_BYTES_LIMIT");
                projections.add(projected);
            }
            Map<String, Object> result = row("version", VERSION, "status", "PARTIAL", "boundary", BOUNDARY,
                    "initializationDigest", AuditRunContext.digest(initialization), "routeBindingDigest", AuditRunContext.digest(route),
                    "scenarios", projections,
                    "eventReferenceContract", "Resolve same-input pythonInitializationRecheck (including flow.sourceFactTable sourceFactRef) then scenarios[rootFile].events[sequence] WITH matching initializationDigest",
                    "candidateIdsAreLocalToInitializationDigest", true,
                    "stateCompleteness", "OBSERVATION_ONLY_INITIAL_FRAMEWORK_AND_EXTERNAL_STATE_UNRESOLVED",
                    "reasonCodes", Arrays.asList("CONTROL_STATE_EFFECTIVE_STARTUP_AND_OPAQUE_SIDE_EFFECTS_UNRESOLVED",
                            "CONTROL_STATE_ROUTE_DECORATOR_AND_REQUEST_PROVIDER_BINDING_UNRESOLVED",
                            "CONTROL_STATE_FUNCTION_KEY_CANDIDATES_NOT_RUNTIME_EQUALITY_PROOF",
                            "CONTROL_STATE_UNKNOWN_INITIAL_DICTIONARY_AND_EXTERNAL_MUTATIONS"));
            if (MAPPER.writeValueAsBytes(result).length > 131072) return failure("CONTROL_STATE_PRESENTATION_BYTES_LIMIT");
            return MAPPER.convertValue(result, Map.class);
        } catch (java.io.IOException | IllegalArgumentException invalid) {
            return failure("CONTROL_STATE_INPUT_INVALID_OR_LIMIT");
        }
    }

    private static final class Projection {
        private final String root;
        private final Map<String, Object> scenario;
        private final PythonAuthorizationFacts.Route route;
        private final Map<String, Candidate> candidates = new LinkedHashMap<String, Candidate>();
        private final List<Object> mutations = new ArrayList<Object>();
        private final List<Object> mounts = new ArrayList<Object>();
        private final Set<String> routeApplications = new TreeSet<String>();
        private final List<Integer> handlerDefinitions = new ArrayList<Integer>();
        private final Set<String> reasons = new TreeSet<String>();
        private int snapshotReferences;

        Projection(String root, Map<String, Object> scenario, PythonAuthorizationFacts.Route route) {
            this.root = root; this.scenario = scenario; this.route = route;
            if (Boolean.TRUE.equals(scenario.get("prefixOnly"))) reasons.add("CONTROL_STATE_PREFIX_ONLY_NOT_FINAL_CONFIGURATION");
        }

        void observe(Map<String, Object> event) {
            String kind = text(event.get("kind"));
            int sequence = ((Number) event.get("sequence")).intValue();
            if ("CALL_CANDIDATE".equals(kind)) {
                Map<String, Object> callee = map(event.get("callee"));
                String constructor = constructor(callee);
                if (constructor != null) {
                    if (candidates.size() >= 128) throw new IllegalArgumentException();
                    Map<String, Object> source = map(event.get("source"));
                    String reference = reference(row("file", source.get("file"), "byteStart", source.get("byteStart"), "activationId", event.get("activationId")));
                    Candidate candidate = new Candidate(root + "|event|" + sequence, constructor, sequence);
                    if (candidates.put(reference, candidate) != null) throw new IllegalArgumentException();
                }
                if ("ATTRIBUTE_CANDIDATE".equals(callee.get("kind"))) {
                    String method = text(callee.get("name"));
                    Candidate parent = candidate(callee.get("owner"));
                    if (parent != null && "include_router".equals(method)) mount(event, parent);
                    Candidate controls = controls(callee.get("owner"));
                    if (controls != null) mutateCall(event, controls, method);
                }
            } else if ("SUBSCRIPT_WRITE".equals(kind)) {
                Candidate controls = controls(event.get("receiver"));
                if (controls != null) write(event, controls, event.get("key"), event.get("value"));
                else reasons.add("CONTROL_STATE_SUBSCRIPT_RECEIVER_NOT_BOUND_TO_KNOWN_APPLICATION");
            } else if ("BINDING_WRITE".equals(kind)) {
                Candidate value = candidate(event.get("value"));
                Map<String, Object> binding = route == null ? null : route.getAssemblyBinding();
                if (value != null && binding != null && sameSource(event.get("source"), binding.get("applicationSource"))) routeApplications.add(value.id);
            } else if ("FUNCTION_DEFINITION".equals(kind) && route != null && sameSource(event.get("source"), route.getHandlerSource())) {
                handlerDefinitions.add(sequence);
            }
        }

        private Candidate candidate(Object value) {
            if (!(value instanceof Map) || !"CALL_RESULT_CANDIDATE".equals(((Map<?, ?>) value).get("kind"))) return null;
            return candidates.get(reference(map(value)));
        }

        private Candidate controls(Object value) {
            if (!(value instanceof Map)) return null;
            Map<String, Object> attribute = map(value);
            return "ATTRIBUTE_CANDIDATE".equals(attribute.get("kind")) && "dependency_overrides".equals(attribute.get("name"))
                    ? candidate(attribute.get("owner")) : null;
        }

        private void write(Map<String, Object> event, Candidate receiver, Object key, Object value) {
            String identity = functionIdentity(key);
            if (identity == null) {
                unknown(event, receiver, "OVERRIDE_KEY_IDENTITY_UNRESOLVED"); return;
            }
            Map<String, Object> binding = row("keyCandidateId", identity, "key", key, "value", value,
                    "sequence", event.get("sequence"));
            if (receiver.writes.size() >= 128 && !receiver.writes.containsKey(identity)) throw new IllegalArgumentException();
            receiver.writes.put(identity, binding);
            change(event, receiver, "OBSERVED_LAST_KEY_WRITE", binding);
        }

        private void mutateCall(Map<String, Object> event, Candidate receiver, String method) {
            List<?> arguments = list(event.get("arguments"), 128);
            Map<String, Object> keywords = map(event.get("keywords"));
            if ("clear".equals(method) && arguments.isEmpty() && keywords.isEmpty()) {
                receiver.writes.clear();
                change(event, receiver, "OBSERVED_CLEAR_UNDER_CALL_RETURN_ASSUMPTION", null);
            } else if ("pop".equals(method) && !arguments.isEmpty() && arguments.size() <= 2 && keywords.isEmpty()) {
                String identity = functionIdentity(arguments.get(0));
                if (identity == null) { unknown(event, receiver, "OVERRIDE_POP_KEY_UNRESOLVED"); return; }
                receiver.writes.remove(identity);
                change(event, receiver, "OBSERVED_POP_UNDER_CALL_RETURN_ASSUMPTION", row("keyCandidateId", identity));
            } else if ("__setitem__".equals(method) && arguments.size() == 2 && keywords.isEmpty()) {
                write(event, receiver, arguments.get(0), arguments.get(1));
            } else {
                unknown(event, receiver, "OVERRIDE_CALL_TRANSFORM_UNRESOLVED:" + method);
            }
        }

        private void unknown(Map<String, Object> event, Candidate receiver, String reason) {
            receiver.unknownMutations.add(((Number) event.get("sequence")).intValue());
            receiver.writes.clear();
            reasons.add(reason);
            change(event, receiver, "UNKNOWN_TRANSFORM_INVALIDATES_PRIOR_LAST_WRITES", row("reason", reason));
        }

        private void change(Map<String, Object> event, Candidate receiver, String kind, Object detail) {
            if (mutations.size() >= 256) throw new IllegalArgumentException();
            mutations.add(row("sequence", event.get("sequence"), "candidateId", receiver.id, "kind", kind,
                    "detail", detail));
        }

        private void mount(Map<String, Object> event, Candidate parent) {
            if (mounts.size() >= 128) throw new IllegalArgumentException();
            List<?> arguments = list(event.get("arguments"), 128);
            Map<String, Object> keywords = map(event.get("keywords"));
            Candidate child = candidate(arguments.isEmpty() ? keywords.get("router") : arguments.get(0));
            snapshotReferences += parent.writes.size() + (child == null ? 0 : child.writes.size());
            if (snapshotReferences > 1024) throw new IllegalArgumentException();
            mounts.add(row("sequence", event.get("sequence"),
                    "parentCandidateId", parent.id, "childCandidateId", child == null ? null : child.id,
                    "parentStateAtCall", parent.snapshot(), "childStateAtCall", child == null ? null : child.snapshot(),
                    "prefixCandidate", keywords.get("prefix"),
                    "routeMountSourceMatch", route != null && route.getMountSources() != null && route.getMountSources().stream().anyMatch(source -> sameSource(event.get("source"), source)),
                    "resolution", "OBSERVED_INCLUDE_CALL_NOT_OVERRIDE_COPY_OR_EFFECTIVE_PROVIDER_BINDING"));
            if (child == null) reasons.add("CONTROL_STATE_INCLUDE_CHILD_UNRESOLVED");
        }

        Map<String, Object> finish() {
            List<Object> instances = new ArrayList<Object>();
            for (Candidate candidate : candidates.values()) instances.add(row("candidateId", candidate.id,
                    "constructor", candidate.constructor,
                    "constructorSequence", candidate.sequence, "stateAtObservedPrefixEnd", candidate.snapshot()));
            if (routeApplications.isEmpty()) reasons.add("CONTROL_STATE_ROUTE_APPLICATION_BINDING_UNRESOLVED");
            return row("rootFile", root, "rootMode", "IMPORT_MODULE_HYPOTHESIS", "prefixOnly", scenario.get("prefixOnly"),
                    "candidateInstances", instances,
                    "controlMutations", mutations, "includeCalls", mounts,
                    "routeApplicationCandidateIds", new ArrayList<String>(routeApplications),
                    "handlerDefinitionSequences", handlerDefinitions, "reasonCodes", new ArrayList<String>(reasons));
        }
    }

    private static final class Candidate {
        final String id;
        final String constructor;
        final int sequence;
        final Map<String, Object> writes = new TreeMap<String, Object>();
        final List<Integer> unknownMutations = new ArrayList<Integer>();

        Candidate(String id, String constructor, int sequence) {
            this.id = id; this.constructor = constructor; this.sequence = sequence;
        }

        Map<String, Object> snapshot() {
            return row("lastObservedWrites", new ArrayList<Object>(writes.values()),
                    "unknownMutationSequences", new ArrayList<Integer>(unknownMutations));
        }
    }

    private static String constructor(Map<String, Object> callee) {
        String module = null;
        String name = null;
        if ("EXTERNAL_SYMBOL".equals(callee.get("kind"))) {
            module = text(callee.get("module")); name = text(callee.get("name"));
        } else if ("ATTRIBUTE_CANDIDATE".equals(callee.get("kind")) && callee.get("owner") instanceof Map) {
            Map<String, Object> owner = map(callee.get("owner"));
            if ("EXTERNAL_MODULE".equals(owner.get("kind"))) { module = text(owner.get("name")); name = text(callee.get("name")); }
        }
        return "FastAPI".equals(name) && Arrays.asList("fastapi", "fastapi.applications").contains(module) ? "FastAPI"
                : "APIRouter".equals(name) && Arrays.asList("fastapi", "fastapi.routing").contains(module) ? "APIRouter" : null;
    }

    private static String reference(Map<String, Object> value) {
        if (!(value.get("byteStart") instanceof Number)) throw new IllegalArgumentException();
        return AuditRunContext.digest(Arrays.asList(text(value.get("file")), ((Number) value.get("byteStart")).longValue(), text(value.get("activationId"))));
    }

    private static String functionIdentity(Object raw) {
        if (!(raw instanceof Map)) return null;
        Map<String, Object> value = map(raw);
        return Arrays.asList("FUNCTION", "DECORATED_FUNCTION_CANDIDATE").contains(value.get("kind")) ? AuditRunContext.digest(Arrays.asList(value.get("kind"), reference(value))) : null;
    }

    private static boolean sameSource(Object first, Object second) {
        if (first == null || second == null) return false;
        Map<String, Object> left = MAPPER.convertValue(first, Map.class);
        Map<String, Object> right = MAPPER.convertValue(second, Map.class);
        return Arrays.asList("file", "sourceSha256", "byteStart", "byteEndExclusive", "nodeKind").stream()
                .allMatch(key -> Objects.equals(String.valueOf(left.get(key)), String.valueOf(right.get(key))));
    }

    private static String text(Object raw) { if (!(raw instanceof String) || ((String) raw).isEmpty()) throw new IllegalArgumentException(); return (String) raw; }
    private static Map<String, Object> map(Object raw) { if (!(raw instanceof Map)) throw new IllegalArgumentException(); return (Map<String, Object>) raw; }
    private static List<?> list(Object raw, int limit) { if (!(raw instanceof List) || ((List<?>) raw).size() > limit) throw new IllegalArgumentException(); return (List<?>) raw; }
    private static Map<String, Object> row(Object... values) {
        Map<String, Object> result = new TreeMap<String, Object>();
        for (int index = 0; index < values.length; index += 2) result.put((String) values[index], values[index + 1]);
        return result;
    }
    private static Map<String, Object> failure(String reason) { return row("version", VERSION, "status", "UNRESOLVED", "boundary", BOUNDARY, "reasonCode", reason); }
}
