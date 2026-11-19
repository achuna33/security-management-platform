package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonRequestDependenciesTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void replacementSelectsItsOwnChildrenNotTheOriginalProvidersChildren() {
        Fixture fixture = fixture(programs().get("replacement"));
        List<Map<String, Object>> edges = edges(fixture.result);
        assertEquals(2, edges.size());
        assertEquals("replacement", selected(fixture, edges.get(0)));
        assertEquals("new_guard", selected(fixture, edges.get(1)));
        assertEquals(edges.get(0).get("dependencySequence"), edges.get(1).get("parentDependencySequence"));
        assertFalse(edges.stream().anyMatch(edge -> "old_guard".equals(selected(fixture, edge))));
        assertEquals("PARTIAL", fixture.result.get("status"));
        assertTrue(String.valueOf(fixture.result.get("reasonCodes")).contains("REQUEST_EFFECTIVE_STARTUP"));
    }

    @Test
    void replacementKeyIsNotRecursivelyLookedUpAgainForTheSameDependency() {
        Fixture fixture = fixture(programs().get("replacement-key"));
        assertEquals("replacement", selected(fixture, edges(fixture.result).get(0)));
        assertEquals("new_guard", selected(fixture, edges(fixture.result).get(1)));
    }

    @Test
    void childDependenciesIndependentlyUseTheSameApplicationsOverrideMap() {
        Fixture fixture = fixture(programs().get("child-override"));
        assertEquals("replacement", selected(fixture, edges(fixture.result).get(0)));
        assertEquals("fresh", selected(fixture, edges(fixture.result).get(1)));
    }

    @Test
    void originalFallbackIsOnlyABranchNotProofOfOverrideAbsence() {
        Fixture fixture = fixture(programs().get("original"));
        List<Map<String, Object>> edges = edges(fixture.result);
        assertEquals("original", selected(fixture, edges.get(0)));
        assertEquals("old_guard", selected(fixture, edges.get(1)));
        assertEquals("ORIGINAL_BRANCH_ONLY_OVERRIDE_ABSENCE_UNRESOLVED", edges.get(0).get("resolution"));
        assertEquals("NO_OBSERVED_CHILD_IS_NOT_COMPLETE_LEAF_PROOF", graph(fixture.result, "bootstrap.py").get("declarationCompleteness"));
    }

    @Test
    void definitionTimeCaptureDoesNotBorrowLaterSameNamedFunction() {
        Fixture fixture = fixture(programs().get("redefined-key"));
        assertEquals("original", selected(fixture, edges(fixture.result).get(0)));
        assertEquals("orders.py", selectedEvent(fixture, edges(fixture.result).get(0)).get("file"));
        assertNull(edges(fixture.result).get(0).get("overrideWriteSequence"));
        Fixture alias = fixture(programs().get("captured-alias"));
        assertEquals("replacement", selected(alias, edges(alias.result).get(0)));
    }

    @Test
    void includeTimeDoesNotFreezeTheProviderMap() {
        Fixture before = fixture(programs().get("before-include"));
        Fixture after = fixture(programs().get("replacement"));
        assertEquals("replacement", selected(before, edges(before.result).get(0)));
        assertEquals("replacement", selected(after, edges(after.result).get(0)));
    }

    @Test
    void applicationsDoNotBorrowEachOthersOverrides() {
        Fixture fixture = fixture(programs().get("two-applications"));
        Fixture other = fixture(programs().get("two-applications"), "second", false);
        assertEquals("replacement", selected(fixture, edges(fixture.result).get(0)));
        assertEquals("original", selected(other, edges(other.result).get(0)));
        assertNotEquals(graph(fixture.result, "bootstrap.py").get("applicationCandidateId"), graph(other.result, "bootstrap.py").get("applicationCandidateId"));
    }

    @Test
    void unknownMutationAndPrefixesCannotRetainDeterministicSelection() {
        for (String name : Arrays.asList("unknown-update", "prefix")) {
            Fixture fixture = fixture(programs().get(name));
            Map<String, Object> edge = edges(fixture.result).get(0);
            assertNull(edge.get("selectedDefinitionSequence"), name);
            assertTrue(String.valueOf(edge.get("resolution")).startsWith("REQUEST_"), name);
        }
    }

    @Test
    void decoratedOrUnobservedReplacementRemainsUnresolved() {
        Fixture fixture = fixture(programs().get("decorated-replacement"));
        assertEquals("REQUEST_REPLACEMENT_FUNCTION_UNRESOLVED", edges(fixture.result).get(0).get("resolution"));
        assertNull(edges(fixture.result).get(0).get("selectedDefinitionSequence"));
    }

    @Test
    void annotatedDependenciesAreNotInferredFromMissingDefaultEvents() {
        Fixture fixture = fixture(programs().get("replacement"), "first", true);
        assertTrue(edges(fixture.result).isEmpty());
        assertEquals("PARTIAL", fixture.result.get("status"));
        assertEquals("OBSERVED_DEFAULT_CALLS_ONLY_NOT_COMPLETE_DEPENDENCY_OR_SIGNATURE_GRAPH", fixture.result.get("declarationCoverage"));
    }

    @Test
    void unrelatedRootsAndUnknownReceiverDoNotGuessAnApplication() {
        Fixture fixture = fixture(programs().get("replacement"));
        assertTrue(rows(scenario(fixture.result, "orders.py"), "applicationGraphs").isEmpty());
        PythonAuthorizationFacts.Route unknown = MAPPER.convertValue(fixture.route, PythonAuthorizationFacts.Route.class);
        unknown.setAssemblyBinding(null);
        Map<String, Object> control = AuditPythonInitializationControlState.project(fixture.initialization, unknown);
        Map<String, Object> result = AuditPythonRequestDependencies.project(fixture.initialization, control, unknown);
        assertTrue(rows(scenario(result, "bootstrap.py"), "applicationGraphs").isEmpty());
        assertTrue(String.valueOf(scenario(result, "bootstrap.py").get("reasonCodes")).contains("REQUEST_APPLICATION_BINDING_UNRESOLVED"));
    }

    @Test
    void directFastApiAssignmentCanBindWithoutBorrowingRouterMounts() {
        Fixture fixture = fixture(programs().get("replacement"));
        PythonAuthorizationFacts.Route direct = MAPPER.convertValue(fixture.route, PythonAuthorizationFacts.Route.class);
        direct.setRouterSource(MAPPER.convertValue(fixture.route.getAssemblyBinding().get("applicationSource"), BusinessRelationFacts.Source.class));
        direct.setAssemblyBinding(null);
        Map<String, Object> control = AuditPythonInitializationControlState.project(fixture.initialization, direct);
        Map<String, Object> result = AuditPythonRequestDependencies.project(fixture.initialization, control, direct);
        assertEquals(1, rows(scenario(result, "bootstrap.py"), "applicationGraphs").size());
    }

    @Test
    void digestVersionRootAndEventLimitsCannotAcquireRequestQualification() {
        Fixture fixture = fixture(programs().get("replacement"));
        assertEquals("UNRESOLVED", AuditPythonRequestDependencies.project(null, fixture.control, fixture.route).get("status"));
        Map<String, Object> control = copy(fixture.control); control.put("initializationDigest", "forged");
        assertEquals("UNRESOLVED", AuditPythonRequestDependencies.project(fixture.initialization, control, fixture.route).get("status"));
        control = copy(fixture.control); control.put("routeBindingDigest", "forged");
        assertEquals("UNRESOLVED", AuditPythonRequestDependencies.project(fixture.initialization, control, fixture.route).get("status"));
        Map<String, Object> initialization = copy(fixture.initialization);
        rows(scenario(initialization, "bootstrap.py"), "events").get(0).put("sequence", 7);
        control = copy(fixture.control); control.put("initializationDigest", AuditRunContext.digest(initialization));
        assertEquals("REQUEST_INPUT_INVALID_OR_LIMIT", AuditPythonRequestDependencies.project(initialization, control, fixture.route).get("reasonCode"));
    }

    @Test
    void controlledSourcesAndProjectedStatesCanBeExportedForFrameworkPairing() throws Exception {
        String directory = System.getProperty("authz.python.request.evidenceDir");
        for (Map.Entry<String, String> program : programs().entrySet()) {
            Fixture fixture = fixture(program.getValue());
            assertEquals("PARTIAL", fixture.result.get("status"), program.getKey());
            if (directory != null) {
                Path target = Paths.get(directory, program.getKey()); Files.createDirectories(target);
                for (Map.Entry<String, byte[]> file : fixture.files.entrySet()) Files.write(target.resolve(file.getKey()), file.getValue());
                MAPPER.writeValue(target.resolve("initialization.json").toFile(), fixture.initialization);
                MAPPER.writeValue(target.resolve("request.json").toFile(), fixture.result);
            }
        }
    }

    @Test
    void recursiveReplacementSubgraphStopsWithAnExplicitUnresolvedEdge() {
        Fixture fixture = fixture(programs().get("replacement") + "first.dependency_overrides[new_guard]=replacement\n");
        List<Map<String, Object>> dependencies = edges(fixture.result);
        assertEquals(3, dependencies.size());
        assertEquals("replacement", selected(fixture, dependencies.get(1)));
        assertEquals("REQUEST_DEPENDENCY_CYCLE_OR_DEPTH_LIMIT", dependencies.get(2).get("resolution"));
        assertNull(dependencies.get(2).get("selectedDefinitionSequence"));
    }

    @Test
    void deepReplacementSubgraphStopsWithoutClaimingACompleteLeaf() {
        StringBuilder program = new StringBuilder("from fastapi import Depends\nfirst=FastAPI()\nfirst.include_router(router)\ndef chain0():\n    return 'leaf'\n");
        for (int depth = 1; depth <= 11; depth++) program.append("def chain").append(depth).append("(value=Depends(chain").append(depth - 1).append(")):\n    return value\n");
        program.append("first.dependency_overrides[original]=chain11\n");
        Fixture fixture = fixture(program.toString());
        List<Map<String, Object>> dependencies = edges(fixture.result);
        assertEquals(9, dependencies.size());
        assertEquals("REQUEST_DEPENDENCY_CYCLE_OR_DEPTH_LIMIT", dependencies.get(8).get("resolution"));
        assertNull(dependencies.get(8).get("selectedDefinitionSequence"));
        assertEquals("PARTIAL", fixture.result.get("status"));
        assertEquals("NO_OBSERVED_CHILD_IS_NOT_COMPLETE_LEAF_PROOF", graph(fixture.result, "bootstrap.py").get("declarationCompleteness"));
    }

    @Test
    void scenarioAndEventCapacityLimitsRemainExplicitlyUnresolved() {
        Fixture fixture = fixture(programs().get("replacement"));
        for (String collection : Arrays.asList("scenarios", "events")) {
            Map<String, Object> initialization = copy(fixture.initialization);
            List<Map<String, Object>> values = "scenarios".equals(collection) ? rows(initialization, "scenarios") : rows(scenario(initialization, "bootstrap.py"), "events");
            int maximum = "scenarios".equals(collection) ? 32 : 512;
            while (values.size() <= maximum) values.add(copy(values.get(0)));
            Map<String, Object> control = copy(fixture.control);
            control.put("initializationDigest", AuditRunContext.digest(initialization));
            Map<String, Object> result = AuditPythonRequestDependencies.project(initialization, control, fixture.route);
            assertEquals("UNRESOLVED", result.get("status"), collection);
            assertEquals("REQUEST_INPUT_INVALID_OR_LIMIT", result.get("reasonCode"), collection);
        }
    }

    static Map<String, String> programs() {
        String header = "first=FastAPI()\nfirst.include_router(router)\n";
        Map<String, String> result = new LinkedHashMap<String, String>();
        result.put("original", header);
        result.put("replacement", header + "first.dependency_overrides[original]=replacement\n");
        result.put("before-include", "first=FastAPI()\nfirst.dependency_overrides[original]=replacement\nfirst.include_router(router)\n");
        result.put("replacement-key", header + "first.dependency_overrides[original]=replacement\nfirst.dependency_overrides[replacement]=fresh\n");
        result.put("child-override", header + "first.dependency_overrides[original]=replacement\nfirst.dependency_overrides[new_guard]=fresh\n");
        result.put("captured-alias", header + "captured=original\noriginal=fresh\nfirst.dependency_overrides[captured]=replacement\n");
        result.put("redefined-key", header + "def original():\n    return 'later'\nfirst.dependency_overrides[original]=replacement\n");
        result.put("two-applications", header + "second=FastAPI()\nsecond.include_router(router)\nfirst.dependency_overrides[original]=replacement\n");
        result.put("unknown-update", header + "first.dependency_overrides[original]=replacement\nfirst.dependency_overrides.update({original:fresh})\n");
        result.put("prefix", header + "first.dependency_overrides[original]=replacement\nif dynamic:\n    first.dependency_overrides.clear()\n");
        result.put("decorated-replacement", header + "def wrapper(target):\n    return target\n@wrapper\ndef decorated():\n    return 'decorated'\nfirst.dependency_overrides[original]=decorated\n");
        return result;
    }

    static Map<String, byte[]> sourceFiles(String program, boolean annotated) {
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        String handler = annotated ? "def handler(subject: Annotated[str,Depends(original)]):" : "def handler(subject=Depends(original)):";
        files.put("orders.py", ("from fastapi import APIRouter,Depends\nfrom typing import Annotated\ndef old_guard():\n    return 'old-guard'\ndef new_guard():\n    return 'new-guard'\ndef original(value=Depends(old_guard)):\n    return 'original:'+value\ndef replacement(value=Depends(new_guard)):\n    return 'replacement:'+value\ndef fresh():\n    return 'fresh'\nrouter=APIRouter()\n@router.get('/value')\n" + handler + "\n    return {'subject':subject}\n").getBytes(StandardCharsets.UTF_8));
        files.put("bootstrap.py", ("from fastapi import FastAPI\nfrom orders import router,original,replacement,new_guard,fresh\n" + program).getBytes(StandardCharsets.UTF_8));
        return files;
    }

    private Fixture fixture(String program) { return fixture(program, "first", false); }
    private Fixture fixture(String program, String application, boolean annotated) {
        Map<String, byte[]> files = sourceFiles(program, annotated);
        byte[] raw = files.get("orders.py");
        BusinessRelationFacts.Source source = new BusinessRelationFacts.Source();
        source.setFile("orders.py"); source.setSourceSha256(SourceEvidenceBundle.sha256(raw));
        source.setByteStart(new String(raw, StandardCharsets.UTF_8).indexOf("@router.get")); source.setByteEndExclusive(raw.length - 1);
        PythonAuthorizationFacts.Operation operation = new PythonAuthorizationFacts.Operation(); operation.setHandlerSource(source);
        Map<String, Object> initialization = new AuditPythonInitialization().check(operation, new ArrayList<String>(files.keySet()), files::get);
        assertEquals("PARTIAL", initialization.get("status"));
        List<Map<String, Object>> events = rows(scenario(initialization, "bootstrap.py"), "events");
        Map<String, Object> handler = events.stream().filter(event -> "FUNCTION_DEFINITION".equals(event.get("kind")) && "handler".equals(event.get("name"))).findFirst().get();
        Map<String, Object> binding = events.stream().filter(event -> "BINDING_WRITE".equals(event.get("kind")) && application.equals(event.get("name"))).findFirst().get();
        PythonAuthorizationFacts.Route route = new PythonAuthorizationFacts.Route();
        route.setHandlerSource(MAPPER.convertValue(handler.get("source"), BusinessRelationFacts.Source.class));
        Map<String, Object> assembly = new TreeMap<String, Object>(); assembly.put("applicationSource", binding.get("source")); route.setAssemblyBinding(assembly);
        Map<String, Object> control = AuditPythonInitializationControlState.project(initialization, route);
        Map<String, Object> result = AuditPythonRequestDependencies.project(initialization, control, route);
        assertEquals("PARTIAL", result.get("status"), String.valueOf(result.get("reasonCode")));
        return new Fixture(files, initialization, control, route, result);
    }

    private String selected(Fixture fixture, Map<String, Object> edge) {
        Object sequence = edge.get("selectedDefinitionSequence");
        if (sequence == null) return null;
        return String.valueOf(rows(scenario(fixture.initialization, "bootstrap.py"), "events").get(((Number) sequence).intValue()).get("name"));
    }
    private Map<String, Object> selectedEvent(Fixture fixture, Map<String, Object> edge) { return map(rows(scenario(fixture.initialization, "bootstrap.py"), "events").get(((Number) edge.get("selectedDefinitionSequence")).intValue()).get("source")); }
    private Map<String, Object> graph(Map<String, Object> result, String root) { return rows(scenario(result, root), "applicationGraphs").get(0); }
    private List<Map<String, Object>> edges(Map<String, Object> result) { return rows(graph(result, "bootstrap.py"), "dependencies"); }
    private Map<String, Object> scenario(Map<String, Object> result, String root) { return rows(result, "scenarios").stream().filter(row -> root.equals(row.get("rootFile"))).findFirst().get(); }
    private Map<String, Object> copy(Map<String, Object> raw) { return MAPPER.convertValue(raw, Map.class); }
    private Map<String, Object> map(Object raw) { return (Map<String, Object>) raw; }
    private List<Map<String, Object>> rows(Map<String, Object> parent, String key) { return (List<Map<String, Object>>) parent.get(key); }
    private static final class Fixture {
        final Map<String, byte[]> files; final Map<String, Object> initialization, control, result; final PythonAuthorizationFacts.Route route;
        Fixture(Map<String, byte[]> files, Map<String, Object> initialization, Map<String, Object> control, PythonAuthorizationFacts.Route route, Map<String, Object> result) {
            this.files = files; this.initialization = initialization; this.control = control; this.route = route; this.result = result;
        }
    }
}
