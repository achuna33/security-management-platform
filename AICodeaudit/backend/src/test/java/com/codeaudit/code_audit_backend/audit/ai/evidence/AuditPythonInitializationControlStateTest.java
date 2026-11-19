package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonInitializationControlStateTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void applicationsKeepSeparateOverridesAndRouteSourceBinding() {
        Map<String, byte[]> files = files(programs().get("two-applications"));
        Map<String, Object> initialization = initialization(files);
        Map<String, Object> selected = scenario(initialization, "bootstrap.py");
        Map<String, Object> assignment = rows(selected, "events").stream().filter(event -> "BINDING_WRITE".equals(event.get("kind")) && "first".equals(event.get("name"))).findFirst().get();
        PythonAuthorizationFacts.Route route = route();
        route.setAssemblyBinding(Collections.singletonMap("applicationSource", assignment.get("source")));
        Map<String, Object> state = scenario(AuditPythonInitializationControlState.project(initialization, route), "bootstrap.py");
        List<Map<String, Object>> applications = instances(state, "FastAPI");
        assertEquals(2, applications.size()); assertEquals(1, writes(applications.get(0)).size()); assertEquals(0, writes(applications.get(1)).size());
        assertEquals(Collections.singletonList(applications.get(0).get("candidateId")), state.get("routeApplicationCandidateIds"));
        assertNotEquals(applications.get(0).get("candidateId"), applications.get(1).get("candidateId"));
    }

    @Test
    void includeRecordsCallTimeStateWithoutClaimingProviderDictionaryCopy() {
        Map<String, Object> before = bootstrap(programs().get("write-before-include"));
        Map<String, Object> after = bootstrap(programs().get("write-after-include"));
        assertEquals(1, rows(map(rows(before, "includeCalls").get(0).get("parentStateAtCall")), "lastObservedWrites").size());
        assertEquals(0, rows(map(rows(after, "includeCalls").get(0).get("parentStateAtCall")), "lastObservedWrites").size());
        assertEquals(1, writes(instances(before, "FastAPI").get(0)).size());
        assertEquals(1, writes(instances(after, "FastAPI").get(0)).size());
        assertEquals("OBSERVED_INCLUDE_CALL_NOT_OVERRIDE_COPY_OR_EFFECTIVE_PROVIDER_BINDING", rows(after, "includeCalls").get(0).get("resolution"));
    }

    @Test
    void lastWriteClearAndPopAreObservedTransformsNotControlAbsenceProof() {
        Map<String, Object> last = bootstrap(programs().get("last-write"));
        Map<String, Object> application = instances(last, "FastAPI").get(0);
        assertEquals("replacement", map(writes(application).get(0).get("value")).get("name"));
        assertEquals(2, rows(last, "controlMutations").size());
        for (String name : Arrays.asList("clear", "pop")) {
            Map<String, Object> state = bootstrap(programs().get(name));
            Map<String, Object> snapshot = map(instances(state, "FastAPI").get(0).get("stateAtObservedPrefixEnd"));
            assertTrue(rows(snapshot, "lastObservedWrites").isEmpty());
            assertTrue(((List<?>) state.get("reasonCodes")).contains("CONTROL_STATE_ROUTE_APPLICATION_BINDING_UNRESOLVED"));
        }
    }

    @Test
    void unknownUpdateCannotLeaveEarlierValueAsCurrentKnownLastWrite() {
        Map<String, Object> state = bootstrap(programs().get("unknown-update"));
        Map<String, Object> snapshot = map(instances(state, "FastAPI").get(0).get("stateAtObservedPrefixEnd"));
        assertTrue(rows(snapshot, "lastObservedWrites").isEmpty());
        assertEquals(1, ((List<?>) snapshot.get("unknownMutationSequences")).size());
        assertTrue(((List<?>) state.get("reasonCodes")).contains("OVERRIDE_CALL_TRANSFORM_UNRESOLVED:update"));
    }

    @Test
    void explicitFactoryCallsAndParameterAliasesDoNotMergeApplications() {
        Map<String, Object> state = bootstrap(programs().get("factory-two-calls"));
        List<Map<String, Object>> applications = instances(state, "FastAPI");
        assertEquals(2, applications.size());
        assertEquals(1, writes(applications.get(0)).size()); assertEquals(0, writes(applications.get(1)).size());
        assertNotEquals(applications.get(0).get("candidateId"), applications.get(1).get("candidateId"));
        Map<String, Object> alias = bootstrap(programs().get("parameter-and-dictionary-alias"));
        assertEquals(1, writes(instances(alias, "FastAPI").get(0)).size());
    }

    @Test
    void rootsAndPrefixesRemainIsolatedAndDoNotGuessLaterWrites() {
        Map<String, byte[]> files = files(programs().get("write-after-include"));
        files.put("other.py", "import bootstrap\n".getBytes(StandardCharsets.UTF_8));
        Map<String, Object> result = AuditPythonInitializationControlState.project(initialization(files), route());
        assertNotEquals(instances(scenario(result, "bootstrap.py"), "FastAPI").get(0).get("candidateId"),
                instances(scenario(result, "other.py"), "FastAPI").get(0).get("candidateId"));
        Map<String, Object> prefix = bootstrap("first=FastAPI()\nif dynamic:\n    first.dependency_overrides[original]=replacement\nfirst.include_router(router)\n");
        assertEquals(Boolean.TRUE, prefix.get("prefixOnly")); assertTrue(rows(prefix, "includeCalls").isEmpty());
        assertTrue(((List<?>) prefix.get("reasonCodes")).contains("CONTROL_STATE_PREFIX_ONLY_NOT_FINAL_CONFIGURATION"));
    }

    @Test
    void externalLookalikeConstructorsCannotBorrowFastApiCandidateIdentity() {
        Map<String, byte[]> files = files("first=FastAPI()\nfirst.dependency_overrides[original]=replacement\n");
        files.put("bootstrap.py", new String(files.get("bootstrap.py"), StandardCharsets.UTF_8).replace("from fastapi import FastAPI", "from unrelated import FastAPI").getBytes(StandardCharsets.UTF_8));
        Map<String, Object> state = scenario(AuditPythonInitializationControlState.project(initialization(files), route()), "bootstrap.py");
        assertTrue(instances(state, "FastAPI").isEmpty()); assertTrue(rows(state, "controlMutations").isEmpty());
    }

    @Test
    void malformedEventSequenceAndMissingInitializationCannotAcquireStateQualification() {
        assertEquals("UNRESOLVED", AuditPythonInitializationControlState.project(null, route()).get("status"));
        Map<String, Object> initialization = initialization(files("first=FastAPI()\n"));
        rows(scenario(initialization, "bootstrap.py"), "events").get(0).put("sequence", 9);
        assertEquals("CONTROL_STATE_INPUT_INVALID_OR_LIMIT", AuditPythonInitializationControlState.project(initialization, route()).get("reasonCode"));
    }

    @Test
    void repeatedMountsAndPresentationLimitsFailExplicitlyInsteadOfDroppingState() {
        StringBuilder program = new StringBuilder("first=FastAPI()\n");
        for (int index = 0; index < 129; index++) program.append("first.include_router(router)\n");
        Map<String, Object> state = AuditPythonInitializationControlState.project(initialization(files(program.toString())), route());
        assertEquals("UNRESOLVED", state.get("status"));
        assertEquals("CONTROL_STATE_INPUT_INVALID_OR_LIMIT", state.get("reasonCode"));
    }

    @Test
    void compactStateReferencesFullInitializationWithoutDuplicatingModulesOrLosingEvidence() {
        Map<String, Object> initialization = initialization(files(programs().get("two-applications")));
        Map<String, Object> state = AuditPythonInitializationControlState.project(initialization, route());
        assertEquals(AuditRunContext.digest(initialization), state.get("initializationDigest"));
        assertEquals("OBSERVATION_ONLY_INITIAL_FRAMEWORK_AND_EXTERNAL_STATE_UNRESOLVED", state.get("stateCompleteness"));
        assertEquals(Boolean.TRUE, state.get("candidateIdsAreLocalToInitializationDigest"));
        assertFalse(state.containsKey("moduleSources")); assertTrue(((String) state.get("eventReferenceContract")).contains("events[sequence]"));
        Map<String, Object> root = scenario(state, "bootstrap.py");
        List<Map<String, Object>> events = rows(scenario(initialization, "bootstrap.py"), "events");
        for (Map<String, Object> candidate : rows(root, "candidateInstances")) {
            int sequence = ((Number) candidate.get("constructorSequence")).intValue();
            assertEquals("CALL_CANDIDATE", events.get(sequence).get("kind"));
            assertNotNull(events.get(sequence).get("source"));
        }
        assertFalse(rows(initialization, "moduleSources").isEmpty());
    }

    @Test
    void controlledProgramsExportExactSourcesAndProjectedStatesForFrameworkBehaviorPairing() throws Exception {
        String destination = System.getProperty("authz.python.control-state.evidenceDir");
        for (Map.Entry<String, String> program : programs().entrySet()) {
            Map<String, byte[]> files = files(program.getValue());
            Map<String, Object> state = AuditPythonInitializationControlState.project(initialization(files), route());
            assertEquals("PARTIAL", state.get("status"), program.getKey());
            assertEquals(AuditPythonInitializationControlState.BOUNDARY, state.get("boundary"));
            if (destination != null) {
                Path directory = Paths.get(destination, program.getKey()); Files.createDirectories(directory.resolve("project"));
                for (Map.Entry<String, byte[]> file : files.entrySet()) Files.write(directory.resolve("project").resolve(file.getKey()), file.getValue(), StandardOpenOption.CREATE_NEW);
                MAPPER.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("control-state.json").toFile(), state);
            }
        }
    }

    private static Map<String, String> programs() {
        Map<String, String> result = new LinkedHashMap<String, String>();
        result.put("two-applications", "first=FastAPI()\nsecond=FastAPI()\nfirst.include_router(router)\nsecond.include_router(router)\nfirst.dependency_overrides[original]=replacement\n");
        result.put("write-before-include", "first=FastAPI()\nfirst.dependency_overrides[original]=replacement\nfirst.include_router(router)\n");
        result.put("write-after-include", "first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=replacement\n");
        result.put("last-write", "first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=original\nfirst.dependency_overrides[original]=replacement\n");
        result.put("clear", "first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=replacement\nfirst.dependency_overrides.clear()\n");
        result.put("pop", "first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=replacement\nfirst.dependency_overrides.pop(original)\n");
        result.put("unknown-update", "first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=original\nfirst.dependency_overrides.update({original:replacement})\n");
        result.put("factory-two-calls", "def factory():\n    application=FastAPI()\n    application.include_router(router)\n    return application\nfirst=factory()\nsecond=factory()\nfirst.dependency_overrides[original]=replacement\n");
        result.put("parameter-and-dictionary-alias", "first=FastAPI()\nfirst.include_router(router)\ndef configure(target):\n    controls=target.dependency_overrides\n    controls[original]=replacement\nconfigure(first)\n");
        return result;
    }

    private static Map<String, byte[]> files(String program) {
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        files.put("orders.py", ("from fastapi import APIRouter,Depends\ndef original():\n    return 'original'\ndef replacement():\n    return 'replacement'\nrouter=APIRouter()\n@router.get('/value')\ndef handler(subject=Depends(original)):\n    return {'subject':subject}\n").getBytes(StandardCharsets.UTF_8));
        files.put("bootstrap.py", ("from fastapi import FastAPI\nfrom orders import router,original,replacement\n" + program).getBytes(StandardCharsets.UTF_8));
        return files;
    }

    private static Map<String, Object> initialization(Map<String, byte[]> files) {
        byte[] raw = files.get("orders.py"); BusinessRelationFacts.Source source = new BusinessRelationFacts.Source();
        source.setFile("orders.py"); source.setSourceSha256(SourceEvidenceBundle.sha256(raw));
        source.setByteStart(new String(raw, StandardCharsets.UTF_8).indexOf("@router.get")); source.setByteEndExclusive(raw.length - 1);
        PythonAuthorizationFacts.Operation operation = new PythonAuthorizationFacts.Operation(); operation.setHandlerSource(source);
        Map<String, Object> result = new AuditPythonInitialization().check(operation, new ArrayList<String>(files.keySet()), files::get);
        assertEquals("PARTIAL", result.get("status")); return result;
    }

    private static PythonAuthorizationFacts.Route route() { return new PythonAuthorizationFacts.Route(); }
    private static Map<String, Object> bootstrap(String program) { return scenario(AuditPythonInitializationControlState.project(initialization(files(program)), route()), "bootstrap.py"); }
    private static Map<String, Object> scenario(Map<String, Object> result, String root) { return rows(result, "scenarios").stream().filter(row -> root.equals(row.get("rootFile"))).findFirst().get(); }
    private static List<Map<String, Object>> instances(Map<String, Object> scenario, String constructor) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> candidate : rows(scenario, "candidateInstances")) if (constructor.equals(candidate.get("constructor"))) result.add(candidate);
        return result;
    }
    private static List<Map<String, Object>> writes(Map<String, Object> candidate) { return rows(map(candidate.get("stateAtObservedPrefixEnd")), "lastObservedWrites"); }
    private static Map<String, Object> map(Object raw) { return (Map<String, Object>) raw; }
    private static List<Map<String, Object>> rows(Map<String, Object> parent, String key) { return (List<Map<String, Object>>) parent.get(key); }
}
