package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonDependencyDeclarationsTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void annotatedReplacementUsesOnlyItsOwnAnnotatedChildren() {
        Fixture fixture = fixture("replacement", "first");
        List<Map<String, Object>> dependencies = edges(fixture);
        assertEquals(2, dependencies.size());
        assertEquals("replacement", selected(fixture, dependencies.get(0)));
        assertEquals("new_guard", selected(fixture, dependencies.get(1)));
        assertTrue(dependencies.stream().allMatch(edge -> String.valueOf(edge.get("dependencyReference")).startsWith("annotation:")));
        assertTrue(dependencies.stream().allMatch(edge -> edge.get("dependencySequence") == null));
        assertEquals(dependencies.get(0).get("dependencyReference"), dependencies.get(1).get("parentDependencyReference"));
        assertEquals("PARTIAL", fixture.request.get("status"));
        assertTrue(String.valueOf(fixture.request.get("reasonCodes")).contains("DEFERRED_RESOLUTION"));
    }

    @Test
    void originalDefaultOnlyContractIsNotReinterpretedAsAnnotated() {
        Fixture fixture = fixture("replacement", "first");
        Map<String, Object> old = AuditPythonRequestDependencies.project(fixture.initialization, fixture.control, fixture.route);
        assertEquals(AuditPythonRequestDependencies.VERSION, old.get("version"));
        assertTrue(rows(rows(scenario(old), "applicationGraphs").get(0), "dependencies").isEmpty());
    }

    @Test
    void annotationsCaptureTheirOriginalDefinitionInsteadOfTheLaterSameNamedOverrideKey() {
        Fixture fixture = fixture("redefined-key", "first");
        assertEquals("original", selected(fixture, edges(fixture).get(0)));
        assertEquals("old_guard", selected(fixture, edges(fixture).get(1)));
    }

    @Test
    void replacementKeyIsNotRecursivelyLookedUpAndChildrenCanBeOverridden() {
        Fixture sameNode = fixture("replacement-key", "first");
        assertEquals("replacement", selected(sameNode, edges(sameNode).get(0)));
        Fixture child = fixture("child-override", "first");
        assertEquals("fresh", selected(child, edges(child).get(1)));
    }

    @Test
    void eachApplicationKeepsItsOwnAnnotatedProviderGraph() {
        Fixture first = fixture("two-applications", "first");
        Fixture second = fixture("two-applications", "second");
        assertEquals("replacement", selected(first, edges(first).get(0)));
        assertEquals("original", selected(second, edges(second).get(0)));
    }

    @Test
    void futureAnnotationsAndUnknownMetadataCannotAcquireEagerSelection() {
        for (String variant : Arrays.asList("future", "unknown-metadata", "conflict")) {
            Fixture fixture = fixture(variant, "first");
            assertEquals(1, edges(fixture).size(), variant);
            assertNull(edges(fixture).get(0).get("selectedDefinitionSequence"), variant);
            assertTrue(String.valueOf(edges(fixture).get(0).get("resolution")).startsWith("REQUEST_"), variant);
        }
    }

    @Test
    void declarationDigestRootsAndFrozenSourceCannotBeForged() {
        Fixture fixture = fixture("replacement", "first");
        Map<String, Object> forged = MAPPER.convertValue(fixture.declarations, Map.class);
        forged.put("initializationDigest", "forged");
        assertEquals("UNRESOLVED", AuditPythonRequestDependencies.project(fixture.initialization, fixture.control, fixture.route, forged).get("status"));
        forged = MAPPER.convertValue(fixture.declarations, Map.class);
        forged.put("scenarios", Collections.emptyList());
        assertEquals("UNRESOLVED", AuditPythonRequestDependencies.project(fixture.initialization, fixture.control, fixture.route, forged).get("status"));
        assertEquals("UNRESOLVED", new AuditPythonDependencyDeclarations().check(fixture.operation, fixture.initialization, file -> new byte[0]).get("status"));
    }

    @Test
    void controlledAnnotatedSourcesAndBindingsCanBeExported() throws Exception {
        String directory = System.getProperty("authz.python.declarations.evidenceDir");
        for (String variant : Arrays.asList("replacement", "replacement-key", "child-override", "redefined-key", "two-applications", "future", "unknown-metadata", "conflict")) {
            Fixture fixture = fixture(variant, "first");
            if (directory != null) {
                Path target = Paths.get(directory, variant); Files.createDirectories(target);
                for (Map.Entry<String, byte[]> file : fixture.files.entrySet()) Files.write(target.resolve(file.getKey()), file.getValue());
                MAPPER.writeValue(target.resolve("initialization.json").toFile(), fixture.initialization);
                MAPPER.writeValue(target.resolve("declarations.json").toFile(), fixture.declarations);
                MAPPER.writeValue(target.resolve("request.json").toFile(), fixture.request);
            }
        }
    }

    static Map<String, byte[]> sources(String variant) {
        String header = "from fastapi import APIRouter,Depends,Security\nfrom typing import Annotated\ndef old_guard():\n    return 'old-guard'\ndef new_guard():\n    return 'new-guard'\ndef original(value: Annotated[str,Depends(old_guard)]):\n    return 'original:'+value\ndef replacement(value: Annotated[str,Security(new_guard,scopes=['read'])]):\n    return 'replacement:'+value\ndef fresh():\n    return 'fresh'\nrouter=APIRouter()\n@router.get('/value')\n";
        String parameter = "subject: Annotated[str,Depends(original)]";
        if ("future".equals(variant)) header = "from __future__ import annotations\n" + header;
        if ("unknown-metadata".equals(variant)) parameter = "subject: Annotated[str,unknown(),Depends(original)]";
        if ("conflict".equals(variant)) parameter += "=Depends(original)";
        String program = "from fastapi import FastAPI\nfrom orders import router,original,replacement,new_guard,fresh\nfirst=FastAPI()\nfirst.include_router(router)\n";
        if ("two-applications".equals(variant)) program += "second=FastAPI()\nsecond.include_router(router)\n";
        if ("redefined-key".equals(variant)) program += "def original():\n    return 'later'\n";
        program += "first.dependency_overrides[original]=replacement\n";
        if ("replacement-key".equals(variant)) program += "first.dependency_overrides[replacement]=fresh\n";
        if ("child-override".equals(variant)) program += "first.dependency_overrides[new_guard]=fresh\n";
        Map<String, byte[]> result = new LinkedHashMap<String, byte[]>();
        result.put("orders.py", (header + "def handler(" + parameter + "):\n    return {'subject':subject}\n").getBytes(StandardCharsets.UTF_8));
        result.put("bootstrap.py", program.getBytes(StandardCharsets.UTF_8));
        return result;
    }

    private Fixture fixture(String variant, String application) {
        Fixture fixture = new Fixture(); fixture.files = sources(variant);
        byte[] raw = fixture.files.get("orders.py");
        BusinessRelationFacts.Source source = new BusinessRelationFacts.Source();
        source.setFile("orders.py"); source.setSourceSha256(SourceEvidenceBundle.sha256(raw));
        source.setByteStart(new String(raw, StandardCharsets.UTF_8).indexOf("@router.get")); source.setByteEndExclusive(raw.length - 1);
        fixture.operation = new PythonAuthorizationFacts.Operation(); fixture.operation.setHandlerSource(source);
        fixture.initialization = new AuditPythonInitialization().check(fixture.operation, new ArrayList<String>(fixture.files.keySet()), fixture.files::get);
        assertEquals("PARTIAL", fixture.initialization.get("status"));
        List<Map<String, Object>> events = rows(scenario(fixture.initialization), "events");
        Map<String, Object> handler = events.stream().filter(event -> "FUNCTION_DEFINITION".equals(event.get("kind")) && "handler".equals(event.get("name"))).findFirst().get();
        Map<String, Object> binding = events.stream().filter(event -> "BINDING_WRITE".equals(event.get("kind")) && application.equals(event.get("name"))).findFirst().get();
        fixture.route = new PythonAuthorizationFacts.Route(); fixture.route.setHandlerSource(MAPPER.convertValue(handler.get("source"), BusinessRelationFacts.Source.class));
        Map<String, Object> assembly = new TreeMap<String, Object>(); assembly.put("applicationSource", binding.get("source")); fixture.route.setAssemblyBinding(assembly);
        fixture.control = AuditPythonInitializationControlState.project(fixture.initialization, fixture.route);
        fixture.declarations = new AuditPythonDependencyDeclarations().check(fixture.operation, fixture.initialization, fixture.files::get);
        assertEquals("PARTIAL", fixture.declarations.get("status"), String.valueOf(fixture.declarations.get("reasonCode")));
        fixture.request = AuditPythonRequestDependencies.project(fixture.initialization, fixture.control, fixture.route, fixture.declarations);
        assertEquals("PARTIAL", fixture.request.get("status"), String.valueOf(fixture.request.get("reasonCode")));
        return fixture;
    }

    private String selected(Fixture fixture, Map<String, Object> edge) { return String.valueOf(rows(scenario(fixture.initialization), "events").get(((Number) edge.get("selectedDefinitionSequence")).intValue()).get("name")); }
    private List<Map<String, Object>> edges(Fixture fixture) { return rows(rows(scenario(fixture.request), "applicationGraphs").get(0), "dependencies"); }
    private Map<String, Object> scenario(Map<String, Object> result) { return rows(result, "scenarios").stream().filter(value -> "bootstrap.py".equals(value.get("rootFile"))).findFirst().get(); }
    private List<Map<String, Object>> rows(Map<String, Object> parent, String key) { return (List<Map<String, Object>>) parent.get(key); }
    private static final class Fixture {
        Map<String, byte[]> files;
        Map<String, Object> initialization, control, declarations, request;
        PythonAuthorizationFacts.Operation operation;
        PythonAuthorizationFacts.Route route;
    }
}
