package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonFactPresentationTest {
    @Test
    void identicalFullFactsAreStoredOnceWithDigestReferencesWithoutChangingFrozenScope() {
        AuditScopeDefinition scope = scope(AuditPythonAuthorizationPlanner.VERSION, fact("bootstrap.py"), fact("bootstrap.py"));
        String before = AuditRunContext.digest(scope);
        Map<String, Object> presented = (Map<String, Object>) AuditPythonFactPresentation.flow(scope);
        assertEquals(before, AuditRunContext.digest(scope));
        assertEquals(AuditPythonFactPresentation.VERSION, presented.get("factPresentationVersion"));
        Map<String, Object> table = (Map<String, Object>) presented.get("sourceFactTable"); assertEquals(1, table.size());
        for (Map<String, Object> observation : (List<Map<String, Object>>) presented.get("observations")) {
            Map<String, Object> pointer = (Map<String, Object>) observation.get("pythonInitializationRecheck");
            assertEquals(fact("bootstrap.py"), table.get(pointer.get("sourceFactRef")));
            assertEquals(pointer.get("sourceFactDigest"), AuditRunContext.digest(table.get(pointer.get("sourceFactRef"))));
        }
        table.clear();
        assertEquals(before, AuditRunContext.digest(scope));
    }

    @Test
    void differentRootsOrUnknownFactsAreNotMergedOrDropped() {
        AuditScopeDefinition scope = scope(AuditPythonAuthorizationPlanner.VERSION, fact("first.py"), fact("second.py"));
        assertSame(scope, AuditPythonFactPresentation.flow(scope));
        Map<String, Object> unavailable = new TreeMap<String, Object>(fact("first.py")); unavailable.put("status", "UNRESOLVED");
        scope = scope(AuditPythonAuthorizationPlanner.VERSION, unavailable, unavailable);
        assertSame(scope, AuditPythonFactPresentation.flow(scope));
    }

    @Test
    void legacyConsumer13AndNonPythonFlowsRetainTheirOriginalPresentationObject() {
        for (String contract : Arrays.asList(AuditPythonAuthorizationPlanner.INITIALIZATION_VERSION, AuditPythonAuthorizationPlanner.DISCOVERY_VERSION, "node/1")) {
            AuditScopeDefinition scope = scope(contract, fact("bootstrap.py"), fact("bootstrap.py"));
            assertSame(scope, AuditPythonFactPresentation.flow(scope));
        }
    }

    @Test
    void actualConsumer14RetainsItsSameInputReferencePresentationContract() {
        AuditScopeDefinition scope = scope(AuditPythonAuthorizationPlanner.CONTROL_STATE_VERSION, fact("bootstrap.py"), fact("bootstrap.py"));
        Map<String, Object> presented = new ObjectMapper().convertValue(AuditPythonFactPresentation.flow(scope), Map.class);
        assertEquals(AuditPythonFactPresentation.VERSION, presented.get("factPresentationVersion"));
        assertEquals(1, ((Map<?, ?>) presented.get("sourceFactTable")).size());
    }

    @Test
    void equalityIncludesAssumptionsAndFullSourcesNotJustVersionOrRoot() {
        Map<String, Object> changed = new TreeMap<String, Object>(fact("bootstrap.py"));
        changed.put("reasonCodes", Arrays.asList("ADDITIONAL_UNKNOWN"));
        AuditScopeDefinition scope = scope(AuditPythonAuthorizationPlanner.VERSION, fact("bootstrap.py"), changed);
        assertSame(scope, AuditPythonFactPresentation.flow(scope));
    }

    private static Map<String, Object> fact(String root) {
        Map<String, Object> fact = new TreeMap<String, Object>(); fact.put("version", AuditPythonInitialization.VERSION); fact.put("status", "PARTIAL");
        fact.put("scenarios", Arrays.asList(Collections.singletonMap("rootFile", root))); fact.put("moduleSources", Arrays.asList(Collections.singletonMap("file", root)));
        fact.put("reasonCodes", Arrays.asList("ROOT_IS_ONLY_A_HYPOTHESIS")); return fact;
    }

    @Test
    void identicalOtherRecheckFactsAreLosslesslySharedOnlyForConsumer16() {
        for (String contract : Arrays.asList(AuditPythonAuthorizationPlanner.REQUEST_VERSION, AuditPythonAuthorizationPlanner.DECLARATION_VERSION, AuditPythonAuthorizationPlanner.VERSION)) {
            AuditScopeDefinition scope = scope(contract, fact("bootstrap.py"), fact("bootstrap.py"));
            Map<String, Object> recheck = new TreeMap<String, Object>();
            recheck.put("version", "fixture-dependency/1"); recheck.put("status", "UNRESOLVED");
            recheck.put("reasonCodes", Arrays.asList("UNKNOWN_REMAINS_UNKNOWN")); recheck.put("sources", Arrays.asList("full-source-metadata"));
            for (Map<String, Object> observation : scope.getObservations()) observation.put("pythonDependencyRecheck", recheck);
            String before = AuditRunContext.digest(scope);
            Map<String, Object> presented = new ObjectMapper().convertValue(AuditPythonFactPresentation.flow(scope), Map.class);
            List<Map<String, Object>> observations = (List<Map<String, Object>>) presented.get("observations");
            if (AuditPythonAuthorizationPlanner.REQUEST_VERSION.equals(contract)) {
                assertEquals(AuditPythonFactPresentation.VERSION, presented.get("factPresentationVersion"));
                assertEquals(recheck, observations.get(0).get("pythonDependencyRecheck"));
            } else {
                assertEquals(AuditPythonFactPresentation.DECLARATION_VERSION, presented.get("factPresentationVersion"));
                Map<String, Object> pointer = (Map<String, Object>) observations.get(0).get("pythonDependencyRecheck");
                Map<String, Object> table = (Map<String, Object>) presented.get("sourceFactTable");
                assertEquals(recheck, table.get(pointer.get("sourceFactRef")));
                assertEquals("UNRESOLVED", pointer.get("status"));
            }
            assertEquals(before, AuditRunContext.digest(scope));
        }
    }

    @Test
    void identicalBoundDeclarationsUseVersion2WithoutChangingTheFrozenScope() {
        AuditScopeDefinition scope = scope(AuditPythonAuthorizationPlanner.VERSION, fact("bootstrap.py"), fact("bootstrap.py"));
        Map<String, Object> declarations = new TreeMap<String, Object>();
        declarations.put("version", AuditPythonDependencyDeclarations.VERSION); declarations.put("status", "PARTIAL");
        declarations.put("initializationDigest", AuditRunContext.digest(fact("bootstrap.py")));
        declarations.put("annotationEvaluationHypothesis", "EAGER_ONLY_DEFERRED_UNRESOLVED");
        for (Map<String, Object> observation : scope.getObservations()) observation.put("pythonDependencyDeclarationRecheck", declarations);
        String before = AuditRunContext.digest(scope);
        Map<String, Object> presented = new ObjectMapper().convertValue(AuditPythonFactPresentation.flow(scope), Map.class);
        assertEquals(AuditPythonFactPresentation.DECLARATION_VERSION, presented.get("factPresentationVersion"));
        Map<String, Object> table = (Map<String, Object>) presented.get("sourceFactTable"); assertEquals(2, table.size());
        for (Map<String, Object> observation : (List<Map<String, Object>>) presented.get("observations")) {
            Map<String, Object> pointer = (Map<String, Object>) observation.get("pythonDependencyDeclarationRecheck");
            assertEquals(declarations, table.get(pointer.get("sourceFactRef")));
            assertEquals(pointer.get("sourceFactDigest"), AuditRunContext.digest(table.get(pointer.get("sourceFactRef"))));
        }
        assertEquals(before, AuditRunContext.digest(scope));
    }

    @Test
    void consumer15RetainsVersion1AndWrongDeclarationBindingsAreNotShared() {
        for (String contract : Arrays.asList(AuditPythonAuthorizationPlanner.REQUEST_VERSION, AuditPythonAuthorizationPlanner.DECLARATION_VERSION, AuditPythonAuthorizationPlanner.VERSION)) {
            AuditScopeDefinition scope = scope(contract, fact("bootstrap.py"), fact("bootstrap.py"));
            Map<String, Object> declarations = new TreeMap<String, Object>(); declarations.put("version", AuditPythonDependencyDeclarations.VERSION);
            declarations.put("status", "PARTIAL"); declarations.put("initializationDigest", "wrong");
            for (Map<String, Object> observation : scope.getObservations()) observation.put("pythonDependencyDeclarationRecheck", declarations);
            Map<String, Object> presented = new ObjectMapper().convertValue(AuditPythonFactPresentation.flow(scope), Map.class);
            assertEquals(AuditPythonFactPresentation.VERSION, presented.get("factPresentationVersion"));
            assertEquals(1, ((Map<?, ?>) presented.get("sourceFactTable")).size());
        }
    }

    private static AuditScopeDefinition scope(String contract, Map<String, Object> first, Map<String, Object> second) {
        AuditScopeDefinition scope = new AuditScopeDefinition();
        for (Map<String, Object> fact : Arrays.asList(first, second)) {
            Map<String, Object> observation = new TreeMap<String, Object>(); observation.put("sourceContract", contract); observation.put("pythonInitializationRecheck", fact);
            scope.getObservations().add(observation);
        }
        return scope;
    }
}
