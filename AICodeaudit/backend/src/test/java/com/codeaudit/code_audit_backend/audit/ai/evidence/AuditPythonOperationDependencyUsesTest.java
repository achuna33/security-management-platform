package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonOperationDependencyUsesTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String QUERY = "select(orders).where(orders.c.id == order_id, orders.c.owner_id == %s)";

    @Test
    void actualOperationParameterAndExecutionReceiverJoinTheirOwnSelectedProviderBranches() {
        Fixture fixture = fixture("direct");
        Map<String, Object> user = operand(fixture, "user", "SELECTOR");
        assertEquals(Arrays.asList("id"), user.get("parameterPath"));
        assertTrue(bindings(user).stream().anyMatch(binding -> "replacement".equals(selected(fixture, binding))));
        assertEquals("db", selected(fixture, bindings(operand(fixture, "session", "EXECUTION_RECEIVER")).get(0)));
        assertFalse(bindings(user).stream().anyMatch(binding -> "guard".equals(selected(fixture, binding))));
        assertEquals("PARTIAL", fixture.result.get("status"));
        assertTrue(String.valueOf(fixture.result.get("reasonCodes")).contains("CREDENTIAL_VERIFICATION_UNRESOLVED"));
    }

    @Test
    void reassigningTheParameterBeforeQueryConstructionJoinsTheReplacementParameterNotTheOriginalName() {
        Fixture fixture = fixture("reassigned");
        Map<String, Object> other = operand(fixture, "other", "SELECTOR");
        assertTrue(String.valueOf(other.get("originDefinitionReference")).startsWith("assignment:"));
        assertFalse(rows(fixture.result, "operandUses").stream().anyMatch(use -> "user".equals(use.get("parameterName"))));
        assertTrue(bindings(other).stream().allMatch(binding -> "replacement".equals(selected(fixture, binding))));
        Map<String, Object> comparison = rows(other, "workerComparisons").get(0);
        assertEquals("REFUTED", comparison.get("relation"));
        assertEquals("user", comparison.get("candidateParameterName"));
    }

    @Test
    void queryConstructionCaptureIsNotReboundByALaterParameterReassignment() {
        Fixture fixture = fixture("captured-before-reassignment");
        Map<String, Object> user = operand(fixture, "user", "SELECTOR");
        assertEquals("SUPPORTED", rows(user, "workerComparisons").get(0).get("relation"));
        assertTrue(bindings(user).stream().anyMatch(binding -> "replacement".equals(selected(fixture, binding))));
        assertFalse(rows(fixture.result, "operandUses").stream().anyMatch(use -> "other".equals(use.get("parameterName"))));
    }

    @Test
    void localAliasKeepsItsParameterPathAndDefinitionReference() {
        Fixture fixture = fixture("alias");
        Map<String, Object> user = operand(fixture, "user", "SELECTOR");
        assertTrue(String.valueOf(user.get("originDefinitionReference")).startsWith("assignment:"));
        assertEquals("SUPPORTED", rows(user, "workerComparisons").get(0).get("relation"));
    }

    @Test
    void distinctBranchOriginsRemainSeparateInsteadOfUsingTheMergedSummary() {
        Fixture fixture = fixture("branch");
        assertEquals(2, ((Number) fixture.result.get("executionPathCount")).intValue());
        Map<String, Object> first = operand(fixture, "user", "SELECTOR");
        Map<String, Object> second = operand(fixture, "other", "SELECTOR");
        assertNotEquals(first.get("executionPathIndex"), second.get("executionPathIndex"));
        assertEquals("SUPPORTED", rows(first, "workerComparisons").get(0).get("relation"));
        assertEquals("REFUTED", rows(second, "workerComparisons").get(0).get("relation"));
    }

    @Test
    void annotatedAndDefaultDeclarationsJoinWithoutMistakingChildDependenciesForHandlerParameters() {
        Fixture fixture = fixture("annotated");
        Map<String, Object> user = operand(fixture, "user", "SELECTOR");
        assertTrue(bindings(user).stream().allMatch(binding -> String.valueOf(binding.get("dependencyReference")).startsWith("annotation:")));
        assertTrue(bindings(operand(fixture, "session", "EXECUTION_RECEIVER")).stream().allMatch(binding -> String.valueOf(binding.get("dependencyReference")).startsWith("initialization:")));
    }

    @Test
    void applicationsDoNotBorrowEachOthersSelectedFunction() {
        Fixture first = fixture("two-applications"), second = fixture("second-application");
        List<Map<String, Object>> firstBindings = bindings(operand(first, "user", "SELECTOR")), secondBindings = bindings(operand(second, "user", "SELECTOR"));
        assertEquals(1, firstBindings.size()); assertEquals(1, secondBindings.size());
        assertEquals("replacement", selected(first, firstBindings.get(0)));
        assertEquals("original", selected(second, secondBindings.get(0)));
        assertNotEquals(firstBindings.get(0).get("applicationCandidateId"), secondBindings.get(0).get("applicationCandidateId"));
    }

    @Test
    void unknownOriginDoesNotBorrowADependencyFromTheSameNamedExpression() {
        Fixture fixture = fixture("unknown");
        assertFalse(rows(fixture.result, "operandUses").stream().anyMatch(use -> "user".equals(use.get("parameterName"))));
        assertTrue(rows(fixture.result, "operandUses").stream().anyMatch(use -> "UNRESOLVED".equals(use.get("relation"))));
    }

    @Test
    void bindingDigestsRootSetsAndOperandLimitsCannotBeForged() {
        Fixture fixture = fixture("direct");
        Map<String, Object> requests = copy(fixture.requests); requests.put("declarationDigest", "forged");
        assertEquals("UNRESOLVED", project(fixture, fixture.control, requests).get("status"));
        requests = copy(fixture.requests); requests.put("scenarios", Collections.emptyList());
        assertEquals("UNRESOLVED", project(fixture, fixture.control, requests).get("status"));
        Map<String, Object> control = copy(fixture.control); control.put("sourceSha256", "forged");
        assertEquals("UNRESOLVED", project(fixture, control, fixture.requests).get("status"));
        control = copy(fixture.control);
        List<Map<String, Object>> inputs = rows(rows(control, "executionPaths").get(0), "operationInputs");
        while (inputs.size() <= 64) inputs.add(copy(inputs.get(0)));
        assertEquals("UNRESOLVED", project(fixture, control, fixture.requests).get("status"));
    }

    @Test
    void emptyExecutionPathSetIsNotAnUnreachableOrSafeProof() {
        Fixture fixture = fixture("direct");
        Map<String, Object> control = copy(fixture.control); control.put("executionPaths", Collections.emptyList());
        Map<String, Object> result = project(fixture, control, fixture.requests);
        assertEquals("PARTIAL", result.get("status"));
        assertEquals("NO_OBSERVED_EXECUTION_PATH_NOT_UNREACHABLE_OR_SAFE_PROOF", result.get("coverageReason"));
        assertTrue(rows(result, "operandUses").isEmpty());
    }

    @Test
    void sameParameterNameDoesNotMakeDifferentAttributePathsAgree() {
        Fixture fixture = fixture("direct");
        fixture.operation.getValueUses().get(0).getValueOrigin().setParameterPath(Arrays.asList("tenant_id"));
        Map<String, Object> result = project(fixture, fixture.control, fixture.requests);
        Map<String, Object> use = rows(result, "operandUses").stream().filter(candidate -> "user".equals(candidate.get("parameterName"))).findFirst().get();
        assertEquals("REFUTED", rows(use, "workerComparisons").get(0).get("relation"));
        assertEquals(Arrays.asList("id"), use.get("parameterPath"));
    }

    @Test
    void controlledSourcesAndFiniteRelationsCanBeExported() throws Exception {
        String directory = System.getProperty("authz.python.operation-uses.evidenceDir");
        for (String variant : Arrays.asList("direct", "reassigned", "captured-before-reassignment", "alias", "branch", "annotated", "two-applications", "unknown")) {
            Fixture fixture = fixture(variant);
            if (directory != null) {
                Path target = Paths.get(directory, variant); Files.createDirectories(target);
                for (Map.Entry<String, byte[]> file : fixture.files.entrySet()) Files.write(target.resolve(file.getKey()), file.getValue());
                MAPPER.writeValue(target.resolve("operation.json").toFile(), fixture.operation);
                MAPPER.writeValue(target.resolve("initialization.json").toFile(), fixture.initialization);
                MAPPER.writeValue(target.resolve("control.json").toFile(), fixture.control);
                MAPPER.writeValue(target.resolve("declarations.json").toFile(), fixture.declarations);
                MAPPER.writeValue(target.resolve("requests.json").toFile(), fixture.requests);
                MAPPER.writeValue(target.resolve("uses.json").toFile(), fixture.result);
            }
        }
    }

    private Fixture fixture(String variant) {
        String userParameter = "annotated".equals(variant) ? "user: Annotated[str,Depends(original)]" : "user=Depends(original)";
        String header = "from fastapi import APIRouter,Depends\nfrom typing import Annotated\nfrom sqlalchemy import select,Table,MetaData,Column,String\ndef guard():\n    return 'credential'\ndef original(token=Depends(guard)):\n    return token\ndef replacement():\n    return 'replacement'\ndef db():\n    return 'session'\norders=Table('orders',MetaData(),Column('id',String),Column('owner_id',String))\nrouter=APIRouter()\n@router.get('/orders/{order_id}')\ndef handler(order_id:str," + userParameter + ",session=Depends(db),other=Depends(replacement),flag:bool=False):\n";
        String expression = "alias".equals(variant) ? "actor.id" : "user.id";
        String query = String.format(QUERY, expression);
        String body = "";
        if ("reassigned".equals(variant)) body += "    user=other\n";
        if ("alias".equals(variant)) body += "    actor=user\n";
        if ("branch".equals(variant)) body += "    if flag:\n        user=other\n";
        if ("unknown".equals(variant)) body += "    user=unknown(user)\n";
        body += "    query=" + query + "\n";
        if ("captured-before-reassignment".equals(variant)) body += "    user=other\n";
        body += "    return session.execute(query)\n";
        String bootstrap = "from fastapi import FastAPI\nfrom orders import router,original,replacement\nfirst=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=replacement\n";
        if (Arrays.asList("two-applications", "second-application").contains(variant)) bootstrap += "second=FastAPI()\nsecond.include_router(router)\n";
        Fixture fixture = new Fixture(); fixture.files = new LinkedHashMap<String, byte[]>();
        fixture.files.put("orders.py", (header + body).getBytes(StandardCharsets.UTF_8)); fixture.files.put("bootstrap.py", bootstrap.getBytes(StandardCharsets.UTF_8));
        String source = header + body; byte[] bytes = fixture.files.get("orders.py");
        fixture.operation = new PythonAuthorizationFacts.Operation(); fixture.operation.setOperationId("operation:" + variant); fixture.operation.setResourceId("resource:orders"); fixture.operation.setApi("SELECT");
        fixture.operation.setHandlerSource(source(bytes, source.indexOf("@router"), bytes.length - 1, "FunctionDef"));
        fixture.operation.setQuerySource(source(bytes, source.indexOf(query), source.indexOf(query) + query.length(), "Call"));
        String execution = "session.execute(query)";
        fixture.operation.setSource(source(bytes, source.indexOf(execution), source.indexOf(execution) + execution.length(), "Call"));
        PythonAuthorizationFacts.ValueUse use = new PythonAuthorizationFacts.ValueUse();
        use.setSource(source(bytes, source.indexOf(expression), source.indexOf(expression) + expression.length(), "Attribute"));
        PythonAuthorizationFacts.ValueOrigin candidate = new PythonAuthorizationFacts.ValueOrigin(); candidate.setResolution("PARAMETER_PATH"); candidate.setParameterName("user"); candidate.setParameterPath(Arrays.asList("id")); use.setValueOrigin(candidate);
        fixture.operation.setValueUses(Arrays.asList(use));
        fixture.initialization = new AuditPythonInitialization().check(fixture.operation, new ArrayList<String>(fixture.files.keySet()), fixture.files::get);
        assertEquals("PARTIAL", fixture.initialization.get("status"));
        fixture.declarations = new AuditPythonDependencyDeclarations().check(fixture.operation, fixture.initialization, fixture.files::get);
        assertEquals("PARTIAL", fixture.declarations.get("status"));
        fixture.route = new PythonAuthorizationFacts.Route(); fixture.route.setHandlerSource(fixture.operation.getHandlerSource());
        List<Map<String, Object>> events = rows(scenario(fixture.initialization, "bootstrap.py"), "events");
        String application = "second-application".equals(variant) ? "second" : "first";
        Map<String, Object> binding = events.stream().filter(event -> "BINDING_WRITE".equals(event.get("kind")) && application.equals(event.get("name"))).findFirst().get();
        fixture.route.setAssemblyBinding(Collections.singletonMap("applicationSource", binding.get("source")));
        Map<String, Object> state = AuditPythonInitializationControlState.project(fixture.initialization, fixture.route);
        fixture.requests = AuditPythonRequestDependencies.project(fixture.initialization, state, fixture.route, fixture.declarations);
        assertEquals("PARTIAL", fixture.requests.get("status"));
        fixture.control = new AuditPythonOperationControl().check(fixture.operation, bytes);
        assertTrue(Arrays.asList("FINITE_HANDLER_PATH_RELATIONS", "PARTIAL").contains(fixture.control.get("status")), String.valueOf(fixture.control.get("reasonCode")));
        fixture.result = project(fixture, fixture.control, fixture.requests);
        assertEquals("PARTIAL", fixture.result.get("status"), String.valueOf(fixture.result.get("reasonCode")));
        return fixture;
    }

    private BusinessRelationFacts.Source source(byte[] bytes, int start, int end, String kind) { BusinessRelationFacts.Source result = new BusinessRelationFacts.Source(); result.setFile("orders.py"); result.setSourceSha256(SourceEvidenceBundle.sha256(bytes)); result.setByteStart(start); result.setByteEndExclusive(end); result.setNodeKind(kind); return result; }
    private Map<String, Object> project(Fixture fixture, Map<String, Object> control, Map<String, Object> requests) { return AuditPythonOperationDependencyUses.project(fixture.operation, fixture.route, control, fixture.initialization, fixture.declarations, requests); }
    private Map<String, Object> operand(Fixture fixture, String parameter, String role) { return rows(fixture.result, "operandUses").stream().filter(use -> parameter.equals(use.get("parameterName")) && role.equals(use.get("role"))).findFirst().get(); }
    private List<Map<String, Object>> bindings(Map<String, Object> use) { return rows(use, "dependencyBindings"); }
    private String selected(Fixture fixture, Map<String, Object> binding) { return String.valueOf(rows(scenario(fixture.initialization, String.valueOf(binding.get("rootFile"))), "events").get(((Number) binding.get("selectedDefinitionSequence")).intValue()).get("name")); }
    private Map<String, Object> scenario(Map<String, Object> result, String root) { return rows(result, "scenarios").stream().filter(value -> root.equals(value.get("rootFile"))).findFirst().get(); }
    private Map<String, Object> copy(Map<String, Object> value) { return MAPPER.convertValue(value, Map.class); }
    private List<Map<String, Object>> rows(Map<String, Object> value, String field) { return (List<Map<String, Object>>) value.get(field); }
    private static final class Fixture {
        Map<String, byte[]> files;
        PythonAuthorizationFacts.Operation operation;
        PythonAuthorizationFacts.Route route;
        Map<String, Object> initialization, declarations, control, requests, result;
    }
}
