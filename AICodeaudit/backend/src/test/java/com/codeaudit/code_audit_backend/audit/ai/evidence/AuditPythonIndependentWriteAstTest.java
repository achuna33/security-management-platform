package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonIndependentWriteAstTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void independentlyEnumeratesAllWritesAndLastLiteralFieldWithParameterAliasOrigin() {
        Sample sample = sample();
        Map<String, Object> result = new AuditPythonIndependentWriteAst().check(sample.operation, sample.bytes());
        assertEquals(AuditPythonIndependentWriteAst.MATCHED, result.get("status"));
        assertEquals(2, rows(result, "calls").size()); assertEquals(2, rows(result, "writes").size());
        assertEquals(1, rows(result, "effectiveLiteralWrites").get(0).get("writeIndex"));
        Map<?, ?> origin = (Map<?, ?>) rows(result, "writes").get(0).get("origin");
        assertEquals("PARAMETER_SYNTAX_ORIGIN", origin.get("resolution"));
        assertEquals("user", origin.get("parameterName")); assertEquals(Collections.singletonList("id"), origin.get("path"));
        assertEquals(1, ((List<?>) origin.get("bindings")).size());
        assertNotNull(result.get("scriptSha256")); assertNotNull(result.get("parserVersion"));
        assertTrue(result.get("boundary").toString().contains("NOT_RUNTIME_SQL_IDENTITY_INSTANCE_POLICY_CONTROL_OR_COMMIT_PROOF"));
    }

    @Test
    void selfConsistentFieldDeletionCannotAttestCompleteEnumeration() {
        Sample sample = sample(); rows(sample.operation.getWriteBindings(), "writes").remove(0);
        assertEquals(AuditPythonIndependentWriteAst.MISMATCH, new AuditPythonIndependentWriteAst().check(sample.operation, sample.bytes()).get("status"));
    }

    @Test
    void selfConsistentCallDeletionCannotAttestCompleteEnumeration() {
        Sample sample = sample(); rows(sample.operation.getWriteBindings(), "calls").remove(1);
        rows(sample.operation.getWriteBindings(), "writes").remove(1);
        assertEquals(AuditPythonIndependentWriteAst.MISMATCH, new AuditPythonIndependentWriteAst().check(sample.operation, sample.bytes()).get("status"));
    }

    @Test
    void literalFieldMislabelCannotBorrowAnotherSourceRange() {
        Sample sample = sample(); rows(sample.operation.getWriteBindings(), "writes").get(0).put("fieldName", "tenant_id");
        assertEquals(AuditPythonIndependentWriteAst.MISMATCH, new AuditPythonIndependentWriteAst().check(sample.operation, sample.bytes()).get("status"));
    }

    @Test
    void reducedQueryAnchorCannotHideLaterActualExecuteArgument() {
        Sample sample = sample();
        BusinessRelationFacts.Source inner = mapper.convertValue(rows(sample.operation.getWriteBindings(), "calls").get(0).get("source"), BusinessRelationFacts.Source.class);
        sample.operation.setQuerySource(inner);
        rows(sample.operation.getWriteBindings(), "calls").remove(1); rows(sample.operation.getWriteBindings(), "writes").remove(1);
        Map<String, Object> result = new AuditPythonIndependentWriteAst().check(sample.operation, sample.bytes());
        assertEquals(AuditPythonIndependentWriteAst.MISMATCH, result.get("status"));
        assertEquals("EXECUTION_QUERY_ANCHOR_MISMATCH", result.get("reasonCode"));
    }

    @Test
    void parameterPathClaimMustAgreeWithIndependentDefinitionTrace() {
        Sample sample = sample(); PythonAuthorizationFacts.ValueOrigin origin = new PythonAuthorizationFacts.ValueOrigin();
        origin.setResolution("PARAMETER_PATH"); origin.setParameterName("owner_id"); origin.setParameterPath(Collections.emptyList());
        sample.operation.getValueUses().get(0).setValueOrigin(origin);
        assertEquals(AuditPythonIndependentWriteAst.MISMATCH, new AuditPythonIndependentWriteAst().check(sample.operation, sample.bytes()).get("status"));
    }

    @Test
    void cachedSourceEnumerationDoesNotCacheWorkerClaims() {
        Sample sample = sample(); AuditPythonIndependentWriteAst checker = new AuditPythonIndependentWriteAst();
        assertEquals(AuditPythonIndependentWriteAst.MATCHED, checker.check(sample.operation, sample.bytes()).get("status"));
        Collections.reverse(rows(sample.operation.getWriteBindings(), "writes"));
        assertEquals(AuditPythonIndependentWriteAst.MISMATCH, checker.check(sample.operation, sample.bytes()).get("status"));
    }

    @Test
    void limitsOrWrongDigestRemainUnresolvedAndDoNotProduceEffectiveFields() {
        Sample sample = sample(); AuditPythonIndependentWriteAst checker = new AuditPythonIndependentWriteAst();
        assertEquals("SOURCE_LIMIT", checker.check(sample.operation, new byte[65537]).get("reasonCode"));
        assertEquals("SOURCE_DIGEST_MISMATCH", checker.check(sample.operation, "different".getBytes(StandardCharsets.UTF_8)).get("reasonCode"));
        assertEquals("SOURCE_OR_RUNTIME_UNAVAILABLE", checker.check(sample.operation, null).get("reasonCode"));
        assertFalse(checker.check(sample.operation, null).containsKey("effectiveLiteralWrites"));
    }

    @Test
    void perReaderProcessBudgetIsFiniteAndCannotBeResetByNewQueryRanges() {
        Sample sample = sample(); AuditPythonIndependentWriteAst checker = new AuditPythonIndependentWriteAst();
        for (int index = 0; index < 32; index++) {
            sample.operation.getQuerySource().setByteStart(index);
            assertNotEquals("INDEPENDENT_AST_WORK_BUDGET", checker.check(sample.operation, sample.bytes()).get("reasonCode"));
        }
        sample.operation.getQuerySource().setByteStart(33);
        assertEquals("INDEPENDENT_AST_WORK_BUDGET", checker.check(sample.operation, sample.bytes()).get("reasonCode"));
    }

    private Sample sample() {
        Sample sample = new Sample();
        String first = "update(orders).where(orders.c.id == owner_id).values(owner_id=alias)";
        String query = first + ".values(owner_id=owner_id)";
        sample.text = "from sqlalchemy import update\n@route('/orders')\ndef change(owner_id, user, db):\n    alias = user.id\n    db.execute(" + query + ")\n";
        PythonAuthorizationFacts.Operation operation = new PythonAuthorizationFacts.Operation(); sample.operation = operation;
        operation.setValueUses(new ArrayList<PythonAuthorizationFacts.ValueUse>());
        int queryStart = sample.text.indexOf(query); operation.setApi("UPDATE");
        operation.setHandlerSource(source(sample.text, sample.text.indexOf("@route"), sample.text.length() - 1, "FunctionDef"));
        operation.setQuerySource(source(sample.text, queryStart, queryStart + query.length(), "Call"));
        operation.setSource(source(sample.text, sample.text.indexOf("db.execute("), sample.text.length() - 1, "Call"));
        Map<String, Object> graph = new LinkedHashMap<String, Object>(); graph.put("resolution", "SOURCE_BOUND_WRITE_CANDIDATES");
        List<Map<String, Object>> calls = new ArrayList<Map<String, Object>>(); List<Map<String, Object>> writes = new ArrayList<Map<String, Object>>();
        graph.put("calls", calls); graph.put("writes", writes); operation.setWriteBindings(graph);
        for (int index = 0; index < 2; index++) {
            String value = index == 0 ? "alias" : "owner_id"; String keyword = "owner_id=" + value;
            int fieldStart = sample.text.indexOf(keyword, queryStart); int valueStart = fieldStart + "owner_id=".length();
            BusinessRelationFacts.Source valueSource = source(sample.text, valueStart, valueStart + value.length(), "Name");
            PythonAuthorizationFacts.ValueUse use = new PythonAuthorizationFacts.ValueUse(); use.setSource(valueSource); operation.getValueUses().add(use);
            Map<String, Object> call = new LinkedHashMap<String, Object>();
            call.put("source", mapper.convertValue(source(sample.text, queryStart, queryStart + (index == 0 ? first.length() : query.length()), "Call"), Map.class));
            call.put("argumentSources", Collections.singletonList(mapper.convertValue(valueSource, Map.class))); calls.add(call);
            Map<String, Object> write = new LinkedHashMap<String, Object>(); write.put("callIndex", index); write.put("fieldName", "owner_id"); write.put("valueUseIndex", index);
            write.put("fieldSource", mapper.convertValue(source(sample.text, fieldStart, fieldStart + keyword.length(), "keyword"), Map.class));
            write.put("valueSource", mapper.convertValue(valueSource, Map.class)); writes.add(write);
        }
        return sample;
    }

    private BusinessRelationFacts.Source source(String text, int start, int end, String kind) {
        BusinessRelationFacts.Source source = new BusinessRelationFacts.Source(); source.setFile("orders.py"); source.setNodeKind(kind);
        source.setSourceSha256(SourceEvidenceBundle.sha256(text.getBytes(StandardCharsets.UTF_8)));
        source.setByteStart(text.substring(0, start).getBytes(StandardCharsets.UTF_8).length);
        source.setByteEndExclusive(text.substring(0, end).getBytes(StandardCharsets.UTF_8).length);
        return source;
    }

    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> graph, String key) { return (List<Map<String, Object>>) graph.get(key); }
    private static final class Sample {
        private String text;
        private PythonAuthorizationFacts.Operation operation;
        private byte[] bytes() { return text.getBytes(StandardCharsets.UTF_8); }
    }
}
