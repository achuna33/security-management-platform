package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditPythonIndependentWriteAst {
    static final String VERSION = "python-independent-write-ast/1";
    static final String MATCHED = "INDEPENDENT_AST_LITERAL_WRITES_MATCHED";
    static final String MISMATCH = "INDEPENDENT_AST_WRITE_GRAPH_MISMATCH";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final Map<String, Map<String, Object>> cache = new HashMap<String, Map<String, Object>>();
    private int remainingBytes = 1024 * 1024;
    private int remainingProcesses = 32;

    Map<String, Object> check(PythonAuthorizationFacts.Operation operation, byte[] bytes) {
        Map<String, Object> result = unresolved("SOURCE_OR_RUNTIME_UNAVAILABLE");
        result.put("sourceSha256", operation.getQuerySource().getSourceSha256());
        if (!Arrays.asList("INSERT", "UPDATE").contains(operation.getApi())) return reason(result, "NOT_FIELD_WRITE_API");
        if (bytes == null) return result;
        if (bytes.length > 65536) return reason(result, "SOURCE_LIMIT");
        if (!SourceEvidenceBundle.sha256(bytes).equals(operation.getQuerySource().getSourceSha256())) return reason(result, "SOURCE_DIGEST_MISMATCH");
        Map<String, Object> packet = new LinkedHashMap<String, Object>();
        packet.put("source", new String(bytes, StandardCharsets.UTF_8)); packet.put("api", operation.getApi());
        packet.put("query", Arrays.asList(operation.getQuerySource().getByteStart(), operation.getQuerySource().getByteEndExclusive()));
        packet.put("handler", Arrays.asList(operation.getHandlerSource().getByteStart(), operation.getHandlerSource().getByteEndExclusive()));
        packet.put("execution", Arrays.asList(operation.getSource().getByteStart(), operation.getSource().getByteEndExclusive()));
        String key = AuditRunContext.digest(packet);
        Map<String, Object> parsed = cache.get(key);
        if (parsed == null) {
            if (remainingProcesses <= 0 || bytes.length > remainingBytes) return reason(result, "INDEPENDENT_AST_WORK_BUDGET");
            remainingBytes -= bytes.length; remainingProcesses--;
            parsed = parse(packet); cache.put(key, parsed);
        }
        result.putAll(MAPPER.convertValue(parsed, Map.class));
        if ("AST_BINDING_MISMATCH".equals(result.get("status"))) { result.put("status", MISMATCH); return result; }
        if (!"AST_ENUMERATED".equals(result.get("status"))) return result;
        boolean matches = matches(operation, result);
        result.put("status", matches ? MATCHED : MISMATCH);
        result.put("reasonCode", matches ? null : "WORKER_CALL_FIELD_OR_VALUE_ENUMERATION_DIFFERS");
        return result;
    }

    private static boolean matches(PythonAuthorizationFacts.Operation operation, Map<String, Object> parsed) {
        Map<?, ?> graph = operation.getWriteBindings();
        if (graph == null || !"SOURCE_BOUND_WRITE_CANDIDATES".equals(graph.get("resolution"))) return false;
        List<?> expectedCalls = (List<?>) parsed.get("calls"); List<?> actualCalls = (List<?>) graph.get("calls");
        List<?> expectedWrites = (List<?>) parsed.get("writes"); List<?> actualWrites = (List<?>) graph.get("writes");
        if (expectedCalls.size() != actualCalls.size() || expectedWrites.size() != actualWrites.size()) return false;
        for (int index = 0; index < expectedCalls.size(); index++) {
            Map<?, ?> expected = (Map<?, ?>) expectedCalls.get(index); Map<?, ?> actual = (Map<?, ?>) actualCalls.get(index);
            if (!sameRange(expected.get("source"), actual.get("source"))) return false;
            List<?> expectedArguments = (List<?>) expected.get("arguments"); List<?> actualArguments = (List<?>) actual.get("argumentSources");
            if (expectedArguments.size() != actualArguments.size()) return false;
            for (int argument = 0; argument < expectedArguments.size(); argument++)
                if (!sameRange(expectedArguments.get(argument), actualArguments.get(argument))) return false;
        }
        for (int index = 0; index < expectedWrites.size(); index++) {
            Map<?, ?> expected = (Map<?, ?>) expectedWrites.get(index); Map<?, ?> actual = (Map<?, ?>) actualWrites.get(index);
            if (!Objects.equals(expected.get("callIndex"), actual.get("callIndex")) || !Objects.equals(expected.get("fieldName"), actual.get("fieldName"))
                    || !sameRange(expected.get("fieldSource"), actual.get("fieldSource")) || !sameRange(expected.get("valueSource"), actual.get("valueSource"))) return false;
            Object useIndex = actual.get("valueUseIndex");
            if (!(useIndex instanceof Number) || ((Number) useIndex).intValue() < 0 || ((Number) useIndex).intValue() >= operation.getValueUses().size()
                    || !sameRange(expected.get("valueSource"), MAPPER.convertValue(operation.getValueUses().get(((Number) useIndex).intValue()).getSource(), Map.class))) return false;
            PythonAuthorizationFacts.ValueOrigin reported = operation.getValueUses().get(((Number) useIndex).intValue()).getValueOrigin();
            Map<?, ?> origin = (Map<?, ?>) expected.get("origin");
            if (reported != null && !"UNRESOLVED".equals(reported.getResolution())) {
                if ("PARAMETER_SYNTAX_ORIGIN".equals(origin.get("resolution"))) {
                    if (!Objects.equals(origin.get("parameterName"), reported.getParameterName()) || !Objects.equals(origin.get("path"), reported.getParameterPath())) return false;
                    List<?> bindings = (List<?>) origin.get("bindings");
                    if (bindings.size() != reported.getBindings().size()) return false;
                    for (int binding = 0; binding < bindings.size(); binding++) {
                        Map<?, ?> expectedBinding = (Map<?, ?>) bindings.get(binding); PythonAuthorizationFacts.ValueBinding actualBinding = reported.getBindings().get(binding);
                        if (!Objects.equals(expectedBinding.get("name"), actualBinding.getName())
                                || !sameRange(expectedBinding.get("source"), MAPPER.convertValue(actualBinding.getSource(), Map.class))
                                || !sameRange(expectedBinding.get("valueSource"), MAPPER.convertValue(actualBinding.getValueSource(), Map.class))) return false;
                    }
                } else if (Arrays.asList("DEFINITION_NOT_BEFORE_READ", "UNBOUND_NAME").contains(origin.get("reasonCode"))) return false;
            }
        }
        return true;
    }

    private static boolean sameRange(Object expectedRaw, Object actualRaw) {
        Map<?, ?> expected = (Map<?, ?>) expectedRaw; Map<?, ?> actual = (Map<?, ?>) actualRaw;
        return Objects.equals(expected.get("start"), actual.get("byteStart")) && Objects.equals(expected.get("end"), actual.get("byteEndExclusive"))
                && Objects.equals(expected.get("kind"), actual.get("nodeKind"));
    }

    private static Map<String, Object> parse(Map<String, Object> packet) {
        return AuditPythonAstRunner.parse("/audit/python_write_ast.py", VERSION, packet,
                new HashSet<String>(Arrays.asList("AST_ENUMERATED", "AST_BINDING_MISMATCH", "UNRESOLVED")));
    }

    private static Map<String, Object> unresolved(String reason) {
        Map<String, Object> result = new TreeMap<String, Object>(); result.put("version", VERSION);
        result.put("status", "UNRESOLVED"); result.put("reasonCode", reason);
        result.put("boundary", "FINITE_SYNTAX_ENUMERATION_AND_PARAMETER_PATH_NOT_RUNTIME_SQL_IDENTITY_INSTANCE_POLICY_CONTROL_OR_COMMIT_PROOF");
        return result;
    }

    private static Map<String, Object> reason(Map<String, Object> result, String reason) { result.put("reasonCode", reason); return result; }
}
