package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditPythonOperationControl {
    static final String VERSION = "python-operation-control-ast/3";
    static final String EXCEPTION_VERSION = "python-operation-control-ast/2";
    static final String LEGACY_VERSION = "python-operation-control-ast/1";
    static final String BOUNDARY = "FINITE_HANDLER_PATH_AND_CHECK_USE_SYNTAX_NOT_FRAMEWORK_DEPENDENCY_IDENTITY_INSTANCE_TYPED_EQUALITY_POLICY_OR_TRANSACTION_PROOF";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final Map<String, Map<String, Object>> cache = new HashMap<String, Map<String, Object>>();
    private int remainingProcesses = 32;
    private int remainingBytes = 1024 * 1024;

    Map<String, Object> check(PythonAuthorizationFacts.Operation operation, byte[] bytes) {
        return check(operation, bytes, false);
    }

    Map<String, Object> check(PythonAuthorizationFacts.Operation operation, byte[] bytes, boolean legacy) {
        return check(operation, bytes, legacy ? LEGACY_VERSION : VERSION);
    }

    Map<String, Object> check(PythonAuthorizationFacts.Operation operation, byte[] bytes, String version) {
        if (!Arrays.asList(VERSION, EXCEPTION_VERSION, LEGACY_VERSION).contains(version)) throw new IllegalArgumentException("Unsupported Python control version");
        Map<String, Object> result = new TreeMap<String, Object>(); result.put("version", version);
        result.put("status", "UNRESOLVED"); result.put("reasonCode", "SOURCE_OR_RUNTIME_UNAVAILABLE"); result.put("boundary", BOUNDARY);
        result.put("sourceSha256", operation.getQuerySource().getSourceSha256());
        if (bytes == null) return result;
        if (bytes.length > 65536) return reason(result, "SOURCE_LIMIT");
        if (!SourceEvidenceBundle.sha256(bytes).equals(operation.getQuerySource().getSourceSha256())) return reason(result, "SOURCE_DIGEST_MISMATCH");
        Map<String, Object> packet = new LinkedHashMap<String, Object>(); packet.put("source", new String(bytes, StandardCharsets.UTF_8));
        packet.put("api", operation.getApi());
        packet.put("handler", Arrays.asList(operation.getHandlerSource().getByteStart(), operation.getHandlerSource().getByteEndExclusive()));
        packet.put("query", Arrays.asList(operation.getQuerySource().getByteStart(), operation.getQuerySource().getByteEndExclusive()));
        packet.put("execution", Arrays.asList(operation.getSource().getByteStart(), operation.getSource().getByteEndExclusive()));
        String identity = AuditRunContext.digest(Arrays.asList(version, packet));
        Map<String, Object> parsed = cache.get(identity);
        if (parsed == null) {
            if (remainingProcesses <= 0 || bytes.length > remainingBytes) return reason(result, "CONTROL_AST_WORK_BUDGET");
            remainingProcesses--; remainingBytes -= bytes.length;
            String resource = LEGACY_VERSION.equals(version) ? "/audit/python_operation_control_ast.py"
                    : EXCEPTION_VERSION.equals(version) ? "/audit/python_operation_control_exceptions_ast.py" : "/audit/python_operation_control_async_ast.py";
            parsed = AuditPythonAstRunner.parse(resource, version, packet,
                    new HashSet<String>(Arrays.asList("FINITE_HANDLER_PATH_RELATIONS", "PARTIAL", "UNRESOLVED", "AST_BINDING_MISMATCH")));
            cache.put(identity, parsed);
        }
        result.putAll(MAPPER.convertValue(parsed, Map.class)); return result;
    }

    private static Map<String, Object> reason(Map<String, Object> result, String reason) { result.put("reasonCode", reason); return result; }
}
