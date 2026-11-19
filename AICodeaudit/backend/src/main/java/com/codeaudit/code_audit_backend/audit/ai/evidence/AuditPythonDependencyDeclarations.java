package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.util.*;
import java.util.function.Function;

final class AuditPythonDependencyDeclarations {
    static final String VERSION = "python-source-dependency-declarations/1";
    static final String BOUNDARY = "LEXICAL_SIGNATURE_AND_EAGER_ANNOTATED_HYPOTHESIS_NOT_RUNTIME_EVALUATION_REGISTRATION_SUBJECT_OR_POLICY_PROOF";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final Map<String, Map<String, Object>> cache = new HashMap<String, Map<String, Object>>();
    private int remainingProcesses = 32;
    private int remainingBytes = 8 * 1024 * 1024;

    Map<String, Object> check(PythonAuthorizationFacts.Operation operation, Map<String, Object> initialization, Function<String, byte[]> reader) {
        try {
            if (operation == null || operation.getHandlerSource() == null || initialization == null
                    || !AuditPythonInitialization.VERSION.equals(initialization.get("version")) || !"PARTIAL".equals(initialization.get("status"))
                    || !(initialization.get("frozenSourceDigests") instanceof Map)) return failure("DECLARATION_INITIALIZATION_UNAVAILABLE");
            Map<String, Object> expected = (Map<String, Object>) initialization.get("frozenSourceDigests");
            if (expected.isEmpty() || expected.size() > 32) return failure("DECLARATION_SOURCE_SET_LIMIT");
            Map<String, String> files = new TreeMap<String, String>();
            int total = 0;
            for (Map.Entry<String, Object> source : expected.entrySet()) {
                byte[] bytes = reader.apply(source.getKey());
                if (bytes == null || bytes.length > 65536 || total > 262144 - bytes.length
                        || !SourceEvidenceBundle.sha256(bytes).equals(source.getValue())) return failure("DECLARATION_FROZEN_SOURCE_MISMATCH_OR_LIMIT");
                total += bytes.length;
                files.put(source.getKey(), StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString());
            }
            String initializationDigest = AuditRunContext.digest(initialization);
            String key = AuditRunContext.digest(Arrays.asList(VERSION, initializationDigest, operation.getHandlerSource()));
            if (cache.containsKey(key)) return copy(cache.get(key));
            Map<String, Object> packet = new TreeMap<String, Object>();
            packet.put("files", files); packet.put("rootFile", operation.getHandlerSource().getFile());
            packet.put("handler", Arrays.asList(operation.getHandlerSource().getByteStart(), operation.getHandlerSource().getByteEndExclusive()));
            packet.put("initialization", initialization); packet.put("initializationDigest", initializationDigest);
            int size = MAPPER.writeValueAsBytes(packet).length;
            if (size > 512 * 1024) return failure("DECLARATION_INPUT_BYTES_LIMIT");
            if (remainingProcesses <= 0 || size > remainingBytes) return failure("DECLARATION_AST_WORK_BUDGET");
            remainingProcesses--; remainingBytes -= size;
            Map<String, Object> result = AuditPythonAstRunner.parseWithInitializationBase("/audit/python_dependency_declarations_ast.py", VERSION, packet,
                    new HashSet<String>(Arrays.asList("PARTIAL", "UNRESOLVED")));
            if ("PARTIAL".equals(result.get("status")) && (!BOUNDARY.equals(result.get("boundary")) || !initializationDigest.equals(result.get("initializationDigest")))) return failure("DECLARATION_RESULT_BINDING_MISMATCH");
            if ("PARTIAL".equals(result.get("status"))) cache.put(key, copy(result));
            return copy(result);
        } catch (java.io.IOException | IllegalArgumentException invalid) {
            return failure("DECLARATION_INPUT_INVALID_OR_ENCODING");
        }
    }

    private static Map<String, Object> copy(Map<String, Object> value) { return MAPPER.convertValue(value, Map.class); }
    private static Map<String, Object> failure(String reason) {
        Map<String, Object> result = new TreeMap<String, Object>();
        result.put("version", VERSION); result.put("boundary", BOUNDARY); result.put("status", "UNRESOLVED"); result.put("reasonCode", reason);
        return result;
    }
}
