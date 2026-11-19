package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Function;

final class AuditPythonModuleDependencies {
    static final String VERSION = "python-frozen-module-dependencies/1";
    static final String BOUNDARY = "EXPLICIT_FROZEN_IMPORT_DECLARATION_RELATIONS_NOT_RUNTIME_MODULE_PROVIDER_IDENTITY_OVERRIDE_OR_POLICY_PROOF";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> STATUSES = new HashSet<String>(Arrays.asList("NO_IMPORTED_PROVIDER_RELATION", "PARTIAL", "UNRESOLVED", "FROZEN_FILES_REQUIRED"));
    private final Map<String, Map<String, Object>> cache = new HashMap<String, Map<String, Object>>();
    private int remainingProcesses = 32;
    private int remainingBytes = 4 * 1024 * 1024;

    Map<String, Object> check(PythonAuthorizationFacts.Operation operation, ProjectArchiveSession session, Function<String, byte[]> reader) {
        if (session == null) return failure("MODULE_FROZEN_ARCHIVE_UNAVAILABLE");
        List<String> paths = session.listSourceTextEntryPaths(4097);
        if (paths.size() > 4096) return failure("MODULE_SOURCE_CATALOGUE_LIMIT");
        List<String> catalogue = new ArrayList<String>();
        for (String path : paths) if (path.endsWith(".py")) catalogue.add(path);
        return check(operation, catalogue, reader);
    }

    Map<String, Object> check(PythonAuthorizationFacts.Operation operation, List<String> catalogue, Function<String, byte[]> reader) {
        if (catalogue == null || catalogue.size() > 512 || new HashSet<String>(catalogue).size() != catalogue.size()) return failure("MODULE_CATALOGUE_INVALID_OR_LIMIT");
        for (String path : catalogue) if (!safe(path)) return failure("MODULE_PATH_INVALID");
        List<String> sorted = new ArrayList<String>(catalogue); Collections.sort(sorted);
        if (jsonBytes(sorted) > 65536) return failure("MODULE_CATALOGUE_LIMIT");
        BusinessRelationFacts.Source handler = operation.getHandlerSource();
        if (handler == null || !sorted.contains(handler.getFile())) return failure("MODULE_HANDLER_OUTSIDE_CATALOGUE");
        byte[] root = reader.apply(handler.getFile());
        if (root == null) return failure("MODULE_FROZEN_SOURCE_UNAVAILABLE");
        if (root.length == 0 || root.length > 65536) return failure("MODULE_SOURCE_EMPTY_OR_LIMIT");
        if (!SourceEvidenceBundle.sha256(root).equals(handler.getSourceSha256())) return failure("MODULE_SOURCE_DIGEST_MISMATCH");
        String key = AuditRunContext.digest(Arrays.asList(VERSION, sorted, handler));
        if (cache.containsKey(key)) return copy(cache.get(key));
        Map<String, String> files = new TreeMap<String, String>();
        files.put(handler.getFile(), new String(root, StandardCharsets.UTF_8));
        Map<String, Object> packet = new LinkedHashMap<String, Object>(); packet.put("catalogue", sorted); packet.put("files", files);
        packet.put("rootFile", handler.getFile()); packet.put("handler", Arrays.asList(handler.getByteStart(), handler.getByteEndExclusive()));
        int sourceBytes = root.length;
        for (int round = 0; round < 16; round++) {
            int inputBytes = jsonBytes(packet);
            if (remainingProcesses <= 0 || inputBytes > remainingBytes) return remember(key, failure("MODULE_AST_WORK_BUDGET"));
            remainingProcesses--; remainingBytes -= inputBytes;
            Map<String, Object> result = AuditPythonAstRunner.parse("/audit/python_module_dependencies_ast.py", VERSION, packet, STATUSES);
            if (!"FROZEN_FILES_REQUIRED".equals(result.get("status"))) {
                result.put("boundary", BOUNDARY); result.put("catalogueDigest", AuditRunContext.digest(sorted));
                Map<String, String> digests = new TreeMap<String, String>();
                for (Map.Entry<String, String> file : files.entrySet()) digests.put(file.getKey(), SourceEvidenceBundle.sha256(file.getValue().getBytes(StandardCharsets.UTF_8)));
                result.put("frozenSourceDigests", digests);
                return remember(key, result);
            }
            Object requested = result.get("requestedFiles");
            if (!(requested instanceof List) || ((List<?>) requested).size() != 1 || !(((List<?>) requested).get(0) instanceof String)) return remember(key, failure("MODULE_FILE_REQUEST_INVALID"));
            String path = (String) ((List<?>) requested).get(0);
            if (!sorted.contains(path) || files.containsKey(path) || files.size() >= 32) return remember(key, failure("MODULE_FILE_REQUEST_OUTSIDE_CATALOGUE_REPEATED_OR_LIMIT"));
            byte[] bytes = reader.apply(path);
            if (bytes == null) return remember(key, failure("MODULE_FROZEN_SOURCE_UNAVAILABLE"));
            if (bytes.length == 0 && !path.endsWith("/__init__.py") || bytes.length > 65536 || sourceBytes + bytes.length > 262144) return remember(key, failure("MODULE_SOURCE_EMPTY_OR_LIMIT"));
            sourceBytes += bytes.length; files.put(path, new String(bytes, StandardCharsets.UTF_8));
        }
        return remember(key, failure("MODULE_FILE_REQUEST_ROUND_LIMIT"));
    }

    private static boolean safe(String path) {
        return path != null && path.endsWith(".py") && path.getBytes(StandardCharsets.UTF_8).length <= 512
                && !path.startsWith("/") && !path.contains("\\") && !path.contains("\u0000") && !path.contains(":")
                && Arrays.stream(path.split("/", -1)).noneMatch(part -> part.isEmpty() || ".".equals(part) || "..".equals(part));
    }

    private static int jsonBytes(Object value) {
        try { return MAPPER.writeValueAsBytes(value).length; }
        catch (java.io.IOException invalid) { throw new IllegalArgumentException("MODULE_PACKET_INVALID", invalid); }
    }

    private Map<String, Object> remember(String key, Map<String, Object> result) { cache.put(key, copy(result)); return copy(result); }
    private static Map<String, Object> copy(Map<String, Object> result) { return MAPPER.convertValue(result, Map.class); }
    private static Map<String, Object> failure(String reason) {
        Map<String, Object> result = new TreeMap<String, Object>(); result.put("version", VERSION); result.put("boundary", BOUNDARY);
        result.put("status", "UNRESOLVED"); result.put("reasonCode", reason); return result;
    }
}
