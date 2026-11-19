package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.util.*;
import java.util.function.Function;

final class AuditPythonEntryDiscovery {
    static final String VERSION = "python-source-entry-discovery/1";
    static final String BOUNDARY = "FROZEN_ENTRY_MOUNT_CANDIDATES_AND_NON_HTTP_DECLARATIONS_NOT_EFFECTIVE_DEPLOYMENT_PROVIDER_IDENTITY_OR_POLICY_PROOF";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final Map<String, Map<String, Object>> cache = new HashMap<String, Map<String, Object>>();
    private int remainingProcesses = 32;
    private int remainingBytes = 8 * 1024 * 1024;

    Map<String, Object> check(PythonAuthorizationFacts.Operation operation, ProjectArchiveSession session, Function<String, byte[]> reader) {
        if (session == null) return failure("ENTRY_DISCOVERY_FROZEN_ARCHIVE_UNAVAILABLE");
        List<String> paths = session.listSourceTextEntryPaths(4097);
        if (paths.size() > 4096) return failure("ENTRY_DISCOVERY_SOURCE_CATALOGUE_LIMIT");
        List<String> catalogue = new ArrayList<String>();
        for (String path : paths) if (path.endsWith(".py")) catalogue.add(path);
        return check(operation, catalogue, reader);
    }

    Map<String, Object> check(PythonAuthorizationFacts.Operation operation, List<String> catalogue, Function<String, byte[]> reader) {
        if (catalogue == null || catalogue.isEmpty() || catalogue.size() > 32 || new HashSet<String>(catalogue).size() != catalogue.size()) return failure("ENTRY_DISCOVERY_CATALOGUE_INVALID_OR_LIMIT");
        for (String path : catalogue) if (!safe(path)) return failure("ENTRY_DISCOVERY_PATH_INVALID");
        List<String> sorted = new ArrayList<String>(catalogue); Collections.sort(sorted);
        BusinessRelationFacts.Source handler = operation == null ? null : operation.getHandlerSource();
        if (handler == null || !sorted.contains(handler.getFile())) return failure("ENTRY_DISCOVERY_HANDLER_OUTSIDE_CATALOGUE");
        String key = AuditRunContext.digest(Arrays.asList(VERSION, sorted, handler));
        if (cache.containsKey(key)) return copy(cache.get(key));
        Map<String, String> files = new TreeMap<String, String>();
        Map<String, String> digests = new TreeMap<String, String>();
        int sourceBytes = 0;
        for (String path : sorted) {
            byte[] bytes = reader.apply(path);
            if (bytes == null) return remember(key, failure("ENTRY_DISCOVERY_FROZEN_SOURCE_UNAVAILABLE"));
            if (bytes.length > 65536 || sourceBytes > 262144 - bytes.length) return remember(key, failure("ENTRY_DISCOVERY_SOURCE_BYTES_LIMIT"));
            sourceBytes += bytes.length;
            String digest = SourceEvidenceBundle.sha256(bytes);
            if (path.equals(handler.getFile()) && !digest.equals(handler.getSourceSha256())) return remember(key, failure("ENTRY_DISCOVERY_HANDLER_SOURCE_DIGEST_MISMATCH"));
            try {
                files.put(path, StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString());
            } catch (CharacterCodingException invalid) { return remember(key, failure("ENTRY_DISCOVERY_SOURCE_ENCODING_UNSUPPORTED")); }
            digests.put(path, digest);
        }
        Map<String, Object> packet = new LinkedHashMap<String, Object>(); packet.put("files", files); packet.put("rootFile", handler.getFile());
        packet.put("handler", Arrays.asList(handler.getByteStart(), handler.getByteEndExclusive()));
        int inputBytes;
        try { inputBytes = MAPPER.writeValueAsBytes(packet).length; }
        catch (java.io.IOException invalid) { return remember(key, failure("ENTRY_DISCOVERY_PACKET_INVALID")); }
        if (inputBytes > 512 * 1024) return remember(key, failure("ENTRY_DISCOVERY_PACKET_BYTES_LIMIT"));
        if (remainingProcesses <= 0 || inputBytes > remainingBytes) return remember(key, failure("ENTRY_DISCOVERY_AST_WORK_BUDGET"));
        remainingProcesses--; remainingBytes -= inputBytes;
        Map<String, Object> parsed = AuditPythonAstRunner.parse("/audit/python_entry_discovery_ast.py", VERSION, packet,
                new HashSet<String>(Arrays.asList("PARTIAL", "UNRESOLVED")));
        parsed.put("boundary", BOUNDARY); parsed.put("catalogueDigest", AuditRunContext.digest(sorted)); parsed.put("frozenSourceDigests", digests);
        return remember(key, parsed);
    }

    private static boolean safe(String path) {
        return path != null && path.endsWith(".py") && path.getBytes(StandardCharsets.UTF_8).length <= 512
                && !path.startsWith("/") && !path.contains("\\") && !path.contains("\u0000") && !path.contains(":")
                && Arrays.stream(path.split("/", -1)).noneMatch(part -> part.isEmpty() || ".".equals(part) || "..".equals(part));
    }

    private Map<String, Object> remember(String key, Map<String, Object> result) { cache.put(key, copy(result)); return copy(result); }
    private static Map<String, Object> copy(Map<String, Object> result) { return MAPPER.convertValue(result, Map.class); }
    private static Map<String, Object> failure(String reason) {
        Map<String, Object> result = new TreeMap<String, Object>(); result.put("version", VERSION); result.put("boundary", BOUNDARY);
        result.put("status", "UNRESOLVED"); result.put("reasonCode", reason); return result;
    }
}
