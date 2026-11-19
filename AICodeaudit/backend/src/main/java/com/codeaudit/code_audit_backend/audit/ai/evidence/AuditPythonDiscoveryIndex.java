package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.util.*;
import java.util.function.Function;

final class AuditPythonDiscoveryIndex {
    static final String VERSION = "python-frozen-discovery-index/1";
    static final String BOUNDARY = "FROZEN_CANDIDATE_ENUMERATION_NOT_DEPLOYED_ENTRIES_SQL_SEMANTICS_SUBJECT_RESOURCE_OR_POLICY_PROOF";

    Map<String, Object> check(ProjectArchiveSession session) {
        if (session == null) return failure("COVERAGE_FROZEN_ARCHIVE_UNAVAILABLE");
        List<String> catalogue = session.listSourceTextEntryPaths(4097);
        if (catalogue.size() > 4096) return failure("COVERAGE_SOURCE_CATALOGUE_LIMIT");
        List<String> python = new ArrayList<String>();
        for (String path : catalogue) if (path.endsWith(".py")) python.add(path);
        return check(python, path -> {
            long size = session.sourceEntrySize(path);
            if (size == 0) return new byte[0];
            if (size < 0 || size > 65536) return null;
            SourceEvidenceBundle source = session.readEntryRange(path, 1, 1, Integer.MAX_VALUE, 65536);
            if (!"FOUND".equals(source.getResolution()) || source.isTruncated() || !"FILE_COMPLETE".equals(source.getExtent())
                    || source.getContent() == null) return null;
            byte[] bytes = source.getContent().getBytes(StandardCharsets.UTF_8);
            return SourceEvidenceBundle.sha256(bytes).equals(source.getSourceSha256()) ? bytes : null;
        });
    }

    Map<String, Object> check(List<String> catalogue, Function<String, byte[]> reader) {
        if (catalogue == null || catalogue.size() > 32 || new HashSet<String>(catalogue).size() != catalogue.size()) return failure("COVERAGE_PYTHON_CATALOGUE_INVALID_OR_LIMIT");
        for (String path : catalogue) if (!safe(path)) return failure("COVERAGE_SOURCE_PATH_INVALID");
        List<String> sorted = new ArrayList<String>(catalogue); Collections.sort(sorted);
        Map<String, String> files = new TreeMap<String, String>();
        Map<String, String> digests = new TreeMap<String, String>();
        List<Map<String, Object>> sources = new ArrayList<Map<String, Object>>();
        int consumed = 0;
        String reason = null;
        for (String path : sorted) {
            byte[] bytes = reader.apply(path);
            if (bytes == null) { reason = "COVERAGE_FROZEN_SOURCE_UNAVAILABLE_OR_LIMITED"; break; }
            if (bytes.length > 65536 || consumed > 262144 - bytes.length) { reason = "COVERAGE_SOURCE_BYTES_LIMIT"; break; }
            consumed += bytes.length;
            String text;
            try {
                text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            } catch (CharacterCodingException invalid) { reason = "COVERAGE_SOURCE_ENCODING_UNSUPPORTED"; break; }
            files.put(path, text); digests.put(path, SourceEvidenceBundle.sha256(bytes));
            if (bytes.length > 0) {
                String[] lines = text.split("\n", -1);
                Map<String, Object> source = new LinkedHashMap<String, Object>();
                source.put("file", path); source.put("sourceSha256", digests.get(path)); source.put("byteStart", 0); source.put("byteEndExclusive", bytes.length);
                source.put("line", 1); source.put("column", 1); source.put("endLine", lines.length); source.put("endColumnExclusive", lines[lines.length - 1].length() + 1); source.put("nodeKind", "Module");
                sources.add(source);
            }
        }
        Map<String, Object> result;
        if (reason != null) result = failure(reason);
        else if (sorted.isEmpty()) result = failure("COVERAGE_NO_PYTHON_SOURCES");
        else {
            Map<String, Object> packet = new LinkedHashMap<String, Object>(); packet.put("files", files);
            result = AuditPythonAstRunner.parse("/audit/python_discovery_index_ast.py", VERSION, packet,
                    new HashSet<String>(Arrays.asList("PARTIAL", "UNRESOLVED")));
        }
        result.put("boundary", BOUNDARY); result.put("catalogue", sorted); result.put("catalogueDigest", AuditRunContext.digest(sorted));
        result.put("frozenSourceDigests", digests); result.put("readableModuleSources", sources);
        return new ObjectMapper().convertValue(result, Map.class);
    }

    private static boolean safe(String path) {
        return path != null && path.endsWith(".py") && path.getBytes(StandardCharsets.UTF_8).length <= 512
                && !path.startsWith("/") && !path.contains("\\") && !path.contains("\u0000") && !path.contains(":")
                && Arrays.stream(path.split("/", -1)).noneMatch(part -> part.isEmpty() || ".".equals(part) || "..".equals(part));
    }

    private static Map<String, Object> failure(String reason) {
        Map<String, Object> result = new TreeMap<String, Object>(); result.put("version", VERSION); result.put("boundary", BOUNDARY);
        result.put("status", "UNRESOLVED"); result.put("reasonCode", reason); return result;
    }
}
