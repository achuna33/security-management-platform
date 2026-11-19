package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import java.util.*;

@Data
@JsonIgnoreProperties(ignoreUnknown = true)
public class SourceMethodBoundary {
    private int contractVersion;
    private String file;
    private String methodName;
    private String qualifiedName;
    private String sourceSha256;
    private Integer byteStart;
    private Integer byteEndExclusive;
    private String parser;
    private String parserVersion;
    private String parseStatus;
    private String bodyState;

    public static List<SourceMethodBoundary> fromSnapshotFacts(Map<String, Object> facts, String artifactSha256) {
        if (facts == null || !Arrays.asList("worker-boundary/2", artifactSha256, true)
                .equals(facts.get("_snapshotSourceBinding"))) return Collections.emptyList();
        return fromFacts(facts);
    }

    public static List<SourceMethodBoundary> fromFacts(Map<String, Object> facts) {
        if (facts == null || !(facts.get("nodes") instanceof List)) return Collections.emptyList();
        List<?> nodes = (List<?>) facts.get("nodes");
        if (nodes.size() > 50000) throw new IllegalArgumentException("METHOD_BOUNDARY_FACTS_LIMIT");
        List<SourceMethodBoundary> result = new ArrayList<SourceMethodBoundary>();
        ObjectMapper mapper = new ObjectMapper();
        for (Object value : nodes) {
            if (!(value instanceof Map)) continue;
            Map<?, ?> node = (Map<?, ?>) value;
            Object boundary = node.get("sourceBoundary");
            if (boundary == null && node.get("properties") instanceof Map) {
                boundary = ((Map<?, ?>) node.get("properties")).get("sourceBoundary");
            }
            if (boundary instanceof Map) result.add(mapper.convertValue(boundary, SourceMethodBoundary.class));
        }
        return Collections.unmodifiableList(result);
    }
}
