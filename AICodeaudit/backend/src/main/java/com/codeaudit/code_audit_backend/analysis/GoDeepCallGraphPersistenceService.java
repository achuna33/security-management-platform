package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Converts the language-neutral Go worker graph into the existing Neo4j Method/CALLS model.
 */
@Service
@RequiredArgsConstructor
public class GoDeepCallGraphPersistenceService {

    private final MethodCallGraphService methodCallGraphService;

    public void persist(Long projectId, String analysisRunId, Map<String, Object> callGraph) {
        if (projectId == null || callGraph == null || callGraph.isEmpty()) {
            return;
        }
        List<Map<String, Object>> nodes = nodeRows(projectId, callGraph.get("nodes"));
        List<Map<String, Object>> edges = edgeRows(projectId, callGraph.get("edges"));
        if (nodes.isEmpty() && edges.isEmpty()) {
            return;
        }
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        accumulator.merge(new CallGraphFilePayload(
                "go-analysis-worker",
                "go",
                nodes,
                edges));
        String graphBuildId = "go-deep:" + defaultText(analysisRunId, String.valueOf(System.currentTimeMillis()));
        try {
            methodCallGraphService.persistProjectCallGraph(projectId, accumulator, null, graphBuildId);
            methodCallGraphService.cleanupProjectGraphBuild(projectId, graphBuildId);
        } catch (RuntimeException failure) {
            try {
                methodCallGraphService.rollbackProjectGraphBuild(projectId, graphBuildId);
            } catch (RuntimeException ignored) {
                // Preserve the original graph write failure.
            }
            throw failure;
        }
    }

    private List<Map<String, Object>> nodeRows(Long projectId, Object rawNodes) {
        if (!(rawNodes instanceof Iterable)) {
            return Collections.emptyList();
        }
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        for (Object item : (Iterable<?>) rawNodes) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<?, ?> source = (Map<?, ?>) item;
            String logicalId = text(source.get("logicalId"));
            if (!StringUtils.hasText(logicalId)) {
                logicalId = text(source.get("id"));
            }
            if (!StringUtils.hasText(logicalId)) {
                continue;
            }
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("id", MethodNeo4jIds.storageId(projectId, logicalId));
            row.put("logicalId", logicalId);
            row.put("name", defaultText(text(source.get("name")), "unknown"));
            row.put("className", defaultText(text(source.get("className")),
                    buildClassName(source)));
            row.put("signature", defaultText(text(source.get("signature")), logicalId));
            row.put("projectId", projectId);
            copy(row, source, "language", "file", "startLine", "endLine",
                    "packageName", "receiverType", "modulePath");
            row.put("language", defaultText(text(row.get("language")), "go"));
            result.add(row);
        }
        return result;
    }

    private List<Map<String, Object>> edgeRows(Long projectId, Object rawEdges) {
        if (!(rawEdges instanceof Iterable)) {
            return Collections.emptyList();
        }
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        for (Object item : (Iterable<?>) rawEdges) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<?, ?> source = (Map<?, ?>) item;
            String callerId = text(source.get("callerId"));
            String calleeId = text(source.get("calleeId"));
            if (!StringUtils.hasText(callerId) || !StringUtils.hasText(calleeId)) {
                continue;
            }
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("callerId", MethodNeo4jIds.storageId(projectId, callerId));
            row.put("calleeId", MethodNeo4jIds.storageId(projectId, calleeId));
            row.put("sources", Collections.singletonList("GO_WORKER"));
            copy(row, source, "line", "callExpr", "dispatchType",
                    "confidence", "argMapping", "syntheticReason");
            result.add(row);
        }
        return result;
    }

    private void copy(Map<String, Object> target, Map<?, ?> source, String... keys) {
        for (String key : keys) {
            Object value = source.get(key);
            if (value != null) {
                target.put(key, value);
            }
        }
    }

    private String buildClassName(Map<?, ?> source) {
        String packageName = text(source.get("packageName"));
        String receiver = text(source.get("receiverType"));
        if (StringUtils.hasText(receiver)) {
            return defaultText(packageName, "go") + "." + receiver;
        }
        return defaultText(packageName, "go");
    }

    private String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
