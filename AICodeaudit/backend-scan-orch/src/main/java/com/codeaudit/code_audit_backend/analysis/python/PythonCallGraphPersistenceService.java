package com.codeaudit.code_audit_backend.analysis.python;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class PythonCallGraphPersistenceService {

    public static final String GRAPH_SOURCE = "PYTHON_WORKER";

    private final MethodCallGraphService methodCallGraphService;

    public Map<String, Object> buildGraph(Map<String, Object> facts) {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        if (facts == null) {
            graph.put("nodes", Collections.emptyList());
            graph.put("edges", Collections.emptyList());
            return graph;
        }
        graph.put("nodes", facts.get("symbols") == null ? Collections.emptyList() : facts.get("symbols"));
        graph.put("edges", facts.get("calls") == null ? Collections.emptyList() : facts.get("calls"));
        graph.put("language", "python");
        return graph;
    }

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
        accumulator.merge(new CallGraphFilePayload("python-analysis-worker", "python", nodes, edges));
        String graphBuildId = "python-sast:" + defaultText(analysisRunId, String.valueOf(System.currentTimeMillis()));
        try {
            methodCallGraphService.persistProjectCallGraph(projectId, accumulator, null, graphBuildId);
            methodCallGraphService.cleanupProjectGraphBuild(projectId, graphBuildId);
            log.info("[PYTHON_SAST] 调用图落库完成 projectId={} nodes={} edges={} graphBuildId={}",
                    projectId, nodes.size(), edges.size(), graphBuildId);
        } catch (RuntimeException failure) {
            try {
                methodCallGraphService.rollbackProjectGraphBuild(projectId, graphBuildId);
            } catch (RuntimeException ignored) {
                // keep original
            }
            throw failure;
        }
    }

    private List<Map<String, Object>> nodeRows(Long projectId, Object rawNodes) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        if (!(rawNodes instanceof Iterable)) {
            return result;
        }
        for (Object item : (Iterable<?>) rawNodes) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<?, ?> source = (Map<?, ?>) item;
            String logicalId = text(source.get("logicalId"));
            if (!StringUtils.hasText(logicalId)) {
                continue;
            }
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("id", MethodNeo4jIds.storageId(projectId, logicalId));
            row.put("logicalId", logicalId);
            row.put("name", defaultText(text(source.get("name")), "unknown"));
            row.put("className", defaultText(text(source.get("file")), logicalId));
            row.put("signature", defaultText(text(source.get("signature")), logicalId));
            row.put("projectId", projectId);
            row.put("language", "python");
            copy(row, source, "file", "startLine", "endLine");
            result.add(row);
        }
        return result;
    }

    private List<Map<String, Object>> edgeRows(Long projectId, Object rawEdges) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        if (!(rawEdges instanceof Iterable)) {
            return result;
        }
        for (Object item : (Iterable<?>) rawEdges) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<?, ?> source = (Map<?, ?>) item;
            String callerId = firstText(source, "callerId", "callerLogicalId");
            String calleeId = firstText(source, "calleeId", "calleeLogicalId");
            if (!StringUtils.hasText(callerId) || !StringUtils.hasText(calleeId)) {
                continue;
            }
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("callerId", MethodNeo4jIds.storageId(projectId, callerId));
            row.put("calleeId", MethodNeo4jIds.storageId(projectId, calleeId));
            row.put("sources", Collections.singletonList(GRAPH_SOURCE));
            row.put("callType", defaultText(text(source.get("kind")), "call"));
            copy(row, source, "line");
            result.add(row);
        }
        return result;
    }

    private static void copy(Map<String, Object> target, Map<?, ?> source, String... keys) {
        for (String key : keys) {
            Object value = source.get(key);
            if (value != null) {
                target.put(key, value);
            }
        }
    }

    private static String firstText(Map<?, ?> source, String... keys) {
        for (String key : keys) {
            String value = text(source.get(key));
            if (StringUtils.hasText(value)) {
                return value;
            }
        }
        return null;
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
