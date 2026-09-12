package com.codeaudit.code_audit_backend.analysis.php;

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

/**
 * PHP facts 调用图 → Neo4j Method/CALLS 落图（M2，镜像 GoDeepCallGraphPersistenceService）。
 *
 * <p>分层铁律（§5.1）：图上只存调用关系索引（callType/line/confidence），
 * 不写 argumentMap 等值流信息；值流证据随 finding 契约输出。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class PhpCallGraphPersistenceService {

    public static final String GRAPH_SOURCE = "PHP_WORKER";

    private final MethodCallGraphService methodCallGraphService;

    /**
     * 组装语言中立的调用图 Map（nodes/edges，logicalId 键），供
     * AnalysisResult.callGraph 与 per-finding envelope 复用。
     */
    public Map<String, Object> buildGraph(PhpFactsIndex index) {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        if (index == null) {
            graph.put("nodes", Collections.emptyList());
            graph.put("edges", Collections.emptyList());
            return graph;
        }
        List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> symbol : index.getCallableSymbols()) {
            String logicalId = text(symbol.get("logicalId"));
            if (!StringUtils.hasText(logicalId)) {
                continue;
            }
            Map<String, Object> node = new LinkedHashMap<String, Object>();
            node.put("logicalId", logicalId);
            node.put("name", defaultText(text(symbol.get("name")), "unknown"));
            node.put("className", defaultText(text(symbol.get("file")), logicalId));
            node.put("signature", logicalId);
            node.put("language", "php");
            node.put("file", text(symbol.get("file")));
            node.put("startLine", symbol.get("startLine"));
            node.put("endLine", symbol.get("endLine"));
            node.put("framework", index.getFramework());
            nodes.add(node);
        }
        List<Map<String, Object>> edges = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> call : index.getResolvedCalls()) {
            Map<String, Object> edge = new LinkedHashMap<String, Object>();
            edge.put("callerId", text(call.get("callerLogicalId")));
            edge.put("calleeId", text(call.get("calleeLogicalId")));
            edge.put("callType", defaultText(text(call.get("kind")), "unknown"));
            edge.put("line", call.get("line"));
            edge.put("confidence", defaultText(text(call.get("confidence")), "MEDIUM"));
            edges.add(edge);
        }
        graph.put("nodes", nodes);
        graph.put("edges", edges);
        return graph;
    }

    /** 落图（事务 + graphBuildId 隔离 + 失败回滚，镜像 Go 引擎）。 */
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
        accumulator.merge(new CallGraphFilePayload("php-analysis-worker", "php", nodes, edges));
        String graphBuildId = "php-sast:" + defaultText(analysisRunId, String.valueOf(System.currentTimeMillis()));
        try {
            methodCallGraphService.persistProjectCallGraph(projectId, accumulator, null, graphBuildId);
            methodCallGraphService.cleanupProjectGraphBuild(projectId, graphBuildId);
            log.info("[PHP_SAST] 调用图落库完成 projectId={} nodes={} edges={} graphBuildId={}",
                    projectId, nodes.size(), edges.size(), graphBuildId);
        } catch (RuntimeException failure) {
            try {
                methodCallGraphService.rollbackProjectGraphBuild(projectId, graphBuildId);
            } catch (RuntimeException ignored) {
                // 保留原始落图失败异常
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
            row.put("className", defaultText(text(source.get("className")), logicalId));
            row.put("signature", defaultText(text(source.get("signature")), logicalId));
            row.put("projectId", projectId);
            row.put("language", defaultText(text(source.get("language")), "php"));
            copy(row, source, "file", "startLine", "endLine", "framework");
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
            String callerId = text(source.get("callerId"));
            String calleeId = text(source.get("calleeId"));
            if (!StringUtils.hasText(callerId) || !StringUtils.hasText(calleeId)) {
                continue;
            }
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("callerId", MethodNeo4jIds.storageId(projectId, callerId));
            row.put("calleeId", MethodNeo4jIds.storageId(projectId, calleeId));
            row.put("sources", Collections.singletonList(GRAPH_SOURCE));
            copy(row, source, "line", "callType", "dispatchType", "confidence");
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

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
