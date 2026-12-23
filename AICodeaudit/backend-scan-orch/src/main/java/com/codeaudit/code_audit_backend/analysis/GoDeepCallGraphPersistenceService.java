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
        // routes facts：路由合成节点 + route-binding 边（与 Python 图同构）——handler 不在图上时不构造
        int routeEdges = appendRouteEdges(projectId, callGraph.get("routes"), nodes, edges);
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

    public static final String GRAPH_SOURCE = "GO_WORKER";
    /** 路由合成节点前缀（与 Python 图的 python-route: 同构，可在图查询侧按前缀过滤）。 */
    public static final String ROUTE_SYNTHETIC_PREFIX = "go-route:";

    /**
     * routes facts（worker 路由注册表：method / path / handlerLogicalId）落成图上的入口节点与
     * route-binding 边：入口可达性、鉴权面与图邻域查询才能看到「哪个 handler 被注册到了哪条路由」。
     *
     * @return 新增的 route-binding 边数
     */
    private int appendRouteEdges(Long projectId, Object rawRoutes,
                                 List<Map<String, Object>> nodes, List<Map<String, Object>> edges) {
        if (!(rawRoutes instanceof Iterable)) {
            return 0;
        }
        java.util.Set<String> nodeIds = new java.util.HashSet<String>();
        for (Map<String, Object> row : nodes) {
            Object id = row.get("id");
            if (id != null) {
                nodeIds.add(String.valueOf(id));
            }
        }
        int added = 0;
        for (Object item : (Iterable<?>) rawRoutes) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<?, ?> route = (Map<?, ?>) item;
            String method = defaultText(text(route.get("method")), "ANY").trim()
                    .toUpperCase(java.util.Locale.ROOT);
            String path = defaultText(text(route.get("path")), "/");
            String handlerLogicalId = text(route.get("handlerLogicalId"));
            if (!StringUtils.hasText(handlerLogicalId)) {
                continue;
            }
            String handlerId = MethodNeo4jIds.storageId(projectId, handlerLogicalId.trim());
            if (!nodeIds.contains(handlerId)) {
                continue;
            }
            String routeLogicalId = "ANY".equals(method) && "/".equals(path.trim())
                    ? ROUTE_SYNTHETIC_PREFIX + "ANY /@" + handlerLogicalId.trim()
                    : ROUTE_SYNTHETIC_PREFIX + method + " " + path.trim();
            String routeNodeId = MethodNeo4jIds.storageId(projectId, routeLogicalId);
            if (!nodeIds.contains(routeNodeId)) {
                Map<String, Object> routeNode = new HashMap<String, Object>();
                routeNode.put("id", routeNodeId);
                routeNode.put("logicalId", routeLogicalId);
                routeNode.put("name", (method + " " + path).trim());
                routeNode.put("className", "http-route");
                routeNode.put("signature", routeLogicalId);
                routeNode.put("projectId", projectId);
                routeNode.put("language", "go");
                routeNode.put("synthetic", Boolean.TRUE);
                nodes.add(routeNode);
                nodeIds.add(routeNodeId);
            }
            Map<String, Object> edge = new HashMap<String, Object>();
            edge.put("callerId", routeNodeId);
            edge.put("calleeId", handlerId);
            edge.put("sources", Collections.singletonList(GRAPH_SOURCE));
            edge.put("callType", "route-binding");
            edges.add(edge);
            added++;
        }
        return added;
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
