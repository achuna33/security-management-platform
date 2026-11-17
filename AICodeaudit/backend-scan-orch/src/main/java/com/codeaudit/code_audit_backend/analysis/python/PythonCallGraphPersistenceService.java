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

    /** route 合成节点 logicalId 前缀（回填服务按此识别链首入口跳并标 ROUTE_BINDING/HTTP_ROUTE）。 */
    public static final String ROUTE_SYNTHETIC_PREFIX = "python-route:";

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
        // L1-route（2026-11 链横评修复）：worker routes → route 合成节点 + CALLS 边
        // （route→handler）。Django/装饰器分发入口原本不在 calls 图里，反向枚举到 handler
        // 即断（wagtail 34 个诚实空 sink 的直接原因）。合成节点打 :Method 标签入图，
        // 语言无关的 sink 锚定反向路径查询即可从入口直达 handler（仿 csharp:unresolved 先例）。
        int routeEdges = appendRouteEdges(projectId, callGraph.get("routes"), nodes, edges);
        // L1-calls（同轮修复）：worker 只对同文件裸函数名解析 calleeLogicalId，实例方法
        // （obj.m()/self.m()）与跨文件调用全部为 null 被丢弃——图边密度极低的根因。
        // 按 calleeText 叶子名在项目符号表补边（唯一性约束，callType=call-by-name 可观测）。
        Map<String, List<Map<String, Object>>> methodsByLeafName = indexMethodsByLeafName(nodes);
        int byNameEdges = backfillEdgesByCalleeName(projectId, callGraph.get("edges"), nodes, edges, methodsByLeafName);
        if (nodes.isEmpty() && edges.isEmpty()) {
            return;
        }
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        accumulator.merge(new CallGraphFilePayload("python-analysis-worker", "python", nodes, edges));
        String graphBuildId = "python-sast:" + defaultText(analysisRunId, String.valueOf(System.currentTimeMillis()));
        try {
            methodCallGraphService.persistProjectCallGraph(projectId, accumulator, null, graphBuildId);
            methodCallGraphService.cleanupProjectGraphBuild(projectId, graphBuildId);
            log.info("[PYTHON_SAST] 调用图落库完成 projectId={} nodes={} edges={} routeEdges={} byNameEdges={} "
                            + "graphBuildId={}",
                    projectId, nodes.size(), edges.size(), routeEdges, byNameEdges, graphBuildId);
        } catch (RuntimeException failure) {
            try {
                methodCallGraphService.rollbackProjectGraphBuild(projectId, graphBuildId);
            } catch (RuntimeException ignored) {
                // keep original
            }
            throw failure;
        }
    }

    /**
     * L1-calls 按名补边：对 worker 未解析 callee 的 calls 行（calleeLogicalId 空、带
     * calleeText 如 "obj.get_rendition"/"self.m"），按叶子名在项目符号表解析：
     * <ol>
     *   <li>排除 file-scope 伪方法与 route 合成节点；</li>
     *   <li>与 caller 同文件的候选唯一 → 连（self.m()/同类调用最常见形态）；</li>
     *   <li>全项目同名唯一 → 连（get_rendition 这类特定名）；</li>
     *   <li>多候选无法消歧 → 宁缺勿错不连（防假链）。</li>
     * </ol>
     * 补边 callType=call-by-name（与精确解析可区分、可过滤）。
     *
     * @return 补边数
     */
    private int backfillEdgesByCalleeName(Long projectId, Object rawCalls,
                                          List<Map<String, Object>> nodes, List<Map<String, Object>> edges,
                                          Map<String, List<Map<String, Object>>> methodsByLeafName) {
        if (!(rawCalls instanceof Iterable) || methodsByLeafName.isEmpty()) {
            return 0;
        }
        java.util.Set<String> edgeIds = new java.util.HashSet<String>();
        for (Map<String, Object> edge : edges) {
            edgeIds.add(String.valueOf(edge.get("callerId")) + ">" + String.valueOf(edge.get("calleeId")));
        }
        int added = 0;
        for (Object item : (Iterable<?>) rawCalls) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<?, ?> call = (Map<?, ?>) item;
            String callerLogicalId = firstText(call, "callerLogicalId", "callerId");
            String calleeLogicalId = firstText(call, "calleeLogicalId", "calleeId");
            String calleeText = text(call.get("calleeText"));
            if (!StringUtils.hasText(callerLogicalId) || StringUtils.hasText(calleeLogicalId)
                    || !StringUtils.hasText(calleeText)) {
                continue; // 已解析或无材料
            }
            String leafName = leafOfCalleeText(calleeText.trim());
            if (!StringUtils.hasText(leafName) || !isMethodName(leafName)) {
                continue;
            }
            List<Map<String, Object>> candidates = methodsByLeafName.get(leafName);
            if (candidates == null || candidates.isEmpty()) {
                continue;
            }
            String resolved = resolveUniqueCandidate(candidates, callerLogicalId);
            if (resolved == null) {
                continue; // 多候选无法消歧：宁缺勿错
            }
            String callerId = MethodNeo4jIds.storageId(projectId, callerLogicalId.trim());
            String calleeId = MethodNeo4jIds.storageId(projectId, resolved);
            String edgeKey = callerId + ">" + calleeId;
            if (edgeIds.contains(edgeKey)) {
                continue;
            }
            Map<String, Object> edge = new HashMap<String, Object>();
            edge.put("callerId", callerId);
            edge.put("calleeId", calleeId);
            edge.put("sources", Collections.singletonList(GRAPH_SOURCE));
            edge.put("callType", "call-by-name");
            Object line = call.get("line");
            if (line != null) {
                edge.put("line", line);
            }
            edges.add(edge);
            edgeIds.add(edgeKey);
            added++;
        }
        return added;
    }

    /** calleeText（obj.get_rendition / self.m / Foo.bar）叶子名。 */
    private static String leafOfCalleeText(String calleeText) {
        int dot = calleeText.lastIndexOf('.');
        return dot >= 0 ? calleeText.substring(dot + 1).trim() : calleeText.trim();
    }

    private static boolean isMethodName(String name) {
        if (name.isEmpty() || name.length() > 64) {
            return false;
        }
        if (!Character.isJavaIdentifierStart(name.charAt(0))) {
            return false;
        }
        for (int i = 1; i < name.length(); i++) {
            if (!Character.isJavaIdentifierPart(name.charAt(i))) {
                return false;
            }
        }
        // 内建/泛用名单不按名连接（len/save 等高频名歧义过大，且多为内建）
        return !BUILTIN_OR_GENERIC_NAMES.contains(name);
    }

    private static final java.util.Set<String> BUILTIN_OR_GENERIC_NAMES = Collections.unmodifiableSet(
            new java.util.HashSet<String>(java.util.Arrays.asList(
                    "get", "set", "save", "delete", "update", "create", "format", "append",
                    "filter", "all", "first", "exists", "count", "values", "items", "keys",
                    "join", "split", "strip", "encode", "decode", "open", "close", "read",
                    "write", "print", "copy", "pop", "add", "execute", "query", "run",
                    "call", "main", "handle", "process", "validate", "clean", "str", "len")));

    /** 同文件唯一优先；否则全项目唯一；多候选返回 null（宁缺勿错）。 */
    private static String resolveUniqueCandidate(List<Map<String, Object>> candidates, String callerLogicalId) {
        String callerFile = fileOfLogicalId(callerLogicalId);
        Map<String, Object> sameFileHit = null;
        for (Map<String, Object> candidate : candidates) {
            String candidateFile = StringUtils.hasText(text(candidate.get("file")))
                    ? text(candidate.get("file")) : fileOfLogicalId(text(candidate.get("logicalId")));
            if (callerFile != null && callerFile.equals(candidateFile)) {
                if (sameFileHit != null) {
                    return null; // 同文件多个同名（重载/内部类）——不猜
                }
                sameFileHit = candidate;
            }
        }
        if (sameFileHit != null) {
            return text(sameFileHit.get("logicalId"));
        }
        if (candidates.size() == 1) {
            return text(candidates.get(0).get("logicalId"));
        }
        return null;
    }

    /** python:<rel>#<qual> → <rel>（候选节点行已带 file 时优先用行内值）。 */
    private static String fileOfLogicalId(String logicalId) {
        if (logicalId == null) {
            return null;
        }
        String body = logicalId.trim();
        if (body.startsWith("python:")) {
            body = body.substring("python:".length());
        }
        int hash = body.lastIndexOf('#');
        return hash > 0 ? body.substring(0, hash) : null;
    }

    /** 方法叶子名索引：logicalId 的 qual 尾段 → 节点行（排除 file-scope/route 合成）。 */
    private static Map<String, List<Map<String, Object>>> indexMethodsByLeafName(List<Map<String, Object>> nodes) {
        Map<String, List<Map<String, Object>>> index = new HashMap<String, List<Map<String, Object>>>();
        for (Map<String, Object> node : nodes) {
            String logicalId = text(node.get("logicalId"));
            if (!StringUtils.hasText(logicalId)) {
                continue;
            }
            if (logicalId.startsWith(ROUTE_SYNTHETIC_PREFIX)) {
                continue;
            }
            int hash = logicalId.lastIndexOf('#');
            String qual = hash >= 0 ? logicalId.substring(hash + 1) : logicalId;
            if ("file-scope".equals(qual)) {
                continue;
            }
            int dot = qual.lastIndexOf('.');
            String leaf = dot >= 0 ? qual.substring(dot + 1) : qual;
            if (!StringUtils.hasText(leaf)) {
                continue;
            }
            List<Map<String, Object>> bucket = index.get(leaf);
            if (bucket == null) {
                bucket = new ArrayList<Map<String, Object>>();
                index.put(leaf, bucket);
            }
            bucket.add(node);
        }
        return index;
    }

    /**
     * L1-route：routes（worker facts 自带 {method,path,handlerLogicalId}）转合成入口节点
     * + route→handler 的 CALLS 边。仅当 handler 在本项目 nodes 中存在才连边（宁缺勿错）。
     * Django 兜底路由（method=ANY/path=/）无真实 URL，按 handler 独立合成节点，
     * 避免全部视图共享同一入口节点导致等价类误折叠；装饰器路由（flask/fastapi 有真实
     * path）同名 route 共享节点。
     *
     * @return 追加的 route 边数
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
            String method = defaultText(text(route.get("method")), "ANY").trim().toUpperCase(java.util.Locale.ROOT);
            String path = defaultText(text(route.get("path")), "/");
            String handlerLogicalId = text(route.get("handlerLogicalId"));
            if (!StringUtils.hasText(handlerLogicalId)) {
                continue;
            }
            String handlerId = MethodNeo4jIds.storageId(projectId, handlerLogicalId.trim());
            if (!nodeIds.contains(handlerId)) {
                continue; // handler 不在图上：不构造
            }
            boolean fallbackRoute = "ANY".equals(method) && "/".equals(path.trim());
            String routeLogicalId = fallbackRoute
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
                routeNode.put("language", "python");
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
