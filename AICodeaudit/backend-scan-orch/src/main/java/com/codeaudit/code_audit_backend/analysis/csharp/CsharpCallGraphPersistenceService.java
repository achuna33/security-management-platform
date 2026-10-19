package com.codeaudit.code_audit_backend.analysis.csharp;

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
import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class CsharpCallGraphPersistenceService {

    public static final String GRAPH_SOURCE = "CSHARP_WORKER";

    private final MethodCallGraphService methodCallGraphService;

    public Map<String, Object> buildGraph(Map<String, Object> facts) {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        if (facts == null) {
            graph.put("nodes", Collections.emptyList());
            graph.put("edges", Collections.emptyList());
            graph.put("language", "csharp");
            return graph;
        }
        graph.put("nodes", facts.get("symbols") == null ? Collections.emptyList() : facts.get("symbols"));
        graph.put("edges", facts.get("calls") == null ? Collections.emptyList() : facts.get("calls"));
        graph.put("language", "csharp");
        return graph;
    }

    public void persist(Long projectId, String analysisRunId, Map<String, Object> callGraph) {
        if (projectId == null || callGraph == null || callGraph.isEmpty()) {
            return;
        }
        List<Map<String, Object>> nodes = nodeRows(projectId, callGraph.get("nodes"));
        List<Map<String, Object>> edges = edgeRows(projectId, callGraph.get("edges"), callGraph.get("nodes"), nodes);
        if (nodes.isEmpty() && edges.isEmpty()) {
            return;
        }
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        accumulator.merge(new CallGraphFilePayload("csharp-analysis-worker", "csharp", nodes, edges));
        String graphBuildId = "csharp-sast:" + defaultText(analysisRunId, String.valueOf(System.currentTimeMillis()));
        try {
            methodCallGraphService.persistProjectCallGraph(projectId, accumulator, null, graphBuildId);
            methodCallGraphService.cleanupProjectGraphBuild(projectId, graphBuildId);
            log.info("[CSHARP_SAST] 调用图落库完成 projectId={} nodes={} edges={} graphBuildId={}",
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

    public void persistIncremental(Long projectId, String analysisRunId,
                                   Map<String, Object> callGraph,
                                   Map<String, Object> rawFacts) {
        if (projectId == null) {
            return;
        }
        List<String> affectedFiles = stringList(rawFacts != null ? rawFacts.get("affectedFiles") : null);
        if (affectedFiles.isEmpty()) {
            log.warn("[CSHARP_SAST] 增量 facts 缺少 affectedFiles，跳过增量图写入 projectId={}", projectId);
            return;
        }
        String graphBuildId = "csharp-sast:" + defaultText(analysisRunId, String.valueOf(System.currentTimeMillis()));
        List<Map<String, Object>> nodes = nodeRows(projectId, callGraph != null ? callGraph.get("nodes") : null);
        List<Map<String, Object>> edges = edgeRows(projectId, callGraph != null ? callGraph.get("edges") : null,
                callGraph != null ? callGraph.get("nodes") : null, nodes);
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        accumulator.merge(new CallGraphFilePayload("csharp-analysis-worker-incremental", "csharp", nodes, edges));
        methodCallGraphService.replaceProjectCallGraphFiles(
                projectId, affectedFiles, accumulator, graphBuildId);
        log.info("[CSHARP_SAST] 增量调用图落库 projectId={} files={} nodes={} edges={} graphBuildId={}",
                projectId, affectedFiles.size(), nodes.size(), edges.size(), graphBuildId);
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
            if (!isMethodLike(source.get("kind"))) {
                continue;
            }
            String logicalId = text(source.get("logicalId"));
            if (!StringUtils.hasText(logicalId)) {
                continue;
            }
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("id", MethodNeo4jIds.storageId(projectId, logicalId));
            row.put("logicalId", logicalId);
            row.put("name", defaultText(text(source.get("name")), "unknown"));
            row.put("className", defaultText(firstText(source, "className", "fqcn", "file"), logicalId));
            row.put("signature", logicalId);
            row.put("projectId", projectId);
            row.put("language", "csharp");
            copy(row, source, "file", "startLine", "endLine");
            result.add(row);
        }
        return result;
    }

    private List<Map<String, Object>> edgeRows(Long projectId, Object rawEdges, Object rawNodes,
                                               List<Map<String, Object>> nodeRowsOut) {
        Map<String, List<String>> methodsByName = indexMethodLogicalIds(rawNodes);
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        if (!(rawEdges instanceof Iterable)) {
            return result;
        }
        java.util.Set<String> unresolvedNodeIds = new java.util.LinkedHashSet<String>();
        int unresolvedCallCount = 0;
        for (Object item : (Iterable<?>) rawEdges) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<?, ?> source = (Map<?, ?>) item;
            String callerId = firstText(source, "callerLogicalId", "callerId", "from");
            String calleeId = firstText(source, "calleeLogicalId", "calleeId", "to");
            if (!isLogicalId(calleeId)) {
                calleeId = uniqueMethodLogicalId(methodsByName, firstText(source, "to"), callerId);
            }
            if (!isLogicalId(callerId)) {
                continue;
            }
            if (!isLogicalId(calleeId)) {
                // TODO-143（对齐 Go <unresolved> / PHP php:unresolved 图侧口径）：callee 无法解析
                //（扩展方法/LINQ 目标 metadata-only、委托/事件目标无源码、绑定失败）时不再静默丢边——
                // 保留为 csharp:unresolved 合成节点边，未解析调用可观测可诊断
                String calleeName = defaultText(text(source.get("to")), "unknown");
                int line = lineNumber(source.get("line"));
                String unresolvedLogicalId = "csharp:unresolved:" + callerId + "#" + line
                        + "[" + calleeName + "]";
                if (unresolvedNodeIds.add(unresolvedLogicalId)) {
                    Map<String, Object> node = new HashMap<String, Object>();
                    node.put("id", MethodNeo4jIds.storageId(projectId, unresolvedLogicalId));
                    node.put("logicalId", unresolvedLogicalId);
                    node.put("name", "未解析调用 (" + calleeName + ")");
                    node.put("className", unresolvedLogicalId);
                    node.put("signature", unresolvedLogicalId);
                    node.put("projectId", projectId);
                    node.put("language", "csharp");
                    node.put("synthetic", Boolean.TRUE);
                    nodeRowsOut.add(node);
                }
                Map<String, Object> row = new HashMap<String, Object>();
                row.put("callerId", MethodNeo4jIds.storageId(projectId, callerId));
                row.put("calleeId", MethodNeo4jIds.storageId(projectId, unresolvedLogicalId));
                row.put("sources", Collections.singletonList(GRAPH_SOURCE));
                row.put("callType", defaultText(text(source.get("kind")), "call"));
                row.put("confidence", "LOW");
                copy(row, source, "line");
                result.add(row);
                unresolvedCallCount++;
                continue;
            }
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("callerId", MethodNeo4jIds.storageId(projectId, callerId));
            row.put("calleeId", MethodNeo4jIds.storageId(projectId, calleeId));
            row.put("sources", Collections.singletonList(GRAPH_SOURCE));
            row.put("callType", defaultText(text(source.get("kind")), "call"));
            copy(row, source, "line", "confidence");
            result.add(row);
        }
        if (unresolvedCallCount > 0) {
            log.warn("[BLIND_SPOT] projectId={} C# 未解析调用边 {} 条已保留为 csharp:unresolved 合成节点"
                    + "（扩展方法/LINQ/委托目标无源码等），对应跳在图上标记为可诊断断点", projectId, unresolvedCallCount);
        }
        return result;
    }

    private static int lineNumber(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        if (value != null) {
            try {
                return Integer.parseInt(String.valueOf(value).trim());
            } catch (NumberFormatException ignored) {
                return 0;
            }
        }
        return 0;
    }

    private static boolean isMethodLike(Object kind) {
        if (kind == null) {
            return false;
        }
        String value = String.valueOf(kind).trim().toLowerCase(Locale.ROOT);
        return "method".equals(value) || "function".equals(value) || "il-method".equals(value);
    }

    private static Map<String, List<String>> indexMethodLogicalIds(Object rawNodes) {
        Map<String, List<String>> index = new HashMap<String, List<String>>();
        if (!(rawNodes instanceof Iterable)) {
            return index;
        }
        for (Object item : (Iterable<?>) rawNodes) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<?, ?> source = (Map<?, ?>) item;
            if (!isMethodLike(source.get("kind"))) {
                continue;
            }
            String logicalId = text(source.get("logicalId"));
            String name = text(source.get("name"));
            if (!StringUtils.hasText(logicalId) || !StringUtils.hasText(name)) {
                continue;
            }
            String key = name.toLowerCase(Locale.ROOT);
            List<String> ids = index.get(key);
            if (ids == null) {
                ids = new ArrayList<String>();
                index.put(key, ids);
            }
            ids.add(logicalId);
        }
        return index;
    }

    private static String uniqueMethodLogicalId(Map<String, List<String>> methodsByName,
                                                String calleeName,
                                                String callerLogicalId) {
        if (!StringUtils.hasText(calleeName)) {
            return null;
        }
        List<String> hits = methodsByName.get(calleeName.toLowerCase(Locale.ROOT));
        if (hits == null || hits.isEmpty()) {
            return null;
        }
        if (hits.size() == 1) {
            return hits.get(0);
        }
        if (!StringUtils.hasText(callerLogicalId)) {
            return null;
        }
        String sameFile = null;
        for (String id : hits) {
            if (sameFileHint(callerLogicalId, id)) {
                if (sameFile != null) {
                    return null;
                }
                sameFile = id;
            }
        }
        return sameFile;
    }

    private static boolean sameFileHint(String callerLogicalId, String calleeLogicalId) {
        int callerHash = callerLogicalId.indexOf('#');
        int calleeHash = calleeLogicalId.indexOf('#');
        if (callerHash <= 0 || calleeHash <= 0) {
            return false;
        }
        return callerLogicalId.substring(0, callerHash).equals(calleeLogicalId.substring(0, calleeHash));
    }

    private static List<String> stringList(Object raw) {
        List<String> result = new ArrayList<String>();
        if (raw instanceof Iterable) {
            for (Object item : (Iterable<?>) raw) {
                if (item != null && StringUtils.hasText(String.valueOf(item))) {
                    result.add(String.valueOf(item).replace('\\', '/'));
                }
            }
        }
        return result;
    }

    /** Roslyn often emits short names in from/to; only persist edges that already have logical ids. */
    private static boolean isLogicalId(String value) {
        return StringUtils.hasText(value)
                && (value.startsWith("csharp:") || value.startsWith("csharp-il:") || value.startsWith("asp:"));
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
