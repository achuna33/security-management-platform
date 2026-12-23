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

    /** M-G1 语义分层图（:PhpFile/:PhpClass/:PhpRoute + 六关系边）。 */
    private final PhpSemanticGraphPersistenceService semanticGraphPersistenceService;

    /** M-G4：保存已落库 PHP 图的完整快照，供历史 graph-diff 使用。 */
    private final PhpGraphSnapshotService graphSnapshotService;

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
            node.put("sourceBoundary", symbol.get("sourceBoundary"));
            node.put("framework", index.getFramework());
            // worker 按需解析的 vendor 符号（只进图、不产 finding）：标记透传，图查询侧据此与业务代码区分
            if (Boolean.TRUE.equals(symbol.get("vendor"))) {
                node.put("vendor", Boolean.TRUE);
            }
            nodes.add(node);
        }
        // M-R2a：主边 / 备选 / 扇出溢出聚合（PhpCallGraphEdgeBuilder）
        PhpCallGraphEdgeBuilder.Result edgeResult = PhpCallGraphEdgeBuilder.build(index);
        nodes.addAll(edgeResult.extraNodes);
        graph.put("nodes", nodes);
        graph.put("edges", edgeResult.edges);
        graph.put("routes", index.getRoutes() == null ? Collections.emptyList() : index.getRoutes());
        return graph;
    }

    /** 落图（事务 + graphBuildId 隔离 + 失败回滚，镜像 Go 引擎）。 */
    public void persist(Long projectId, String analysisRunId, Map<String, Object> callGraph) {
        persist(projectId, analysisRunId, callGraph, null);
    }

    /**
     * M-G1：扩展 persist——rawFacts（worker 原始文档）非空时同步落语义分层图
     *（:PhpFile/:PhpClass/:PhpRoute + CONTAINS/DECLARED_IN/EXTENDS/IMPLEMENTS/USES_TRAIT/ROUTES_TO），
     * 与主图同 graphBuildId 隔离，失败回滚含语义层。
     *
     * @param rawFacts worker php-facts 原始文档（symbols 含 class 行 + routes）
     */
    public void persist(Long projectId, String analysisRunId, Map<String, Object> callGraph,
                        java.util.Map<String, Object> rawFacts) {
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
            // M-G1 语义分层图（同 graphBuildId；结构事实，量小直写）
            if (rawFacts != null && !rawFacts.isEmpty()) {
                PhpSemanticGraphPersistenceService.SemanticRows semanticRows =
                        PhpSemanticGraphPersistenceService.buildRows(
                                projectId,
                                rawList(rawFacts.get("symbols")),
                                rawList(rawFacts.get("routes")),
                                nodes);
                semanticGraphPersistenceService.persist(projectId, graphBuildId, semanticRows);
            }
            methodCallGraphService.cleanupProjectGraphBuild(projectId, graphBuildId);
            semanticGraphPersistenceService.cleanup(projectId, graphBuildId);
            graphSnapshotService.capture(projectId, graphBuildId);
            log.info("[PHP_SAST] 调用图落库完成 projectId={} nodes={} edges={} graphBuildId={}",
                    projectId, nodes.size(), edges.size(), graphBuildId);
        } catch (RuntimeException failure) {
            try {
                methodCallGraphService.rollbackProjectGraphBuild(projectId, graphBuildId);
                semanticGraphPersistenceService.rollback(projectId, graphBuildId);
            } catch (RuntimeException ignored) {
                // 保留原始落图失败异常
            }
            throw failure;
        }
    }

    /**
     * M-G4 增量图更新：按 rawFacts.affectedFiles 删除旧 PHP 子图，
     * 再写入本次 Worker 回传的受影响节点/边；语义层采用同一 affectedFiles。
     */
    public void persistIncremental(Long projectId, String analysisRunId,
                                   Map<String, Object> callGraph,
                                   java.util.Map<String, Object> rawFacts) {
        if (projectId == null) {
            return;
        }
        List<String> affectedFiles = stringList(rawFacts != null ? rawFacts.get("affectedFiles") : null);
        if (affectedFiles.isEmpty()) {
            log.warn("[PHP_SAST] 增量 facts 缺少 affectedFiles，跳过增量图写入 projectId={}", projectId);
            return;
        }
        String graphBuildId = "php-sast:" + defaultText(analysisRunId, String.valueOf(System.currentTimeMillis()));
        List<Map<String, Object>> nodes = nodeRows(projectId, callGraph != null ? callGraph.get("nodes") : null);
        List<Map<String, Object>> edges = edgeRows(projectId, callGraph != null ? callGraph.get("edges") : null);
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        accumulator.merge(new CallGraphFilePayload("php-analysis-worker-incremental", "php", nodes, edges));
        PhpSemanticGraphPersistenceService.SemanticRows semanticRows =
                PhpSemanticGraphPersistenceService.buildRows(
                        projectId,
                        rawList(rawFacts.get("symbols")),
                        rawList(rawFacts.get("routes")),
                        nodes);
        methodCallGraphService.replaceProjectCallGraphFiles(
                projectId, affectedFiles, accumulator, graphBuildId);
        semanticGraphPersistenceService.persistIncremental(
                projectId, graphBuildId, affectedFiles, semanticRows);
        graphSnapshotService.capture(projectId, graphBuildId);
    }

    private static java.util.List<Map<String, Object>> rawList(Object raw) {
        java.util.List<Map<String, Object>> result = new java.util.ArrayList<Map<String, Object>>();
        if (raw instanceof Iterable) {
            for (Object item : (Iterable<?>) raw) {
                if (item instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> row = (Map<String, Object>) item;
                    result.add(row);
                }
            }
        }
        return result;
    }

    private static List<String> stringList(Object raw) {
        List<String> result = new ArrayList<String>();
        if (raw instanceof Iterable) {
            for (Object item : (Iterable<?>) raw) {
                if (item != null && StringUtils.hasText(String.valueOf(item))) {
                    result.add(String.valueOf(item));
                }
            }
        }
        return result;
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
            copy(row, source, "file", "startLine", "endLine", "framework", "synthetic", "vendor");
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
            copy(row, source, "line", "callType", "dispatchType", "confidence", "polymorphic",
                    "primary", "targetsCount", "aggregated", "targetsSample");
            // PHP facts 用 callType；共享 Cypher 侧字段为 dispatchType——双向同步避免落空
            if (row.get("dispatchType") == null && row.get("callType") != null) {
                row.put("dispatchType", row.get("callType"));
            }
            if (row.get("callType") == null && row.get("dispatchType") != null) {
                row.put("callType", row.get("dispatchType"));
            }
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
