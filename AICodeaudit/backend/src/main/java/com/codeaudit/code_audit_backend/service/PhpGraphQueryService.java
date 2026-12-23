package com.codeaudit.code_audit_backend.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * PHP 图查询服务（三期 M-G2，TODO-038）。
 * 可达性/路径/邻域查询，全部参数化 Cypher（不走 execute-query 透传）。
 * 分层铁律：仅查询结构调用图索引，不承载值流语义。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class PhpGraphQueryService {

    public static final int MAX_HOPS_LIMIT = 8;
    static final int ENTRY_CHAINS_ROW_LIMIT = 200;
    static final int PATHS_ROW_LIMIT = 20;
    static final int NEIGHBORHOOD_ROW_LIMIT = 300;
    static final int MAX_HOTSPOT_LIMIT = 50;

    private final Neo4jService neo4jService;

    /**
     * 反向入口可达性：给定 sink 方法，返回所有能通过 CALLS 链到达它的调用方，
     * 并标注哪些有关联的 :PhpRoute 入口节点。
     * 三侧 pending 过滤（同 by-file 端点范式）；polymorphic 边默认并入，
     * includePolymorphic=false 时仅保留确定性 CALLS 边。
     */
    public List<Map<String, Object>> queryEntryChains(Long projectId, String logicalId,
                                                       int maxHops, boolean includePolymorphic) {
        int hops = cap(maxHops);
        String cypher = "MATCH (sink:Method {projectId: $projectId, logicalId: $logicalId}) "
                + "WHERE coalesce(sink.pendingGraphBuildNew, false) = false "
                + "MATCH p = (caller:Method {projectId: $projectId})-[:CALLS*1.." + hops + "]->(sink) "
                + "WHERE coalesce(caller.pendingGraphBuildNew, false) = false "
                + "  AND all(n IN nodes(p) WHERE coalesce(n.pendingGraphBuildNew, false) = false) "
                + "  AND all(r IN relationships(p) WHERE $includePolymorphic OR coalesce(r.polymorphic, false) = false) "
                + "OPTIONAL MATCH (route:PhpRoute {projectId: $projectId})-[:ROUTES_TO]->(caller) "
                + "RETURN DISTINCT caller.logicalId AS callerLogicalId, caller.name AS callerName, "
                + "       caller.file AS callerFile, length(p) AS depth, "
                + "       [n IN nodes(p) | coalesce(n.logicalId, n.id)] AS path, "
                + "       sink.logicalId AS sinkLogicalId, "
                + "       route.uri AS routeUri, route.httpMethod AS routeHttpMethod, route.framework AS routeFramework "
                + "ORDER BY depth ASC LIMIT " + ENTRY_CHAINS_ROW_LIMIT;
        Map<String, Object> params = new HashMap<>();
        params.put("projectId", projectId);
        params.put("logicalId", logicalId);
        params.put("includePolymorphic", includePolymorphic);
        log.debug("[PHP_GRAPH] entry-chains projectId={} logicalId={} maxHops={}", projectId, logicalId, hops);
        return neo4jService.executeQuery(cypher, params);
    }

    /**
     * 两方法间最短路径：allShortestPaths over CALLS edges。
     * maxHops 帽防止大图穿越；pending 与 polymorphic 过滤与 entry-chains 一致。
     */
    public List<Map<String, Object>> queryPaths(Long projectId, String fromLogicalId, String toLogicalId,
                                                  int maxHops, boolean includePolymorphic) {
        int hops = cap(maxHops);
        String cypher = "MATCH (a:Method {projectId: $projectId, logicalId: $fromLogicalId}), "
                + "      (b:Method {projectId: $projectId, logicalId: $toLogicalId}) "
                + "WHERE coalesce(a.pendingGraphBuildNew, false) = false "
                + "  AND coalesce(b.pendingGraphBuildNew, false) = false "
                + "MATCH p = allShortestPaths((a)-[:CALLS*.." + hops + "]->(b)) "
                + "WHERE all(n IN nodes(p) WHERE coalesce(n.pendingGraphBuildNew, false) = false) "
                + "  AND all(r IN relationships(p) WHERE $includePolymorphic OR coalesce(r.polymorphic, false) = false) "
                + "RETURN [n IN nodes(p) | coalesce(n.logicalId, n.id)] AS path, length(p) AS hops "
                + "LIMIT " + PATHS_ROW_LIMIT;
        Map<String, Object> params = new HashMap<>();
        params.put("projectId", projectId);
        params.put("fromLogicalId", fromLogicalId);
        params.put("toLogicalId", toLogicalId);
        params.put("includePolymorphic", includePolymorphic);
        log.debug("[PHP_GRAPH] paths projectId={} from={} to={} maxHops={}", projectId, fromLogicalId, toLogicalId, hops);
        return neo4jService.executeQuery(cypher, params);
    }

    /**
     * N 跳邻域展开：前端关系图页的展开查询原语。语言中立——PHP / Go / Python 的方法都在同一张
     * Method 图里（polymorphic 属性仅 PHP 边有，其余语言恒 false）。
     * direction: both（双向，默认）| out（被调方）| in（调用方）
     */
    public List<Map<String, Object>> queryNeighborhood(Long projectId, String logicalId,
                                                         int hops, String direction, boolean includePolymorphic) {
        int cappedHops = cap(hops);
        String dirClause = neighborhoodDirectionClause(cappedHops, direction);
        String cypher = "MATCH (m:Method {projectId: $projectId, logicalId: $logicalId}) "
                + "WHERE coalesce(m.pendingGraphBuildNew, false) = false "
                + "MATCH p = " + dirClause + " "
                + "WHERE coalesce(neighbor.pendingGraphBuildNew, false) = false "
                + "  AND all(n IN nodes(p) WHERE coalesce(n.pendingGraphBuildNew, false) = false) "
                + "  AND all(r IN relationships(p) WHERE $includePolymorphic OR coalesce(r.polymorphic, false) = false) "
                // vendor / synthetic：路由合成节点（python-route: / go-route:）与 vendor 符号不是业务调用方，
                // 调用方（含审计上下文的「调用方 Top5」）按标记自行过滤
                + "RETURN DISTINCT m.logicalId AS rootLogicalId, m.name AS rootName, "
                + "       coalesce(neighbor.logicalId, neighbor.id) AS logicalId, neighbor.name AS name, "
                + "       neighbor.file AS file, neighbor.className AS className, "
                + "       coalesce(neighbor.vendor, false) AS vendor, "
                + "       coalesce(neighbor.synthetic, false) AS synthetic "
                + "LIMIT " + NEIGHBORHOOD_ROW_LIMIT;
        Map<String, Object> params = new HashMap<>();
        params.put("projectId", projectId);
        params.put("logicalId", logicalId);
        params.put("includePolymorphic", includePolymorphic);
        log.debug("[PHP_GRAPH] neighborhood projectId={} logicalId={} hops={} dir={}", projectId, logicalId, cappedHops, direction);
        return neo4jService.executeQuery(cypher, params);
    }

    /**
     * PHP File/Class/Route/Method 语义邻域：返回 Neo4j 原生节点与关系行，
     * 可直接由前端 ReactFlow 消费。
     */
    public List<Map<String, Object>> querySemanticNeighborhood(Long projectId, String logicalId) {
        return querySemanticNeighborhood(projectId, logicalId, "Method");
    }

    /**
     * 按 PHP 语义节点类型查询邻域。标签由白名单映射到 Cypher 片段，
     * 不接受用户输入直接拼接，避免标签注入。
     */
    public List<Map<String, Object>> querySemanticNeighborhood(Long projectId, String logicalId,
                                                                 String nodeType) {
        String label = semanticNodeLabel(nodeType);
        String cypher = "MATCH (root:" + label + ") WHERE root.projectId = $projectId "
                + "AND (root.id = $logicalId OR root.logicalId = $logicalId) "
                + "AND coalesce(root.pendingGraphBuildNew, false) = false "
                + "MATCH (root)-[r]-(neighbor) "
                + "WHERE neighbor.projectId = $projectId "
                + "AND coalesce(neighbor.pendingGraphBuildNew, false) = false "
                + "RETURN root, r, neighbor LIMIT " + NEIGHBORHOOD_ROW_LIMIT;
        Map<String, Object> params = new HashMap<>();
        params.put("projectId", projectId);
        params.put("logicalId", logicalId);
        log.debug("[PHP_GRAPH] semantic-neighborhood projectId={} logicalId={}", projectId, logicalId);
        return neo4jService.executeQuery(cypher, params);
    }

    /**
     * PHP 图规模与 fan-in/fan-out 热点统计。
     *
     * <p>统计只读取当前有效图，不依赖 APOC 或 Neo4j 5.x 专属子查询。
     * fan-in/fan-out 分开查询后在 Java 侧合并，避免 OPTIONAL MATCH 笛卡尔积。</p>
     */
    public Map<String, Object> queryGraphStats(Long projectId, int hotspotLimit) {
        int limit = capHotspotLimit(hotspotLimit);
        Map<String, Object> params = new HashMap<>();
        params.put("projectId", projectId);

        String nodeCypher = "MATCH (n) "
                + "WHERE n.projectId = $projectId "
                + "AND coalesce(n.pendingGraphBuildNew, false) = false "
                + "WITH labels(n) AS labels "
                + "UNWIND labels AS label "
                + "RETURN label, count(*) AS count "
                + "ORDER BY label";
        String edgeCypher = "MATCH (a)-[r]->(b) "
                + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
                + "AND coalesce(a.pendingGraphBuildNew, false) = false "
                + "AND coalesce(b.pendingGraphBuildNew, false) = false "
                + "AND coalesce(r.pendingGraphBuildNew, false) = false "
                + "RETURN type(r) AS type, count(*) AS count "
                + "ORDER BY type";
        String nodeTotalCypher = "MATCH (n) "
                + "WHERE n.projectId = $projectId "
                + "AND coalesce(n.pendingGraphBuildNew, false) = false "
                + "RETURN count(n) AS count";
        String fanInCypher = "MATCH (caller:Method)-[r:CALLS]->(m:Method) "
                + "WHERE caller.projectId = $projectId AND m.projectId = $projectId "
                + "AND coalesce(caller.pendingGraphBuildNew, false) = false "
                + "AND coalesce(m.pendingGraphBuildNew, false) = false "
                + "AND coalesce(r.pendingGraphBuildNew, false) = false "
                + "RETURN coalesce(m.logicalId, m.id) AS logicalId, m.name AS name, "
                + "m.className AS className, m.file AS file, count(*) AS fanIn "
                + "ORDER BY fanIn DESC LIMIT " + limit;
        String fanOutCypher = "MATCH (m:Method)-[r:CALLS]->(callee:Method) "
                + "WHERE m.projectId = $projectId AND callee.projectId = $projectId "
                + "AND coalesce(m.pendingGraphBuildNew, false) = false "
                + "AND coalesce(callee.pendingGraphBuildNew, false) = false "
                + "AND coalesce(r.pendingGraphBuildNew, false) = false "
                + "RETURN coalesce(m.logicalId, m.id) AS logicalId, m.name AS name, "
                + "m.className AS className, m.file AS file, count(*) AS fanOut "
                + "ORDER BY fanOut DESC LIMIT " + limit;

        List<Map<String, Object>> nodeRows = safeRows(neo4jService.executeQuery(nodeCypher, params));
        List<Map<String, Object>> edgeRows = safeRows(neo4jService.executeQuery(edgeCypher, params));
        List<Map<String, Object>> nodeTotalRows =
                safeRows(neo4jService.executeQuery(nodeTotalCypher, params));
        List<Map<String, Object>> fanInRows = safeRows(neo4jService.executeQuery(fanInCypher, params));
        List<Map<String, Object>> fanOutRows = safeRows(neo4jService.executeQuery(fanOutCypher, params));

        List<Map<String, Object>> hotspots = mergeHotspots(fanInRows, fanOutRows);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("nodesByLabel", nodeRows);
        result.put("edgesByType", edgeRows);
        result.put("hotspots", hotspots);
        result.put("hotspotLimit", limit);
        result.put("totalNodes", sumCounts(nodeTotalRows, "count"));
        result.put("totalEdges", sumCounts(edgeRows, "count"));
        return result;
    }

    private static String semanticNodeLabel(String nodeType) {
        if ("PhpClass".equalsIgnoreCase(nodeType)) {
            return "PhpClass";
        }
        if ("PhpRoute".equalsIgnoreCase(nodeType)) {
            return "PhpRoute";
        }
        if ("PhpFile".equalsIgnoreCase(nodeType)) {
            return "PhpFile";
        }
        return "Method";
    }

    // ---------------------------------------------------------------- 工具

    private static int cap(int hops) {
        return Math.min(Math.max(1, hops), MAX_HOPS_LIMIT);
    }

    private static int capHotspotLimit(int limit) {
        return Math.min(Math.max(1, limit), MAX_HOTSPOT_LIMIT);
    }

    private static List<Map<String, Object>> safeRows(List<Map<String, Object>> rows) {
        return rows == null ? Collections.<Map<String, Object>>emptyList() : rows;
    }

    private static int sumCounts(List<Map<String, Object>> rows, String field) {
        int total = 0;
        for (Map<String, Object> row : rows) {
            total += parseInt(row.get(field));
        }
        return total;
    }

    private static List<Map<String, Object>> mergeHotspots(List<Map<String, Object>> fanInRows,
                                                            List<Map<String, Object>> fanOutRows) {
        Map<String, Map<String, Object>> byLogicalId = new LinkedHashMap<>();
        mergeHotspotDimension(byLogicalId, fanInRows, "fanIn");
        mergeHotspotDimension(byLogicalId, fanOutRows, "fanOut");
        List<Map<String, Object>> result = new ArrayList<>(byLogicalId.values());
        Collections.sort(result, (left, right) ->
                Integer.compare(hotspotTotal(right), hotspotTotal(left)));
        return result;
    }

    private static void mergeHotspotDimension(Map<String, Map<String, Object>> target,
                                               List<Map<String, Object>> rows,
                                               String dimension) {
        for (Map<String, Object> row : rows) {
            Object rawId = row.get("logicalId");
            if (rawId == null) {
                continue;
            }
            String logicalId = String.valueOf(rawId);
            Map<String, Object> merged = target.get(logicalId);
            if (merged == null) {
                merged = new LinkedHashMap<>();
                merged.put("logicalId", logicalId);
                merged.put("name", row.get("name"));
                merged.put("className", row.get("className"));
                merged.put("file", row.get("file"));
                merged.put("fanIn", 0);
                merged.put("fanOut", 0);
                target.put(logicalId, merged);
            }
            merged.put(dimension, parseInt(row.get(dimension)));
            merged.put("total", hotspotTotal(merged));
        }
    }

    private static int hotspotTotal(Map<String, Object> row) {
        return parseInt(row.get("fanIn")) + parseInt(row.get("fanOut"));
    }

    private static int parseInt(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(value));
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    /** 邻域方向子句：仅三种合法值，直接格式化为 Cypher 片段（无用户输入注入风险）。 */
    private static String neighborhoodDirectionClause(int hops, String direction) {
        String range = "[:CALLS*1.." + hops + "]";
        if ("out".equalsIgnoreCase(direction)) {
            return "(m)-" + range + "->(neighbor:Method {projectId: $projectId})";
        }
        if ("in".equalsIgnoreCase(direction)) {
            return "(m)<-" + range + "-(neighbor:Method {projectId: $projectId})";
        }
        return "(m)-" + range + "-(neighbor:Method {projectId: $projectId})";
    }
}
