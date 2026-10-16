package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.audit.callchain.CallsPathQueryBuilder;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.neo4j.Neo4jRowMapper;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalImpactService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalSastFilter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Record;
import org.neo4j.driver.Result;
import org.neo4j.driver.Session;
import org.neo4j.driver.TransactionConfig;
import org.neo4j.driver.types.Node;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * SAST 断链诊断：只读 Neo4j，帮助区分调用图缺边、查询截断和指定入口不可达。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class SastChainDiagnosticsService {

    private final Driver neo4jDriver;
    private final SastScanProperties sastScanProperties;
    private final IncrementalImpactService incrementalImpactService;
    private final TaintTrackingCoordinator taintTrackingCoordinator;
    private final SastCallChainQueryService sastCallChainQueryService;

    public Map<String, Object> diagnose(int projectId,
                                        String from,
                                        String sinkPattern,
                                        Integer callChainLimitOverride) {
        return diagnose(projectId, from, sinkPattern, callChainLimitOverride, null);
    }

    public Map<String, Object> diagnose(int projectId,
                                        String from,
                                        String sinkPattern,
                                        Integer callChainLimitOverride,
                                        List<String> changedFiles) {
        return diagnose(projectId, from, sinkPattern, callChainLimitOverride, changedFiles, false);
    }

    public Map<String, Object> diagnose(int projectId,
                                        String from,
                                        String sinkPattern,
                                        Integer callChainLimitOverride,
                                        List<String> changedFiles,
                                        boolean runTaintDiagnostics) {
        int limit = SastCallChainQueryService.resolveEffectiveCallChainLimit(
                sastScanProperties.getCallChainLimit(), callChainLimitOverride);
        int maxDepth = Math.max(1, sastScanProperties.getCallChainMaxDepth());
        int sinkScanLimit = SastCallChainQueryService.resolveSinkScanLimit(limit);
        String normalizedSinkPattern = normalizeDiagnosticSinkPattern(sinkPattern);

        Map<String, Object> params = new HashMap<String, Object>();
        params.put("projectId", Long.valueOf(projectId));
        params.put("sinkPattern", normalizedSinkPattern);
        params.put("limit", Long.valueOf(limit));
        params.put("sinkScanLimit", Long.valueOf(sinkScanLimit));
        if (StringUtils.hasText(from)) {
            params.put("from", from.trim());
        }

        long start = System.currentTimeMillis();
        Map<String, Object> out = new HashMap<String, Object>();
        out.put("projectId", projectId);
        out.put("from", from);
        out.put("sinkPattern", sinkPattern);
        out.put("normalizedSinkPattern", normalizedSinkPattern);
        out.put("limit", limit);
        out.put("maxDepth", maxDepth);
        out.put("sinkScanLimit", sinkScanLimit);

        TransactionConfig txConfig = readTxConfig();
        try (Session session = neo4jDriver.session()) {
            long sinkCount = countMatchingSinks(session, params, txConfig);
            long rawPathCount = countRawPaths(session, params, maxDepth, txConfig);
            int returnedPathCount = countReturnedPathSample(session, params, maxDepth, txConfig);
            boolean likelyLimited = SastCallChainQueryService.isLikelyLimited(
                    sinkCount, returnedPathCount, limit, sinkScanLimit)
                    || rawPathCount >= limit
                    || (sinkCount >= 0 && sinkCount > sinkScanLimit);

            out.put("sinkCount", sinkCount);
            out.put("rawPathCount", rawPathCount);
            out.put("returnedPathCount", returnedPathCount);
            out.put("likelyLimited", likelyLimited);
            MapperCallerGraphQueryResult mapperCallerGraph =
                    sastCallChainQueryService.queryMapperCallerGraphBySinkPattern(
                            projectId,
                            normalizedSinkPattern,
                            Integer.valueOf(limit),
                            Integer.valueOf(maxDepth),
                            Integer.valueOf(sastScanProperties.getNeo4jQueryTimeoutSeconds()));
            out.put("mapperCallerGraph", mapperCallerGraph.toMap());

            if (StringUtils.hasText(from)) {
                long exactChainCount = countExactChainsFrom(session, params, maxDepth, txConfig);
                out.put("exactChainFound", exactChainCount > 0);
                out.put("exactChainCount", exactChainCount);
                List<Map<String, Object>> nearest = queryNearestReachableNodes(session, params, maxDepth, txConfig);
                out.put("nearestReachableNodes", nearest);
                out.put("missingCandidateEdges", buildMissingCandidateEdges(from, nearest,
                        normalizedSinkPattern, exactChainCount));
                List<Map<String, Object>> exactChainSample = exactChainCount > 0
                        ? queryExactChainSampleFrom(session, params, maxDepth, txConfig)
                        : new ArrayList<Map<String, Object>>();
                out.put("exactChainSample", exactChainSample);
                out.put("incrementalDiagnostics", buildIncrementalDiagnostics(
                        projectId, from, changedFiles, exactChainSample, nearest));
                out.put("taintDiagnostics", buildTaintDiagnostics(
                        projectId, out, exactChainSample, runTaintDiagnostics));
            } else {
                out.put("incrementalDiagnostics", buildIncrementalDiagnostics(
                        projectId, from, changedFiles, new ArrayList<Map<String, Object>>(),
                        new ArrayList<Map<String, Object>>()));
                out.put("taintDiagnostics", buildTaintDiagnostics(
                        projectId, out, new ArrayList<Map<String, Object>>(), runTaintDiagnostics));
            }

            out.put("recommendations", buildRecommendations(likelyLimited, sinkCount, rawPathCount,
                    returnedPathCount, limit, sinkScanLimit, from, out));
            out.put("elapsedMs", System.currentTimeMillis() - start);
            return out;
        }
    }

    static String normalizeDiagnosticSinkPattern(String sinkPattern) {
        if (!StringUtils.hasText(sinkPattern)) {
            return ".*";
        }
        String trimmed = sinkPattern.trim();
        if (trimmed.contains(".*") || trimmed.startsWith("^") || trimmed.endsWith("$")) {
            return trimmed;
        }
        return SastCallChainQueryService.normalizeSinkPattern(trimmed);
    }

    private long countMatchingSinks(Session session,
                                    Map<String, Object> params,
                                    TransactionConfig txConfig) {
        String cypher = CallsPathQueryBuilder.sinkCountQuery("cnt");
        return readLong(session, cypher, params, "cnt", txConfig);
    }

    /**
     * Phase 3：rawPath/样本计数改走与真实扫描同源的反锚定形态（CallsPathQueryBuilder）——
     * 此前为正向 (root)-[:CALLS*]->(sink) 展开，恰是 TODO-084 治理掉的易超时方向，
     * 且与真实查询的可见性/排序口径持续漂移；诊断结论自此跟随真实扫描演进。
     */
    private long countRawPaths(Session session,
                               Map<String, Object> params,
                               int maxDepth,
                               TransactionConfig txConfig) {
        String cypher = CallsPathQueryBuilder.reversePathCountOverFirstSinkPage(maxDepth);
        return readLong(session, cypher, params, "cnt", txConfig);
    }

    private int countReturnedPathSample(Session session,
                                        Map<String, Object> params,
                                        int maxDepth,
                                        TransactionConfig txConfig) {
        String cypher = CallsPathQueryBuilder.reversePathSampleOverFirstSinkPage(maxDepth);
        return session.readTransaction(tx -> {
            int count = 0;
            Result result = tx.run(cypher, params);
            while (result.hasNext()) {
                result.next();
                count++;
            }
            return Integer.valueOf(count);
        }, txConfig).intValue();
    }

    private long countExactChainsFrom(Session session,
                                      Map<String, Object> params,
                                      int maxDepth,
                                      TransactionConfig txConfig) {
        // start 锚定的正向存在性查询（方向语义必需：from 已知）；谓词片段与主查询同源
        String cypher = "MATCH (start:Method) "
                + "WHERE " + CallsPathQueryBuilder.nodeVisiblePredicate("start") + " "
                + "AND coalesce(start.logicalId, start.id) = $from "
                + "MATCH (sink:Method) "
                + "WHERE " + CallsPathQueryBuilder.nodeVisiblePredicate("sink") + " "
                + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                + "MATCH path = (start)-[:CALLS*1.." + maxDepth + "]->(sink) "
                + "WHERE " + CallsPathQueryBuilder.pathVisibilityPredicate() + " "
                + "RETURN count(path) AS cnt";
        return readLong(session, cypher, params, "cnt", txConfig);
    }

    private List<Map<String, Object>> queryNearestReachableNodes(Session session,
                                                                 Map<String, Object> params,
                                                                 int maxDepth,
                                                                 TransactionConfig txConfig) {
        String cypher = "MATCH (start:Method) "
                + "WHERE " + CallsPathQueryBuilder.nodeVisiblePredicate("start") + " "
                + "AND coalesce(start.logicalId, start.id) = $from "
                + "MATCH path = (start)-[:CALLS*0.." + maxDepth + "]->(node:Method) "
                + "WHERE " + CallsPathQueryBuilder.nodeVisiblePredicate("node") + " "
                + "AND " + CallsPathQueryBuilder.pathVisibilityPredicate("pathNode", "rel", "path") + " "
                + "RETURN node, length(path) AS depth "
                + "ORDER BY depth DESC, coalesce(node.logicalId, node.id), node.id LIMIT 10";
        return session.readTransaction(tx -> {
            List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
            Result result = tx.run(cypher, params);
            while (result.hasNext()) {
                Record record = result.next();
                Map<String, Object> row = new HashMap<String, Object>();
                if (!record.get("node").isNull()) {
                    Node node = record.get("node").asNode();
                    row.put("node", Neo4jRowMapper.toMethodNodeMap(node));
                    Map<String, Object> props = node.asMap();
                    Object logicalId = props.get("logicalId") != null ? props.get("logicalId") : props.get("id");
                    row.put("logicalId", logicalId);
                }
                row.put("depthFromStart", record.get("depth").asInt(0));
                rows.add(row);
            }
            return rows;
        }, txConfig);
    }

    private List<Map<String, Object>> queryExactChainSampleFrom(Session session,
                                                               Map<String, Object> params,
                                                               int maxDepth,
                                                               TransactionConfig txConfig) {
        String cypher = "MATCH (start:Method) "
                + "WHERE " + CallsPathQueryBuilder.nodeVisiblePredicate("start") + " "
                + "AND coalesce(start.logicalId, start.id) = $from "
                + "MATCH (sink:Method) "
                + "WHERE " + CallsPathQueryBuilder.nodeVisiblePredicate("sink") + " "
                + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                + "MATCH path = (start)-[:CALLS*1.." + maxDepth + "]->(sink) "
                + "WHERE " + CallsPathQueryBuilder.pathVisibilityPredicate() + " "
                + "WITH nodes(path) AS pathNodes "
                + "ORDER BY [node IN pathNodes | coalesce(node.logicalId, node.id)] "
                + "RETURN pathNodes LIMIT 1";
        return session.readTransaction(tx -> {
            List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
            Result result = tx.run(cypher, params);
            if (!result.hasNext()) {
                return nodes;
            }
            Record record = result.next();
            List<Object> pathNodesObj = record.get("pathNodes").asList();
            for (Object item : pathNodesObj) {
                if (item instanceof Node) {
                    Node node = (Node) item;
                    Map<String, Object> row = new HashMap<String, Object>();
                    row.put("node", Neo4jRowMapper.toMethodNodeMap(node));
                    Map<String, Object> props = node.asMap();
                    row.put("logicalId", props.get("logicalId") != null ? props.get("logicalId") : props.get("id"));
                    row.put("className", props.get("className"));
                    nodes.add(row);
                }
            }
            return nodes;
        }, txConfig);
    }

    private long readLong(Session session,
                          String cypher,
                          Map<String, Object> params,
                          String column,
                          TransactionConfig txConfig) {
        return session.readTransaction(tx -> {
            Result result = tx.run(cypher, params);
            if (!result.hasNext()) {
                return Long.valueOf(0L);
            }
            return Long.valueOf(result.next().get(column).asLong(0L));
        }, txConfig).longValue();
    }

    private List<Map<String, Object>> buildMissingCandidateEdges(String from,
                                                                 List<Map<String, Object>> nearest,
                                                                 String sinkPattern,
                                                                 long exactChainCount) {
        List<Map<String, Object>> edges = new ArrayList<Map<String, Object>>();
        if (exactChainCount > 0 || nearest == null || nearest.isEmpty()) {
            return edges;
        }
        Map<String, Object> deepest = nearest.get(0);
        Map<String, Object> item = new HashMap<String, Object>();
        item.put("from", deepest.get("logicalId") != null ? deepest.get("logicalId") : from);
        item.put("toSinkPattern", sinkPattern);
        item.put("reason", "no CALLS path from the deepest reachable node to a matching sink within maxDepth");
        edges.add(item);
        return edges;
    }

    private Map<String, Object> buildIncrementalDiagnostics(int projectId,
                                                            String from,
                                                            List<String> changedFiles,
                                                            List<Map<String, Object>> exactChainSample,
                                                            List<Map<String, Object>> nearestReachableNodes) {
        Map<String, Object> diagnostics = new HashMap<String, Object>();
        if (changedFiles == null || changedFiles.isEmpty()) {
            diagnostics.put("status", "NOT_REQUESTED");
            diagnostics.put("message", "传入 changedFile 参数后可诊断增量 SAST 影响面过滤。");
            return diagnostics;
        }

        IncrementalImpactService.ImpactSet impactSet =
                incrementalImpactService.computeImpact(Long.valueOf(projectId), changedFiles);
        diagnostics.put("status", "EVALUATED");
        diagnostics.put("changedFiles", changedFiles);
        diagnostics.put("impactMethodCount", impactSet.getMethodIds().size());
        diagnostics.put("impactClassCount", impactSet.getClassNames().size());

        Boolean fromInImpact = StringUtils.hasText(from)
                ? Boolean.valueOf(methodIdTouchesImpact(from, impactSet))
                : null;
        diagnostics.put("fromInImpact", fromInImpact);

        if (exactChainSample != null && !exactChainSample.isEmpty()) {
            boolean chainTouchesImpact = nodesTouchImpact(exactChainSample, impactSet);
            diagnostics.put("chainWouldPassIncrementalFilter", Boolean.valueOf(chainTouchesImpact));
            diagnostics.put("filteredByIncrementalImpact", Boolean.valueOf(!chainTouchesImpact));
            diagnostics.put("evaluatedChainNodeCount", exactChainSample.size());
            if (!chainTouchesImpact) {
                diagnostics.put("message", "样本链未触达增量影响面，扫描时可能被 IncrementalSastFilter 过滤。");
            }
            return diagnostics;
        }

        boolean nearestTouchesImpact = nodesTouchImpact(nearestReachableNodes, impactSet);
        diagnostics.put("nearestReachableTouchesImpact", Boolean.valueOf(nearestTouchesImpact));
        diagnostics.put("chainWouldPassIncrementalFilter", null);
        diagnostics.put("filteredByIncrementalImpact", null);
        diagnostics.put("message", "未找到完整样本链，无法判断整条链是否会被增量过滤；已评估最近可达节点是否触达影响面。");
        return diagnostics;
    }

    private Map<String, Object> buildTaintDiagnostics(int projectId,
                                                      Map<String, Object> diagnostics,
                                                      List<Map<String, Object>> exactChainSample,
                                                      boolean runTaintDiagnostics) {
        Map<String, Object> taint = new HashMap<String, Object>();
        boolean exactChainFound = Boolean.TRUE.equals(diagnostics.get("exactChainFound"));
        long rawPathCount = diagnostics.get("rawPathCount") instanceof Number
                ? ((Number) diagnostics.get("rawPathCount")).longValue() : 0L;
        if (!exactChainFound && rawPathCount == 0L) {
            taint.put("status", "CHAIN_MISSING");
            taint.put("message", "调用链未建立，污点追踪不会进入该链。");
            return taint;
        }
        if (exactChainFound) {
            if (runTaintDiagnostics) {
                List<String> chainLogicalIds = extractChainLogicalIds(exactChainSample);
                if (chainLogicalIds.size() > 1) {
                    try {
                        return taintTrackingCoordinator.diagnoseChain(projectId, chainLogicalIds);
                    } catch (Exception e) {
                        taint.put("status", "ERROR");
                        taint.put("message", "污点逐跳诊断失败: " + e.getMessage());
                        return taint;
                    }
                }
                taint.put("status", "CHAIN_SAMPLE_MISSING");
                taint.put("message", "未能提取完整样本链 logicalId，无法执行污点逐跳诊断。");
                return taint;
            }
            taint.put("status", "NEEDS_TAINT_TRACKING");
            taint.put("message", "调用链存在；传入 taint=true 可执行逐跳污点诊断。");
            return taint;
        }
        taint.put("status", "NOT_EVALUATED");
        taint.put("message", "未指定 from 或未找到精确链，本接口未执行重型污点追踪。");
        return taint;
    }

    private List<String> extractChainLogicalIds(List<Map<String, Object>> exactChainSample) {
        List<String> ids = new ArrayList<String>();
        if (exactChainSample == null) {
            return ids;
        }
        for (Map<String, Object> row : exactChainSample) {
            if (row == null || row.get("logicalId") == null) {
                continue;
            }
            ids.add(String.valueOf(row.get("logicalId")));
        }
        return ids;
    }

    @SuppressWarnings("unchecked")
    private boolean nodesTouchImpact(List<Map<String, Object>> nodes,
                                     IncrementalImpactService.ImpactSet impactSet) {
        if (nodes == null || nodes.isEmpty()) {
            return false;
        }
        for (Map<String, Object> row : nodes) {
            if (row == null) {
                continue;
            }
            Object logicalId = row.get("logicalId");
            Object className = row.get("className");
            Object nodeObj = row.get("node");
            if (nodeObj instanceof Map) {
                Object propsObj = ((Map<?, ?>) nodeObj).get("properties");
                if (propsObj instanceof Map) {
                    Map<String, Object> props = (Map<String, Object>) propsObj;
                    if (methodIdTouchesImpact(value(props.get("id")), impactSet)
                            || methodIdTouchesImpact(value(props.get("logicalId")), impactSet)
                            || classTouchesImpact(value(props.get("className")), impactSet)) {
                        return true;
                    }
                }
            }
            if (methodIdTouchesImpact(value(logicalId), impactSet)
                    || classTouchesImpact(value(className), impactSet)) {
                return true;
            }
        }
        return false;
    }

    private boolean methodIdTouchesImpact(String methodId,
                                          IncrementalImpactService.ImpactSet impactSet) {
        return StringUtils.hasText(methodId)
                && impactSet != null
                && impactSet.getMethodIds().contains(methodId);
    }

    private boolean classTouchesImpact(String className,
                                       IncrementalImpactService.ImpactSet impactSet) {
        if (impactSet == null) {
            return false;
        }
        // Phase 3：类名触达规则统一委托 IncrementalSastFilter.classNameTouchesImpact（唯一口径）
        return IncrementalSastFilter.classNameTouchesImpact(className, impactSet.getClassNames());
    }

    private static String value(Object value) {
        return value != null ? String.valueOf(value) : null;
    }

    private List<String> buildRecommendations(boolean likelyLimited,
                                              long sinkCount,
                                              long rawPathCount,
                                              int returnedPathCount,
                                              int limit,
                                              int sinkScanLimit,
                                              String from,
                                              Map<String, Object> diagnostics) {
        List<String> recommendations = new ArrayList<String>();
        if (likelyLimited) {
            recommendations.add("查询疑似被 limit/sinkScanLimit 截断，可提高规则 callChainLimit、全局 scan.sast.call-chain-limit 或 scan.sast.call-chain-auto-expand-max-limit。");
        }
        if (sinkCount == 0) {
            recommendations.add("没有匹配到 sink，请检查规则 pattern 是否与 Method.logicalId 对齐。");
        }
        if (rawPathCount == 0 && sinkCount > 0) {
            recommendations.add("sink 存在但没有调用链路径，优先检查调用图缺边或 maxDepth 是否过小。");
        }
        if (StringUtils.hasText(from)
                && Boolean.FALSE.equals(diagnostics.get("exactChainFound"))) {
            recommendations.add("指定起点到 sink 不可达，可查看 nearestReachableNodes 定位最后可达方法。");
        }
        Object incrementalObj = diagnostics.get("incrementalDiagnostics");
        if (incrementalObj instanceof Map
                && Boolean.TRUE.equals(((Map<?, ?>) incrementalObj).get("filteredByIncrementalImpact"))) {
            recommendations.add("样本链可能被增量影响面过滤，请检查 changedFile、caller/callee depth 或改用全量扫描验证。");
        }
        Object taintObj = diagnostics.get("taintDiagnostics");
        if (taintObj instanceof Map
                && "NEEDS_TAINT_TRACKING".equals(((Map<?, ?>) taintObj).get("status"))) {
            recommendations.add("调用链已存在；传入 taint=true 可执行污点逐跳诊断。");
        }
        if (taintObj instanceof Map
                && "BROKEN".equals(((Map<?, ?>) taintObj).get("status"))) {
            recommendations.add("污点逐跳诊断已定位中断跳，检查 taintDiagnostics.hops 中首个 TAINT_BREAK。");
        }
        if (returnedPathCount >= limit || sinkCount > sinkScanLimit) {
            recommendations.add("当前返回样本已触顶，诊断结果可能只代表部分路径。");
        }
        Object mapperCallerGraphObj = diagnostics.get("mapperCallerGraph");
        if (mapperCallerGraphObj instanceof Map) {
            Map<?, ?> mapperCallerGraph = (Map<?, ?>) mapperCallerGraphObj;
            int pathCount = intValue(mapperCallerGraph.get("pathCount"));
            int callerCount = intValue(mapperCallerGraph.get("callerCount"));
            if (pathCount > 1 || callerCount > 1) {
                recommendations.add("mapper sink 存在多个上游调用，请逐条核验每个入口的参数可控性。");
            }
            if (Boolean.TRUE.equals(mapperCallerGraph.get("truncated"))) {
                recommendations.add("mapper 上游调用图已触顶，可提高 callChainLimit 后重新诊断。");
            }
        }
        return recommendations;
    }

    private int intValue(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        if (value == null) {
            return 0;
        }
        try {
            return Integer.parseInt(String.valueOf(value));
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private TransactionConfig readTxConfig() {
        int seconds = Math.max(5, sastScanProperties.getNeo4jQueryTimeoutSeconds());
        return TransactionConfig.builder()
                .withTimeout(Duration.ofSeconds(seconds))
                .build();
    }
}
