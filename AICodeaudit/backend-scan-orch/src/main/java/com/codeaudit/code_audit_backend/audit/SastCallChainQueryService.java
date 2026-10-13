package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.neo4j.Neo4jRowMapper;
import com.codeaudit.code_audit_backend.service.Neo4jService;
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
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * SAST 调用链 Neo4j 查询：variable-length path 一次查多跳，并在内存去重/保留最深根链。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class SastCallChainQueryService {

    private static final String VAR_ALPHABET = "abcdefghijklmnopqrstuvwxyz";

    private final Driver neo4jDriver;
    private final Neo4jService neo4jService;
    private final SastScanProperties sastScanProperties;

    public List<Map<String, Object>> queryCallChains(int projectId, String sinkPatternRegex) {
        return queryCallChains(projectId, sinkPatternRegex, null);
    }

    public List<Map<String, Object>> queryCallChains(int projectId,
                                                     String sinkPatternRegex,
                                                     Integer callChainLimitOverride) {
        return queryCallChainsDetailed(projectId, sinkPatternRegex, callChainLimitOverride).getRows();
    }

    public SastCallChainQueryResult queryCallChainsDetailed(int projectId,
                                                            String sinkPatternRegex,
                                                            Integer callChainLimitOverride) {
        return queryCallChainsDetailed(projectId, sinkPatternRegex, callChainLimitOverride, null);
    }

    public SastCallChainQueryResult queryCallChainsDetailed(int projectId,
                                                            String sinkPatternRegex,
                                                            Integer callChainLimitOverride,
                                                            TaintQueryResumeCursor resumeFrom) {
        long start = System.currentTimeMillis();
        SastCallChainQueryResult result;
        int limit = resolveEffectiveCallChainLimit(sastScanProperties.getCallChainLimit(), callChainLimitOverride);
        if (sastScanProperties.isVariableLengthPathEnabled()) {
            result = queryVariableLengthPaths(projectId, sinkPatternRegex, limit, resumeFrom);
        } else {
            List<Map<String, Object>> rows = queryIterativeExpansion(projectId, sinkPatternRegex, limit);
            result = new SastCallChainQueryResult(
                    rows,
                    rows.size() >= limit,
                    -1L,
                    rows.size(),
                    rows.size(),
                    limit,
                    Math.max(1, sastScanProperties.getCallChainMaxDepth()),
                    limit);
        }
        log.info("[SAST][Neo4j] 调用链查询 projectId={} mode={} pattern={} limit={} initialLimit={} overrideLimit={} chains={} truncated={} resumeSkip={} elapsedMs={}",
                projectId,
                sastScanProperties.isVariableLengthPathEnabled() ? "variable-length" : "iterative",
                sinkPatternRegex,
                result.getLimit(),
                limit,
                callChainLimitOverride,
                result.getRows().size(),
                result.isTruncated(),
                resumeFrom == null ? 0 : resumeFrom.getSinkSkip(),
                System.currentTimeMillis() - start);
        return result;
    }

    public MapperCallerGraphQueryResult queryMapperCallerGraphByMethodId(Long projectId,
                                                                         String methodId,
                                                                         Integer limitOverride,
                                                                         Integer maxDepthOverride,
                                                                         Integer timeoutSecondsOverride) {
        if (projectId == null || methodId == null || methodId.trim().isEmpty()) {
            return emptyMapperCallerGraph(limitOverride, maxDepthOverride);
        }
        List<String> methodIds = new ArrayList<String>();
        methodIds.add(methodId.trim());
        return queryMapperCallerGraphByMethodIds(projectId, methodIds,
                limitOverride, maxDepthOverride, timeoutSecondsOverride);
    }

    public MapperCallerGraphQueryResult queryMapperCallerGraphByMethodIds(Long projectId,
                                                                           List<String> methodIds,
                                                                           Integer limitOverride,
                                                                           Integer maxDepthOverride,
                                                                           Integer timeoutSecondsOverride) {
        if (projectId == null || methodIds == null || methodIds.isEmpty()) {
            return emptyMapperCallerGraph(limitOverride, maxDepthOverride);
        }
        int limit = limitOverride != null && limitOverride.intValue() > 0
                ? limitOverride.intValue() : Math.max(1, sastScanProperties.getCallChainLimit());
        int maxDepth = maxDepthOverride != null && maxDepthOverride.intValue() > 0
                ? maxDepthOverride.intValue() : Math.max(1, sastScanProperties.getCallChainMaxDepth());
        List<MapperCallerGraphQueryResult> results = new ArrayList<MapperCallerGraphQueryResult>();
        Set<String> seen = new LinkedHashSet<String>();
        for (String methodId : methodIds) {
            if (methodId == null || !StringUtils.hasText(methodId)) {
                continue;
            }
            String trimmed = methodId.trim();
            if (!seen.add(trimmed)) {
                continue;
            }
            results.add(queryMapperCallerGraph(projectId.longValue(), trimmed, true,
                    Integer.valueOf(limit), Integer.valueOf(maxDepth), timeoutSecondsOverride));
        }
        return MapperCallerGraphQueryResult.merge(results, limit, maxDepth);
    }

    public MapperCallerGraphQueryResult queryMapperCallerGraphBySinkPattern(int projectId,
                                                                            String sinkPatternRegex,
                                                                            Integer limitOverride,
                                                                            Integer maxDepthOverride,
                                                                            Integer timeoutSecondsOverride) {
        String pattern = sinkPatternRegex != null && !sinkPatternRegex.trim().isEmpty()
                ? sinkPatternRegex.trim() : ".*";
        return queryMapperCallerGraph((long) projectId, pattern, false,
                limitOverride, maxDepthOverride, timeoutSecondsOverride);
    }

    static String normalizeSinkPattern(String rulePattern) {
        String ruleStr = rulePattern != null ? rulePattern : "";
        if (ruleStr.contains("(")) {
            ruleStr = ruleStr.substring(0, ruleStr.indexOf('('));
        }
        return ruleStr + ".*";
    }

    static String buildChainKey(Map<String, Object> row) {
        Object relObj = row.get("relationship");
        if (relObj == null || relObj.toString().isEmpty()) {
            return "";
        }
        String[] vars = relObj.toString().split("->");
        StringBuilder key = new StringBuilder();
        for (String var : vars) {
            Object nodeObj = row.get(var);
            if (!(nodeObj instanceof Map)) {
                continue;
            }
            Object propsObj = ((Map<?, ?>) nodeObj).get("properties");
            if (!(propsObj instanceof Map)) {
                continue;
            }
            Map<?, ?> props = (Map<?, ?>) propsObj;
            Object logical = props.get("logicalId");
            Object id = logical != null ? logical : props.get("id");
            if (id == null) {
                continue;
            }
            if (key.length() > 0) {
                key.append("->");
            }
            key.append(id);
        }
        return key.toString();
    }

    static List<Map<String, Object>> deduplicateAndKeepDeepestRoots(List<Map<String, Object>> rawRows) {
        Map<String, Map<String, Object>> chainMap = new LinkedHashMap<String, Map<String, Object>>();
        for (Map<String, Object> row : rawRows) {
            String chainKey = buildChainKey(row);
            if (!chainKey.isEmpty()) {
                chainMap.putIfAbsent(chainKey, row);
            }
        }
        if (chainMap.isEmpty()) {
            return new ArrayList<Map<String, Object>>();
        }

        List<String> keysByDepthDesc = new ArrayList<String>(chainMap.keySet());
        keysByDepthDesc.sort(new java.util.Comparator<String>() {
            @Override
            public int compare(String a, String b) {
                return Integer.compare(b.split("->", -1).length, a.split("->", -1).length);
            }
        });

        List<Map<String, Object>> finalResults = new ArrayList<Map<String, Object>>();
        List<String> keptKeys = new ArrayList<String>();
        for (String key : keysByDepthDesc) {
            boolean subsumed = false;
            for (String kept : keptKeys) {
                if (kept.endsWith("->" + key)) {
                    subsumed = true;
                    break;
                }
            }
            if (!subsumed) {
                keptKeys.add(key);
                finalResults.add(chainMap.get(key));
            }
        }
        return finalResults;
    }

    private SastCallChainQueryResult queryVariableLengthPaths(int projectId,
                                                              String sinkPatternRegex,
                                                              int limit,
                                                              TaintQueryResumeCursor resumeFrom) {
        int maxDepth = Math.max(1, sastScanProperties.getCallChainMaxDepth());
        int initialLimit = Math.max(1, limit);
        int autoExpandMaxLimit = resolveAutoExpandMaxLimit(
                initialLimit, sastScanProperties.getCallChainAutoExpandMaxLimit());
        int effectiveLimit = initialLimit;
        SastCallChainQueryResult queryResult = null;
        TransactionConfig txConfig = readTxConfig();
        long queryDeadline = now() + resolveQueryBudgetMillis();
        try (Session session = neo4jDriver.session()) {
            Map<String, Object> countParams = new HashMap<String, Object>();
            countParams.put("projectId", Long.valueOf(projectId));
            countParams.put("sinkPattern", sinkPatternRegex);
            long sinkCount = countMatchingSinks(session, countParams, txConfig);
            while (true) {
                queryResult = queryVariableLengthPathsOnce(
                        session, projectId, sinkPatternRegex, effectiveLimit, maxDepth, sinkCount,
                        txConfig, queryDeadline, TaintQueryResumeCursor.fromNullable(resumeFrom).getSinkSkip());
                if (!queryResult.isTruncated() || queryResult.getLimit() >= autoExpandMaxLimit) {
                    break;
                }
                if (queryResult.isTimeoutTruncated() || now() >= queryDeadline) {
                    log.warn("[SAST][Neo4j] 调用链查询时间预算耗尽，停止自动扩容 projectId={} pattern={} "
                                    + "limit={} truncated={}",
                            projectId, sinkPatternRegex, queryResult.getLimit(), queryResult.isTruncated());
                    break;
                }
                int nextLimit = nextExpandedLimit(queryResult.getLimit(), autoExpandMaxLimit);
                if (nextLimit <= queryResult.getLimit()) {
                    break;
                }
                log.info("[SAST][Neo4j] 调用链查询命中上限，自动扩容重查 projectId={} pattern={} "
                                + "rawPathCount={} returnedPathCount={} sinkCount={} sinkScanLimit={} "
                                + "limit={} nextLimit={} maxLimit={}",
                        projectId, sinkPatternRegex, queryResult.getRawPathCount(),
                        queryResult.getReturnedPathCount(), queryResult.getMatchingSinkCount(),
                        queryResult.getSinkScanLimit(), queryResult.getLimit(), nextLimit, autoExpandMaxLimit);
                effectiveLimit = nextLimit;
            }
        } catch (Exception e) {
            log.error("variable-length 调用链查询失败 projectId={} pattern={} timeoutSec={}: {}",
                    projectId, sinkPatternRegex, sastScanProperties.getNeo4jQueryTimeoutSeconds(),
                    e.getMessage(), e);
            throw e;
        }

        if (queryResult == null) {
            queryResult = new SastCallChainQueryResult(
                    new ArrayList<Map<String, Object>>(), false, 0L, 0, 0,
                    initialLimit, maxDepth, resolveSinkScanLimit(initialLimit));
        }
        if (queryResult.getLimit() > initialLimit) {
            log.info("[SAST][Neo4j] 调用链查询自动扩容完成 projectId={} pattern={} initialLimit={} "
                            + "finalLimit={} truncated={} rawPathCount={} returnedPathCount={} sinkCount={} "
                            + "sinkScanLimit={}",
                    projectId, sinkPatternRegex, initialLimit, queryResult.getLimit(), queryResult.isTruncated(),
                    queryResult.getRawPathCount(), queryResult.getReturnedPathCount(),
                    queryResult.getMatchingSinkCount(), queryResult.getSinkScanLimit());
        }
        logVariableLengthDiagnostics(projectId, sinkPatternRegex, queryResult);
        return queryResult;
    }

    private SastCallChainQueryResult queryVariableLengthPathsOnce(Session session,
                                                                  int projectId,
                                                                  String sinkPatternRegex,
                                                                  int limit,
                                                                  int maxDepth,
                                                                  long sinkCount,
                                                                  TransactionConfig txConfig,
                                                                  long queryDeadlineMillis,
                                                                  int initialSinkSkip) {
        int effectiveLimit = Math.max(1, limit);
        int sinkPageSize = resolveSinkScanLimit(effectiveLimit);
        int sinkSkip = Math.max(0, initialSinkSkip);
        int scannedSinks = 0;
        List<Map<String, Object>> mergedRaw = new ArrayList<Map<String, Object>>();
        boolean pathLimitHit = false;
        boolean timeoutHit = false;

        while (true) {
            int remainingPathBudget = Math.max(1, effectiveLimit - mergedRaw.size());
            SinkPage page = querySinkPathPage(
                    session, projectId, sinkPatternRegex, maxDepth, sinkSkip, sinkPageSize,
                    remainingPathBudget, txConfig);
            if (page.sinkKeyCount == 0) {
                break;
            }
            scannedSinks += page.sinkKeyCount;
            mergedRaw.addAll(page.rows);
            if (mergedRaw.size() > effectiveLimit) {
                pathLimitHit = true;
                mergedRaw = new ArrayList<Map<String, Object>>(mergedRaw.subList(0, effectiveLimit));
                break;
            }
            if (page.rawPathCount > remainingPathBudget) {
                pathLimitHit = true;
                break;
            }
            if (!hasAnotherSinkPage(page.sinkKeyCount, sinkPageSize)) {
                break;
            }
            if (now() >= queryDeadlineMillis) {
                timeoutHit = true;
                log.warn("[SAST][Neo4j] 调用链查询时间预算耗尽，停止 Sink 分页 projectId={} pattern={} "
                                + "scannedSinks={} sinkCount={} budgetMillis={}",
                        projectId, sinkPatternRegex, scannedSinks, sinkCount, resolveQueryBudgetMillis());
                break;
            }
            sinkSkip += sinkPageSize;
            if (sinkCount >= 0 && scannedSinks >= sinkCount) {
                break;
            }
            if (sinkSkip > 1_000_000) {
                break;
            }
        }

        boolean truncated = isSinkScanLimited(sinkCount, initialSinkSkip + scannedSinks)
                || pathLimitHit || timeoutHit;
        List<Map<String, Object>> deduped = deduplicateAndKeepDeepestRoots(mergedRaw);
        SastCallChainQueryResult page = new SastCallChainQueryResult(
                deduped,
                truncated,
                sinkCount,
                mergedRaw.size(),
                deduped.size(),
                effectiveLimit,
                maxDepth,
                sinkPageSize,
                scannedSinks,
                timeoutHit);
        TaintQueryResumeCursor next = TaintQueryResumeCursor.fromNullable(
                new TaintQueryResumeCursor(initialSinkSkip)).afterScanning(scannedSinks, truncated);
        return page.withResumeCursor(next);
    }

    /** 查询级时间预算（含自动扩容重查与全部 Sink 分页），与单事务超时共用同一配置口径。 */
    long resolveQueryBudgetMillis() {
        return Math.max(5, sastScanProperties.getNeo4jQueryTimeoutSeconds()) * 1000L;
    }

    long now() {
        return System.currentTimeMillis();
    }

    static boolean hasAnotherSinkPage(int pageSinkCount, int sinkPageSize) {
        return pageSinkCount >= Math.max(1, sinkPageSize);
    }

    private SinkPage querySinkPathPage(Session session,
                                       int projectId,
                                       String sinkPatternRegex,
                                       int maxDepth,
                                       int sinkSkip,
                                       int sinkPageSize,
                                       int pathBudget,
                                       TransactionConfig txConfig) {
        Map<String, Object> keyParams = new HashMap<String, Object>();
        keyParams.put("projectId", Long.valueOf(projectId));
        keyParams.put("sinkPattern", sinkPatternRegex);
        keyParams.put("sinkSkip", Long.valueOf(Math.max(0, sinkSkip)));
        keyParams.put("sinkPageSize", Long.valueOf(Math.max(1, sinkPageSize)));
        List<String> sinkKeys = session.readTransaction(tx -> {
            String keyCypher = "MATCH (sink:Method) "
                    + "WHERE sink.projectId = $projectId "
                    + "AND coalesce(sink.pendingGraphBuildNew, false) = false "
                    + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                    + "RETURN coalesce(sink.logicalId, sink.id) AS sinkKey "
                    + "ORDER BY coalesce(sink.logicalId, sink.id), sink.id "
                    + "SKIP $sinkSkip LIMIT $sinkPageSize";
            List<String> keys = new ArrayList<String>();
            Result result = tx.run(keyCypher, keyParams);
            while (result.hasNext()) {
                String key = result.next().get("sinkKey").asString("");
                if (key != null && !key.isEmpty()) {
                    keys.add(key);
                }
            }
            return keys;
        }, txConfig);
        if (sinkKeys.isEmpty()) {
            return new SinkPage(0, 0, Collections.<Map<String, Object>>emptyList());
        }

        Map<String, Object> pathParams = new HashMap<String, Object>();
        pathParams.put("projectId", Long.valueOf(projectId));
        pathParams.put("sinkKeys", sinkKeys);
        pathParams.put("queryLimit", Long.valueOf(resolveProbeQueryLimit(pathBudget)));
        List<Map<String, Object>> rows = session.readTransaction(tx -> {
            String cypher = "MATCH (sink:Method) "
                    + "WHERE sink.projectId = $projectId "
                    + "AND coalesce(sink.pendingGraphBuildNew, false) = false "
                    + "AND coalesce(sink.logicalId, sink.id) IN $sinkKeys "
                    // 反向模式：计划器从已锚定的 sink 小集合反向展开，避免 root 侧全图可变长组合爆炸
                    + "MATCH path = (sink)<-[:CALLS*0.." + maxDepth + "]-(root:Method) "
                    + "WHERE root.projectId = $projectId "
                    + "AND coalesce(root.pendingGraphBuildNew, false) = false "
                    + "AND all(node IN nodes(path) WHERE node.projectId = $projectId "
                    + "AND coalesce(node.pendingGraphBuildNew, false) = false) "
                    + "AND all(rel IN relationships(path) "
                    + "WHERE coalesce(rel.pendingGraphBuildNew, false) = false) "
                    // 反向遍历的 nodes(path) 是 sink→root 序，reverse 恢复调用链 root→sink 语义序；
                    // pathLines 与 reverse 后节点序对齐：第 j 条边即「节点 j 调用节点 j+1」的 CALLS 边
                    + "WITH reverse(nodes(path)) AS pathNodes, "
                    + "[r IN reverse(relationships(path)) | r.line] AS pathLines "
                    + "ORDER BY size(pathNodes) DESC, "
                    + "[node IN pathNodes | coalesce(node.logicalId, node.id)] "
                    + "RETURN pathNodes, pathLines LIMIT $queryLimit";
            List<Map<String, Object>> pageRows = new ArrayList<Map<String, Object>>();
            Result result = tx.run(cypher, pathParams);
            while (result.hasNext()) {
                Record record = result.next();
                List<Object> pathNodesObj = record.get("pathNodes").asList();
                List<Object> pathLinesObj = record.containsKey("pathLines")
                        ? record.get("pathLines").asList(v -> v.asObject())
                        : new ArrayList<Object>();
                List<Node> pathNodes = new ArrayList<Node>();
                for (Object item : pathNodesObj) {
                    if (item instanceof Node) {
                        pathNodes.add((Node) item);
                    }
                }
                if (!pathNodes.isEmpty()) {
                    pageRows.add(pathNodesToRow(pathNodes, pathLinesObj));
                }
            }
            return pageRows;
        }, txConfig);
        return new SinkPage(sinkKeys.size(), rows.size(), rows);
    }

    private static final class SinkPage {
        final int sinkKeyCount;
        final int rawPathCount;
        final List<Map<String, Object>> rows;

        SinkPage(int sinkKeyCount, int rawPathCount, List<Map<String, Object>> rows) {
            this.sinkKeyCount = sinkKeyCount;
            this.rawPathCount = rawPathCount;
            this.rows = rows;
        }
    }

    private long countMatchingSinks(Session session, Map<String, Object> params, TransactionConfig txConfig) {
        String countCypher = "MATCH (sink:Method) "
                + "WHERE sink.projectId = $projectId "
                + "AND coalesce(sink.pendingGraphBuildNew, false) = false "
                + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                + "RETURN count(sink) AS sinkCount";
        try {
            return session.readTransaction(tx -> {
                Result result = tx.run(countCypher, params);
                if (!result.hasNext()) {
                    return 0L;
                }
                return result.next().get("sinkCount").asLong(0L);
            }, txConfig);
        } catch (Exception e) {
            log.warn("[SAST][Neo4j] sink 数量诊断失败，继续执行调用链查询: {}", e.getMessage());
            return -1L;
        }
    }

    private void logVariableLengthDiagnostics(int projectId,
                                              String sinkPatternRegex,
                                              SastCallChainQueryResult result) {
        if (result.isTruncated()) {
            log.warn("[SAST][Neo4j] 调用链查询可能被截断 projectId={} pattern={} sinkCount={} sinkScanLimit={} "
                            + "rawPathCount={} returnedPathCount={} limit={} maxDepth={} timeoutSec={}",
                    projectId, sinkPatternRegex, result.getMatchingSinkCount(), result.getSinkScanLimit(),
                    result.getRawPathCount(), result.getReturnedPathCount(), result.getLimit(),
                    result.getMaxDepth(), sastScanProperties.getNeo4jQueryTimeoutSeconds());
            return;
        }
        log.info("[SAST][Neo4j] 调用链查询诊断 projectId={} pattern={} sinkCount={} sinkScanLimit={} "
                        + "rawPathCount={} returnedPathCount={} limit={} maxDepth={} timeoutSec={}",
                projectId, sinkPatternRegex, result.getMatchingSinkCount(), result.getSinkScanLimit(),
                result.getRawPathCount(), result.getReturnedPathCount(), result.getLimit(),
                result.getMaxDepth(), sastScanProperties.getNeo4jQueryTimeoutSeconds());
    }

    static int resolveSinkScanLimit(int limit) {
        return Math.max(Math.max(1, limit), 50);
    }

    static int resolveEffectiveCallChainLimit(int globalLimit, Integer ruleLimitOverride) {
        if (ruleLimitOverride != null && ruleLimitOverride.intValue() > 0) {
            return ruleLimitOverride.intValue();
        }
        return Math.max(1, globalLimit);
    }

    public static int resolveAutoExpandMaxLimit(int initialLimit, int configuredMaxLimit) {
        return Math.max(Math.max(1, initialLimit), configuredMaxLimit);
    }

    public static int nextExpandedLimit(int currentLimit, int maxLimit) {
        int safeCurrent = Math.max(1, currentLimit);
        int safeMax = Math.max(1, maxLimit);
        if (safeCurrent >= safeMax) {
            return safeCurrent;
        }
        long doubled = (long) safeCurrent * 2L;
        long atLeastNext = (long) safeCurrent + 1L;
        return (int) Math.min((long) safeMax, Math.max(atLeastNext, doubled));
    }

    static long resolveProbeQueryLimit(int limit) {
        return (long) Math.max(1, limit) + 1L;
    }

    static boolean isSinkScanLimited(long sinkCount, int sinkScanLimit) {
        return sinkCount >= 0 && sinkCount > Math.max(1, sinkScanLimit);
    }

    static boolean isLikelyLimited(long sinkCount, int rawPathCount, int limit, int sinkScanLimit) {
        int safeLimit = Math.max(1, limit);
        int safeSinkScanLimit = Math.max(1, sinkScanLimit);
        return isSinkScanLimited(sinkCount, safeSinkScanLimit) || rawPathCount >= safeLimit;
    }

    static List<Map<String, Object>> deduplicateExactPaths(List<Map<String, Object>> rawRows) {
        Map<String, Map<String, Object>> chainMap = new LinkedHashMap<String, Map<String, Object>>();
        if (rawRows == null) {
            return new ArrayList<Map<String, Object>>();
        }
        for (Map<String, Object> row : rawRows) {
            String chainKey = buildChainKey(row);
            if (!chainKey.isEmpty()) {
                chainMap.putIfAbsent(chainKey, row);
            }
        }
        return new ArrayList<Map<String, Object>>(chainMap.values());
    }

    private TransactionConfig readTxConfig() {
        int seconds = Math.max(5, sastScanProperties.getNeo4jQueryTimeoutSeconds());
        return TransactionConfig.builder()
                .withTimeout(Duration.ofSeconds(seconds))
                .build();
    }

    private MapperCallerGraphQueryResult emptyMapperCallerGraph(Integer limitOverride,
                                                                Integer maxDepthOverride) {
        int limit = limitOverride != null && limitOverride.intValue() > 0
                ? limitOverride.intValue() : Math.max(1, sastScanProperties.getCallChainLimit());
        int maxDepth = maxDepthOverride != null && maxDepthOverride.intValue() > 0
                ? maxDepthOverride.intValue() : Math.max(1, sastScanProperties.getCallChainMaxDepth());
        return new MapperCallerGraphQueryResult(
                new HashMap<String, Object>(),
                new ArrayList<Map<String, Object>>(),
                new ArrayList<Map<String, Object>>(),
                0,
                limit,
                maxDepth,
                false);
    }

    private MapperCallerGraphQueryResult queryMapperCallerGraph(long projectId,
                                                                String sinkSelector,
                                                                boolean exactMethodId,
                                                                Integer limitOverride,
                                                                Integer maxDepthOverride,
                                                                Integer timeoutSecondsOverride) {
        int limit = limitOverride != null && limitOverride.intValue() > 0
                ? limitOverride.intValue() : Math.max(1, sastScanProperties.getCallChainLimit());
        int maxDepth = maxDepthOverride != null && maxDepthOverride.intValue() > 0
                ? maxDepthOverride.intValue() : Math.max(1, sastScanProperties.getCallChainMaxDepth());
        int sinkScanLimit = exactMethodId ? 1 : resolveSinkScanLimit(limit);
        long queryLimit = resolveProbeQueryLimit(limit);
        String selectorCypher = exactMethodId
                ? "AND (sink.id = $sinkSelector OR sink.logicalId = $sinkSelector) "
                : "AND coalesce(sink.logicalId, sink.id) =~ $sinkSelector ";
        String cypher = "MATCH (sink:Method) "
                + "WHERE sink.projectId = $projectId "
                + "AND coalesce(sink.pendingGraphBuildNew, false) = false "
                + selectorCypher
                + "WITH sink "
                + "ORDER BY coalesce(sink.logicalId, sink.id), sink.id "
                + "LIMIT $sinkScanLimit "
                // 反向模式：同上，从 sink 侧锚定反向展开（治超时组合爆炸）
                + "MATCH path = (sink)<-[:CALLS*1.." + Math.max(1, maxDepth) + "]-(root:Method) "
                + "WHERE root.projectId = $projectId "
                + "AND coalesce(root.pendingGraphBuildNew, false) = false "
                + "AND all(node IN nodes(path) WHERE node.projectId = $projectId "
                + "AND coalesce(node.pendingGraphBuildNew, false) = false) "
                + "AND all(rel IN relationships(path) "
                + "WHERE coalesce(rel.pendingGraphBuildNew, false) = false) "
                // 反向遍历的 nodes(path) 是 sink→root 序，reverse 恢复调用链 root→sink 语义序
                + "WITH sink, reverse(nodes(path)) AS pathNodes, "
                + "[r IN reverse(relationships(path)) | r.line] AS pathLines "
                + "ORDER BY coalesce(sink.logicalId, sink.id), size(pathNodes) DESC, "
                + "[node IN pathNodes | coalesce(node.logicalId, node.id)] "
                + "RETURN sink, pathNodes, pathLines LIMIT $queryLimit";

        TransactionConfig txConfig = TransactionConfig.builder()
                .withTimeout(Duration.ofSeconds(Math.max(3,
                        timeoutSecondsOverride != null && timeoutSecondsOverride.intValue() > 0
                                ? timeoutSecondsOverride.intValue()
                                : sastScanProperties.getNeo4jQueryTimeoutSeconds())))
                .build();
        Map<String, Object> params = new HashMap<String, Object>();
        params.put("projectId", Long.valueOf(projectId));
        params.put("sinkSelector", sinkSelector);
        params.put("queryLimit", Long.valueOf(queryLimit));
        params.put("sinkScanLimit", Long.valueOf(sinkScanLimit));

        try (Session session = neo4jDriver.session()) {
            List<Map<String, Object>> rawRows = session.readTransaction(tx -> {
                List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
                Result result = tx.run(cypher, params);
                while (result.hasNext()) {
                    Record record = result.next();
                    List<Object> pathNodesObj = record.get("pathNodes").asList();
                    List<Object> pathLinesObj = record.containsKey("pathLines")
                            ? record.get("pathLines").asList(v -> v.asObject())
                            : new ArrayList<Object>();
                    List<Node> pathNodes = new ArrayList<Node>();
                    for (Object item : pathNodesObj) {
                        if (item instanceof Node) {
                            pathNodes.add((Node) item);
                        }
                    }
                    if (!pathNodes.isEmpty()) {
                        rows.add(pathNodesToRow(pathNodes, pathLinesObj));
                    }
                }
                return rows;
            }, txConfig);

            boolean pathLimitHit = rawRows.size() > limit;
            List<Map<String, Object>> boundedRawRows = pathLimitHit
                    ? new ArrayList<Map<String, Object>>(rawRows.subList(0, limit))
                    : rawRows;
            List<Map<String, Object>> chains = deduplicateExactPaths(boundedRawRows);
            Map<String, Object> sink = firstSink(chains);
            List<Map<String, Object>> directCallers = directCallers(chains);
            int callerCount = callerCount(chains);
            return new MapperCallerGraphQueryResult(
                    sink,
                    chains,
                    directCallers,
                    callerCount,
                    limit,
                    maxDepth,
                    pathLimitHit);
        } catch (Exception e) {
            log.warn("[SAST][Neo4j] mapper 上游调用图查询失败 projectId={} selector={} exact={} msg={}",
                    projectId, sinkSelector, exactMethodId, e.getMessage());
            return emptyMapperCallerGraph(limitOverride, maxDepthOverride);
        }
    }

    private Map<String, Object> firstSink(List<Map<String, Object>> chains) {
        if (chains == null || chains.isEmpty()) {
            return new HashMap<String, Object>();
        }
        Map<String, Object> first = chains.get(0);
        String[] vars = relationshipVars(first);
        if (vars.length == 0) {
            return new HashMap<String, Object>();
        }
        Object sinkObj = first.get(vars[vars.length - 1]);
        if (sinkObj instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> sink = (Map<String, Object>) sinkObj;
            return sink;
        }
        return new HashMap<String, Object>();
    }

    private List<Map<String, Object>> directCallers(List<Map<String, Object>> chains) {
        Map<String, Map<String, Object>> callers = new LinkedHashMap<String, Map<String, Object>>();
        if (chains == null) {
            return new ArrayList<Map<String, Object>>();
        }
        for (Map<String, Object> row : chains) {
            String[] vars = relationshipVars(row);
            if (vars.length < 2) {
                continue;
            }
            Object directCallerObj = row.get(vars[vars.length - 2]);
            if (!(directCallerObj instanceof Map)) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> directCaller = (Map<String, Object>) directCallerObj;
            String key = nodeLogicalKey(directCaller);
            if (!key.isEmpty()) {
                callers.putIfAbsent(key, directCaller);
            }
        }
        return new ArrayList<Map<String, Object>>(callers.values());
    }

    private int callerCount(List<Map<String, Object>> chains) {
        Set<String> callers = new LinkedHashSet<String>();
        if (chains == null) {
            return 0;
        }
        for (Map<String, Object> row : chains) {
            String[] vars = relationshipVars(row);
            if (vars.length == 0) {
                continue;
            }
            Object callerObj = row.get(vars[0]);
            if (!(callerObj instanceof Map)) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> caller = (Map<String, Object>) callerObj;
            String key = nodeLogicalKey(caller);
            if (!key.isEmpty()) {
                callers.add(key);
            }
        }
        return callers.size();
    }

    private String[] relationshipVars(Map<String, Object> row) {
        Object relationship = row != null ? row.get("relationship") : null;
        String relationshipText = relationship != null ? String.valueOf(relationship) : "";
        return relationshipText.isEmpty() ? new String[0] : relationshipText.split("->");
    }

    private String nodeLogicalKey(Map<String, Object> node) {
        if (node == null) {
            return "";
        }
        Object propsObj = node.get("properties");
        if (propsObj instanceof Map) {
            Map<?, ?> props = (Map<?, ?>) propsObj;
            Object logicalId = props.get("logicalId");
            Object id = logicalId != null ? logicalId : props.get("id");
            if (id != null) {
                return String.valueOf(id);
            }
        }
        Object id = node.get("id");
        return id != null ? String.valueOf(id) : "";
    }

    private Map<String, Object> pathNodesToRow(List<Node> pathNodes) {
        return pathNodesToRow(pathNodes, null);
    }

    /**
     * 路径节点 → a/b/c/d 行结构。
     *
     * @param pathEdgeLines 与 pathNodes 对齐的调用边行号列表（root→sink 语义序），
     *                      第 j 项为「节点 j 调用节点 j+1」那条 CALLS 边的 line，可为 null；
     *                      存在时给第 i≥1 个节点挂 properties.callSiteLine（该节点被上一跳调用的行号），
     *                      供共享逻辑 SINK 节点（如 Logger.error）的调用点定位使用。
     */
    private Map<String, Object> pathNodesToRow(List<Node> pathNodes, List<Object> pathEdgeLines) {
        Map<String, Object> row = new HashMap<String, Object>();
        StringBuilder relationship = new StringBuilder();
        for (int i = 0; i < pathNodes.size(); i++) {
            if (i >= VAR_ALPHABET.length()) {
                break;
            }
            String var = String.valueOf(VAR_ALPHABET.charAt(i));
            row.put(var, Neo4jRowMapper.toMethodNodeMap(pathNodes.get(i)));
            if (i > 0 && pathEdgeLines != null && i - 1 < pathEdgeLines.size()) {
                Object line = pathEdgeLines.get(i - 1);
                if (line instanceof Number) {
                    int callSiteLine = ((Number) line).intValue();
                    if (callSiteLine > 0) {
                        Object nodeObject = row.get(var);
                        if (nodeObject instanceof Map) {
                            Object propertiesObject = ((Map<?, ?>) nodeObject).get("properties");
                            if (propertiesObject instanceof Map) {
                                @SuppressWarnings("unchecked")
                                Map<String, Object> properties = (Map<String, Object>) propertiesObject;
                                properties.put("callSiteLine", callSiteLine);
                            }
                        }
                    }
                }
            }
            if (relationship.length() > 0) {
                relationship.append("->");
            }
            relationship.append(var);
        }
        row.put("relationship", relationship.toString());
        return row;
    }

    /** 兼容回退：逐跳扩展（与旧版 SastRuleNeo4jEngine 行为一致） */
    private List<Map<String, Object>> queryIterativeExpansion(int projectId, String sinkPatternRegex, int limit) {
        int projectIdVal = projectId;
        String escapedPattern = sinkPatternRegex.replace("\\", "\\\\").replace("\"", "\\\"");
        String queryString = String.format(
                "MATCH (x:Method)-[y:CALLS]->(z:Method) WHERE x.projectId = %d AND z.projectId = %d "
                        + "AND coalesce(x.pendingGraphBuildNew, false) = false "
                        + "AND coalesce(z.pendingGraphBuildNew, false) = false "
                        + "AND coalesce(y.pendingGraphBuildNew, false) = false "
                        + "AND coalesce(z.logicalId, z.id) =~ \"%s\" "
                        + "RETURN x,y,z ORDER BY coalesce(x.logicalId, x.id), coalesce(z.logicalId, z.id) LIMIT %d",
                projectIdVal, projectIdVal, escapedPattern, Math.max(1, limit));

        List<Map<String, Object>> allRaw = new ArrayList<Map<String, Object>>();
        allRaw.addAll(queryIterativeSingleNodeExpansion(projectId, sinkPatternRegex, limit));
        for (int i = VAR_ALPHABET.length() - 3; i > 0; i -= 2) {
            List<Map<String, Object>> results = neo4jService.executeQuery(queryString);
            if (results.isEmpty()) {
                break;
            }
            allRaw.addAll(results);
            queryString = extendQueryString(queryString, i);
        }
        List<Map<String, Object>> deduped = deduplicateAndKeepDeepestRoots(allRaw);
        attachIterativeCallSiteLines(deduped);
        int safeLimit = Math.max(1, limit);
        return deduped.size() > safeLimit
                ? new ArrayList<Map<String, Object>>(deduped.subList(0, safeLimit))
                : deduped;
    }

    /**
     * 兼容回退路径的调用点行号挂载：迭代展开的行结构为 node,rel,node,rel,...（变量按字母表交替），
     * 把 CALLS 边 properties.line 挂到紧随其后的节点 properties.callSiteLine，
     * 与主路径 {@link #pathNodesToRow(List, List)} 的语义保持一致。
     */
    private static void attachIterativeCallSiteLines(List<Map<String, Object>> rows) {
        for (Map<String, Object> row : rows) {
            if (row == null) {
                continue;
            }
            for (int i = 0; i + 1 < VAR_ALPHABET.length(); i++) {
                Object edgeObj = row.get(String.valueOf(VAR_ALPHABET.charAt(i)));
                Object nodeObj = row.get(String.valueOf(VAR_ALPHABET.charAt(i + 1)));
                if (!(edgeObj instanceof Map) || !(nodeObj instanceof Map)) {
                    continue;
                }
                Map<?, ?> edge = (Map<?, ?>) edgeObj;
                if (!"CALLS".equals(edge.get("type"))) {
                    continue;
                }
                Object lineObj = edge.get("properties") instanceof Map
                        ? ((Map<?, ?>) edge.get("properties")).get("line") : null;
                if (!(lineObj instanceof Number) || ((Number) lineObj).intValue() <= 0) {
                    continue;
                }
                Object propsObj = ((Map<?, ?>) nodeObj).get("properties");
                if (propsObj instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> props = (Map<String, Object>) propsObj;
                    props.putIfAbsent("callSiteLine", ((Number) lineObj).intValue());
                }
            }
        }
    }

    private List<Map<String, Object>> queryIterativeSingleNodeExpansion(int projectId,
                                                                          String sinkPatternRegex,
                                                                          int limit) {
        int safeLimit = Math.max(1, limit);
        int projectIdVal = projectId;
        String escapedPattern = sinkPatternRegex.replace("\\", "\\\\").replace("\"", "\\\"");
        String query = String.format(
                "MATCH (a:Method) WHERE a.projectId = %d "
                        + "AND coalesce(a.pendingGraphBuildNew, false) = false "
                        + "AND coalesce(a.logicalId, a.id) =~ \"%s\" "
                        + "RETURN a ORDER BY coalesce(a.logicalId, a.id) LIMIT %d",
                projectIdVal, escapedPattern, safeLimit);
        List<Map<String, Object>> rows = neo4jService.executeQuery(query);
        List<Map<String, Object>> normalized = new ArrayList<Map<String, Object>>();
        if (rows == null) {
            return normalized;
        }
        for (Map<String, Object> row : rows) {
            if (row == null || !row.containsKey("a")) {
                continue;
            }
            Map<String, Object> single = new HashMap<String, Object>();
            single.put("relationship", "a");
            single.put("a", row.get("a"));
            normalized.add(single);
        }
        return normalized;
    }

    private static String extendQueryString(String rule, int i) {
        char nodeChar = VAR_ALPHABET.charAt(i - 2);
        char relChar = VAR_ALPHABET.charAt(i - 1);
        String newPart = String.format("(%c:Method)-[%c:CALLS]->", nodeChar, relChar);
        String newReturnPart = String.format("%c,%c", nodeChar, relChar);
        String[] parts = rule.split("RETURN ");
        if (parts.length != 2) {
            return rule;
        }
        String matchPart = parts[0];
        String returnPart = parts[1];
        String matchPart1 = matchPart.substring(0, "MATCH ".length());
        String matchPart2 = matchPart.substring("MATCH ".length());
        String visibility = String.format(
                " AND coalesce(%c.pendingGraphBuildNew, false) = false", relChar);
        return String.format("%s%s%s%s RETURN %s,%s",
                matchPart1, newPart, matchPart2, visibility, newReturnPart, returnPart);
    }
}
