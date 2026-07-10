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

import java.time.Duration;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
        long start = System.currentTimeMillis();
        List<Map<String, Object>> results;
        int limit = resolveEffectiveCallChainLimit(sastScanProperties.getCallChainLimit(), callChainLimitOverride);
        if (sastScanProperties.isVariableLengthPathEnabled()) {
            results = queryVariableLengthPaths(projectId, sinkPatternRegex, limit);
        } else {
            results = queryIterativeExpansion(projectId, sinkPatternRegex, limit);
        }
        log.info("[SAST][Neo4j] 调用链查询 projectId={} mode={} pattern={} limit={} overrideLimit={} chains={} elapsedMs={}",
                projectId,
                sastScanProperties.isVariableLengthPathEnabled() ? "variable-length" : "iterative",
                sinkPatternRegex,
                limit,
                callChainLimitOverride,
                results != null ? results.size() : 0,
                System.currentTimeMillis() - start);
        return results;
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

    private List<Map<String, Object>> queryVariableLengthPaths(int projectId, String sinkPatternRegex, int limit) {
        int maxDepth = Math.max(1, sastScanProperties.getCallChainMaxDepth());
        int sinkScanLimit = resolveSinkScanLimit(limit);
        // sink-first：先定位少量 sink 再反向扩展，避免全图 variable-length 扫描
        String cypher = "MATCH (sink:Method) "
                + "WHERE sink.projectId = $projectId "
                + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                + "WITH sink LIMIT $sinkScanLimit "
                + "MATCH path = (root:Method)-[:CALLS*1.." + maxDepth + "]->(sink) "
                + "WHERE root.projectId = $projectId "
                + "WITH nodes(path) AS pathNodes "
                + "RETURN pathNodes LIMIT $limit";

        List<Map<String, Object>> rawRows = new ArrayList<Map<String, Object>>();
        long sinkCount = -1L;
        TransactionConfig txConfig = readTxConfig();
        try (Session session = neo4jDriver.session()) {
            Map<String, Object> params = new HashMap<String, Object>();
            params.put("projectId", Long.valueOf(projectId));
            params.put("sinkPattern", sinkPatternRegex);
            params.put("limit", Long.valueOf(limit));
            params.put("sinkScanLimit", Long.valueOf(sinkScanLimit));

            sinkCount = countMatchingSinks(session, params, txConfig);
            rawRows = session.readTransaction(tx -> {
                List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
                Result result = tx.run(cypher, params);
                while (result.hasNext()) {
                    Record record = result.next();
                    List<Object> pathNodesObj = record.get("pathNodes").asList();
                    List<Node> pathNodes = new ArrayList<Node>();
                    for (Object item : pathNodesObj) {
                        if (item instanceof Node) {
                            pathNodes.add((Node) item);
                        }
                    }
                    if (pathNodes.size() >= 2) {
                        rows.add(pathNodesToRow(pathNodes));
                    }
                }
                return rows;
            }, txConfig);
        } catch (Exception e) {
            log.error("variable-length 调用链查询失败 projectId={} pattern={} timeoutSec={}: {}",
                    projectId, sinkPatternRegex, sastScanProperties.getNeo4jQueryTimeoutSeconds(),
                    e.getMessage(), e);
            throw e;
        }
        List<Map<String, Object>> deduped = deduplicateAndKeepDeepestRoots(rawRows);
        logVariableLengthDiagnostics(projectId, sinkPatternRegex, sinkCount, rawRows.size(),
                deduped.size(), maxDepth, limit, sinkScanLimit);
        return deduped;
    }

    private long countMatchingSinks(Session session, Map<String, Object> params, TransactionConfig txConfig) {
        String countCypher = "MATCH (sink:Method) "
                + "WHERE sink.projectId = $projectId "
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
                                              long sinkCount,
                                              int rawPathCount,
                                              int returnedPathCount,
                                              int maxDepth,
                                              int limit,
                                              int sinkScanLimit) {
        boolean likelyLimited = isLikelyLimited(sinkCount, rawPathCount, limit, sinkScanLimit);
        if (likelyLimited) {
            log.warn("[SAST][Neo4j] 调用链查询可能被截断 projectId={} pattern={} sinkCount={} sinkScanLimit={} "
                            + "rawPathCount={} returnedPathCount={} limit={} maxDepth={} timeoutSec={}",
                    projectId, sinkPatternRegex, sinkCount, sinkScanLimit, rawPathCount, returnedPathCount,
                    limit, maxDepth, sastScanProperties.getNeo4jQueryTimeoutSeconds());
            return;
        }
        log.info("[SAST][Neo4j] 调用链查询诊断 projectId={} pattern={} sinkCount={} sinkScanLimit={} "
                        + "rawPathCount={} returnedPathCount={} limit={} maxDepth={} timeoutSec={}",
                projectId, sinkPatternRegex, sinkCount, sinkScanLimit, rawPathCount, returnedPathCount,
                limit, maxDepth, sastScanProperties.getNeo4jQueryTimeoutSeconds());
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

    static boolean isLikelyLimited(long sinkCount, int rawPathCount, int limit, int sinkScanLimit) {
        int safeLimit = Math.max(1, limit);
        int safeSinkScanLimit = Math.max(1, sinkScanLimit);
        return (sinkCount >= 0 && sinkCount > safeSinkScanLimit) || rawPathCount >= safeLimit;
    }

    private TransactionConfig readTxConfig() {
        int seconds = Math.max(5, sastScanProperties.getNeo4jQueryTimeoutSeconds());
        return TransactionConfig.builder()
                .withTimeout(Duration.ofSeconds(seconds))
                .build();
    }

    private Map<String, Object> pathNodesToRow(List<Node> pathNodes) {
        Map<String, Object> row = new HashMap<String, Object>();
        StringBuilder relationship = new StringBuilder();
        for (int i = 0; i < pathNodes.size(); i++) {
            if (i >= VAR_ALPHABET.length()) {
                break;
            }
            String var = String.valueOf(VAR_ALPHABET.charAt(i));
            row.put(var, Neo4jRowMapper.toMethodNodeMap(pathNodes.get(i)));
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
                "MATCH (x:Method)-[y:CALLS]->(z:Method) WHERE x.projectId = %d AND coalesce(z.logicalId, z.id) =~ \"%s\" RETURN x,y,z LIMIT %d",
                projectIdVal, escapedPattern, Math.max(1, limit));

        List<Map<String, Object>> allRaw = new ArrayList<Map<String, Object>>();
        for (int i = VAR_ALPHABET.length() - 3; i > 0; i -= 2) {
            List<Map<String, Object>> results = neo4jService.executeQuery(queryString);
            if (results.isEmpty()) {
                break;
            }
            allRaw.addAll(results);
            queryString = extendQueryString(queryString, i);
        }
        return deduplicateAndKeepDeepestRoots(allRaw);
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
        return String.format("%s%s%s RETURN %s,%s", matchPart1, newPart, matchPart2, newReturnPart, returnPart);
    }
}
