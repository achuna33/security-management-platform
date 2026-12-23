package com.codeaudit.code_audit_backend.analysis.chain.graph;

import com.codeaudit.code_audit_backend.service.Neo4jService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * S3/TODO-071：Neo4j 邻接适配器——把 {@code Neo4jService}（薄 Cypher 接口）适配为
 * 枚举器的 {@link CallGraphAdjacency}。节点键 = :Method.key（S1 canonical）。
 * 查询确定性：CALLS 邻域按邻接对端键字典序排序（Cypher ORDER BY：上游 fromKey、下游 toKey）。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class Neo4jAdjacencyProvider implements CallGraphAdjacency {

    /**
     * TODO-121 S7：节点匹配放宽。实测存量图 :Method.key 多数为 NULL（canonical 回填未全量），
     * 仅按 key 精确匹配会静默空结果；改为 key/id/logicalId 等值 + id 后缀（projectId␟logicalId）
     * 四路匹配，模型传逻辑签名即可命中（含同名重载合并）。fromKey 同理 coalesce 三路取值。
     * TODO-194：增选 r.sources/r.syntheticReason——可达性证明器据此识别反射/合成边。
     * TODO-195：sepKey 后缀匹配仅对包限定键放行（裸简名键跨包碰撞会误拼链，传 null 使该路失配）。
     */
    private static final String CALLERS_CYPHER =
            "MATCH (to:Method) WHERE to.key = $key OR to.id = $key OR to.logicalId = $key "
                    + "OR to.id ENDS WITH $sepKey "
                    + "MATCH (from:Method)-[r:CALLS]->(to) "
                    + "RETURN coalesce(from.key, from.logicalId, from.id) AS fromKey, "
                    + "r.kind AS kind, r.origin AS origin, "
                    + "r.sources AS sources, r.syntheticReason AS syntheticReason, "
                    + "r.heuristic AS heuristic ORDER BY fromKey";

    private static final String ENTRY_CYPHER =
            "OPTIONAL MATCH (m:Method) WHERE m.key = $key OR m.id = $key OR m.logicalId = $key "
                    + "OR m.id ENDS WITH $sepKey "
                    + "WITH collect(DISTINCT m)[0..1] AS ms UNWIND ms AS m "
                    + "OPTIONAL MATCH (e:EntryPoint)-[:EXPOSES]->(m) "
                    + "RETURN e IS NOT NULL AS isEntry, e.type AS type, e.ref AS ref";

    /**
     * TODO-121 S7：重载合并兜底。实测调用边常挂在另一重载上（如 sendGet 3 参版有调用者、
     * 2 参版为 0），精确签名未命中时按「类.方法(」前缀合并全部重载的调用者。
     */
    private static final String CALLERS_PREFIX_CYPHER =
            "MATCH (to:Method) WHERE to.logicalId STARTS WITH $prefix OR to.key STARTS WITH $prefix "
                    + "MATCH (from:Method)-[r:CALLS]->(to) "
                    + "RETURN coalesce(from.key, from.logicalId, from.id) AS fromKey, "
                    + "r.kind AS kind, r.origin AS origin, "
                    + "r.sources AS sources, r.syntheticReason AS syntheticReason, "
                    + "r.heuristic AS heuristic ORDER BY fromKey";

    /**
     * CALLEES 方向（{@link #calleesOf}）：节点匹配口径与 {@link #CALLERS_CYPHER} 同一套
     * （key/id/logicalId 等值 + 包限定键的 id 后缀），返回该节点直接调用的方法。
     */
    private static final String CALLEES_CYPHER =
            "MATCH (from:Method) WHERE from.key = $key OR from.id = $key OR from.logicalId = $key "
                    + "OR from.id ENDS WITH $sepKey "
                    + "MATCH (from)-[r:CALLS]->(to) "
                    + "RETURN coalesce(to.key, to.logicalId, to.id) AS toKey, "
                    + "r.kind AS kind, r.origin AS origin, "
                    + "r.sources AS sources, r.syntheticReason AS syntheticReason, "
                    + "r.heuristic AS heuristic ORDER BY toKey";

    /** CALLEES 的重载合并兜底：精确未命中时取「类.方法(」前缀下全部重载的被调用者并集。 */
    private static final String CALLEES_PREFIX_CYPHER =
            "MATCH (from:Method) WHERE from.logicalId STARTS WITH $prefix OR from.key STARTS WITH $prefix "
                    + "MATCH (from)-[r:CALLS]->(to) "
                    + "RETURN coalesce(to.key, to.logicalId, to.id) AS toKey, "
                    + "r.kind AS kind, r.origin AS origin, "
                    + "r.sources AS sources, r.syntheticReason AS syntheticReason, "
                    + "r.heuristic AS heuristic ORDER BY toKey";

    private static final char NODE_KEY_SEPARATOR = '\u001f';

    private final Neo4jService neo4jService;

    /** TODO-131：批量上游邻域（长链发现逐层 BFS 用）——一次查询替代逐 key 往返。
     * 前缀展开口径与 {@link #callersOf} 的重载回退一致：同一方法在图中可能存在
     * 「调用点参数化形态」影子节点（声明 (Map) vs 调用处 (MessageDTO)），精确 IN 匹配
     * 会漏边，须按「类.方法(」前缀聚合。 */
    private static final String CALLERS_BATCH_CYPHER =
            "MATCH (from:Method)-[r:CALLS]->(to:Method) "
                    + "WHERE (to.key IN $keys OR to.logicalId IN $keys OR to.id IN $keys) "
                    + "OR any(p IN $prefixes WHERE to.key STARTS WITH p OR to.logicalId STARTS WITH p) "
                    + "RETURN coalesce(from.key, from.logicalId, from.id) AS fromKey, "
                    + "coalesce(to.key, to.logicalId, to.id) AS toKey, "
                    + "r.kind AS kind, r.origin AS origin, r.heuristic AS heuristic";

    /** 批量查上游边：keys 为节点键集合，前缀由「类.方法(」派生（重载/影子节点聚合）。 */
    public List<Map<String, Object>> callersOfBatch(java.util.Collection<String> keys) {
        if (keys == null || keys.isEmpty() || neo4jService == null) {
            return Collections.emptyList();
        }
        Map<String, Object> params = new HashMap<String, Object>();
        params.put("keys", new java.util.ArrayList<String>(keys));
        java.util.List<String> prefixes = new java.util.ArrayList<String>();
        for (String key : keys) {
            int paren = key.indexOf('(');
            if (paren > 0) {
                String prefix = key.substring(0, paren + 1);
                if (!prefixes.contains(prefix)) {
                    prefixes.add(prefix);
                }
            }
        }
        params.put("prefixes", prefixes);
        List<Map<String, Object>> rows = neo4jService.executeQuery(CALLERS_BATCH_CYPHER, params);
        return rows == null ? Collections.<Map<String, Object>>emptyList() : rows;
    }

    @Override
    public List<CallerEdge> callersOf(String nodeKey) {
        if (!StringUtils.hasText(nodeKey) || neo4jService == null) {
            return Collections.emptyList();
        }
        String key = nodeKey.trim();
        Map<String, Object> params = exactMatchParams(key);
        List<CallerEdge> edges = toEdges(neo4jService.executeQuery(CALLERS_CYPHER, params));
        if (edges.isEmpty() && isPackageQualified(key)) {
            String prefix = overloadPrefix(key);
            if (prefix != null) {
                Map<String, Object> prefixParams = new HashMap<String, Object>();
                prefixParams.put("prefix", prefix);
                edges = toEdges(neo4jService.executeQuery(CALLERS_PREFIX_CYPHER, prefixParams));
            }
        }
        return edges;
    }

    @Override
    public List<CalleeEdge> calleesOf(String nodeKey) {
        if (!StringUtils.hasText(nodeKey) || neo4jService == null) {
            return Collections.emptyList();
        }
        String key = nodeKey.trim();
        Map<String, Object> params = exactMatchParams(key);
        List<CalleeEdge> edges = toCalleeEdges(neo4jService.executeQuery(CALLEES_CYPHER, params));
        if (edges.isEmpty() && isPackageQualified(key)) {
            String prefix = overloadPrefix(key);
            if (prefix != null) {
                Map<String, Object> prefixParams = new HashMap<String, Object>();
                prefixParams.put("prefix", prefix);
                edges = toCalleeEdges(neo4jService.executeQuery(CALLEES_PREFIX_CYPHER, prefixParams));
            }
        }
        return edges;
    }

    /**
     * 精确等值匹配的参数（上游 / 下游共用）：key/id/logicalId 三路等值 +
     * TODO-195 的 id 后缀匹配——类段无包名的裸简名键（如 "l.c(...)"）不做后缀/前缀模糊匹配，
     * 单字母混淆类名跨包碰撞时会把无关类拼进链；精确等值匹配保持可用（sepKey 传 null 使该路失配）。
     */
    private static Map<String, Object> exactMatchParams(String key) {
        Map<String, Object> params = new HashMap<String, Object>();
        params.put("key", key);
        params.put("sepKey", isPackageQualified(key)
                ? String.valueOf(NODE_KEY_SEPARATOR) + key : null);
        return params;
    }

    /**
     * TODO-195：键的类段是否包限定（类段自身含 {@code .}，即至少 包.类 两段）。
     * 取首个 {@code (} 前的方法头、最后一个 {@code .} 之前的类段判断；
     * 嵌套类按其外层包名判断（org.foo.Bar$Inner.m 的类段 org.foo.Bar$Inner 合格）。
     */
    static boolean isPackageQualified(String nodeKey) {
        if (nodeKey == null || nodeKey.isEmpty()) {
            return false;
        }
        int paren = nodeKey.indexOf('(');
        String head = paren > 0 ? nodeKey.substring(0, paren) : nodeKey;
        int lastDot = head.lastIndexOf('.');
        if (lastDot <= 0) {
            return false;
        }
        return head.substring(0, lastDot).indexOf('.') > 0;
    }

    /** 精确未命中时的重载前缀：带描述符取「类.方法(」，裸 FQN.方法 追加「(」。 */
    private static String overloadPrefix(String key) {
        int paren = key.indexOf('(');
        if (paren > 0) {
            return key.substring(0, paren + 1);
        }
        int dot = key.lastIndexOf('.');
        return dot > 0 && dot < key.length() - 1 ? key + "(" : null;
    }

    private static List<CallerEdge> toEdges(List<Map<String, Object>> rows) {
        List<CallerEdge> edges = new ArrayList<CallerEdge>(rows == null ? 0 : rows.size());
        java.util.Set<String> seenFrom = new java.util.HashSet<String>();
        if (rows != null) {
            for (Map<String, Object> row : rows) {
                Object fromKey = row.get("fromKey");
                if (fromKey == null) {
                    continue;
                }
                // 重载合并可能重复计入同一调用者，按 fromKey 去重保序
                if (!seenFrom.add(String.valueOf(fromKey))) {
                    continue;
                }
                edges.add(CallerEdge.builder()
                        .fromKey(String.valueOf(fromKey))
                        .kind(row.get("kind") == null ? "UNKNOWN" : String.valueOf(row.get("kind")))
                        .origin(row.get("origin") == null ? "SAST_SEEDED" : String.valueOf(row.get("origin")))
                        .heuristic(Boolean.TRUE.equals(row.get("heuristic")))
                        .sources(row.get("sources") == null ? null : String.valueOf(row.get("sources")))
                        .syntheticReason(row.get("syntheticReason") == null
                                ? null : String.valueOf(row.get("syntheticReason")))
                        .build());
            }
        }
        Collections.sort(edges, new Comparator<CallerEdge>() {
            @Override
            public int compare(CallerEdge a, CallerEdge b) {
                return a.getFromKey().compareTo(b.getFromKey());
            }
        });
        return edges;
    }

    /** CALLEES 行 → {@link CalleeEdge}：重载并集可能重复计入同一被调用者，按 toKey 去重保序。 */
    private static List<CalleeEdge> toCalleeEdges(List<Map<String, Object>> rows) {
        List<CalleeEdge> edges = new ArrayList<CalleeEdge>(rows == null ? 0 : rows.size());
        java.util.Set<String> seenTo = new java.util.HashSet<String>();
        if (rows != null) {
            for (Map<String, Object> row : rows) {
                Object toKey = row.get("toKey");
                if (toKey == null || !seenTo.add(String.valueOf(toKey))) {
                    continue;
                }
                edges.add(CalleeEdge.builder()
                        .toKey(String.valueOf(toKey))
                        .kind(row.get("kind") == null ? "UNKNOWN" : String.valueOf(row.get("kind")))
                        .origin(row.get("origin") == null ? "SAST_SEEDED" : String.valueOf(row.get("origin")))
                        .heuristic(Boolean.TRUE.equals(row.get("heuristic")))
                        .sources(row.get("sources") == null ? null : String.valueOf(row.get("sources")))
                        .syntheticReason(row.get("syntheticReason") == null
                                ? null : String.valueOf(row.get("syntheticReason")))
                        .build());
            }
        }
        Collections.sort(edges, new Comparator<CalleeEdge>() {
            @Override
            public int compare(CalleeEdge a, CalleeEdge b) {
                return a.getToKey().compareTo(b.getToKey());
            }
        });
        return edges;
    }

    @Override
    public EntryInfo entryInfoOf(String nodeKey) {
        if (!StringUtils.hasText(nodeKey) || neo4jService == null) {
            return EntryInfo.builder().entry(false).type("INTERNAL").build();
        }
        Map<String, Object> params = new HashMap<String, Object>();
        String key = nodeKey.trim();
        params.put("key", key);
        params.put("sepKey", String.valueOf(NODE_KEY_SEPARATOR) + key);
        List<Map<String, Object>> rows = neo4jService.executeQuery(ENTRY_CYPHER, params);
        if (rows == null || rows.isEmpty()) {
            return EntryInfo.builder().entry(false).type("INTERNAL").build();
        }
        Map<String, Object> row = rows.get(0);
        boolean isEntry = Boolean.TRUE.equals(row.get("isEntry"));
        return EntryInfo.builder()
                .entry(isEntry)
                .type(isEntry && row.get("type") != null ? String.valueOf(row.get("type")) : "INTERNAL")
                .ref(row.get("ref") == null ? null : String.valueOf(row.get("ref")))
                .build();
    }
}
