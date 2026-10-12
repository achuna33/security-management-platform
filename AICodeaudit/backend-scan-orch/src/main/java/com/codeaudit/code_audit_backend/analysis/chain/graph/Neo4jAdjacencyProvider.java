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
 * 查询确定性：CALLS 邻域按 fromKey 字典序排序（Cypher ORDER BY）。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class Neo4jAdjacencyProvider implements CallGraphAdjacency {

    /**
     * TODO-121 S7：节点匹配放宽。实测存量图 :Method.key 多数为 NULL（canonical 回填未全量），
     * 仅按 key 精确匹配会静默空结果；改为 key/id/logicalId 等值 + id 后缀（projectId␟logicalId）
     * 四路匹配，模型传逻辑签名即可命中（含同名重载合并）。fromKey 同理 coalesce 三路取值。
     */
    private static final String CALLERS_CYPHER =
            "MATCH (to:Method) WHERE to.key = $key OR to.id = $key OR to.logicalId = $key "
                    + "OR to.id ENDS WITH $sepKey "
                    + "MATCH (from:Method)-[r:CALLS]->(to) "
                    + "RETURN coalesce(from.key, from.logicalId, from.id) AS fromKey, "
                    + "r.kind AS kind, r.origin AS origin, "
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
                    + "r.heuristic AS heuristic ORDER BY fromKey";

    private static final char NODE_KEY_SEPARATOR = '\u001f';

    private final Neo4jService neo4jService;

    @Override
    public List<CallerEdge> callersOf(String nodeKey) {
        if (!StringUtils.hasText(nodeKey) || neo4jService == null) {
            return Collections.emptyList();
        }
        String key = nodeKey.trim();
        Map<String, Object> params = new HashMap<String, Object>();
        params.put("key", key);
        params.put("sepKey", String.valueOf(NODE_KEY_SEPARATOR) + key);
        List<CallerEdge> edges = toEdges(neo4jService.executeQuery(CALLERS_CYPHER, params));
        if (edges.isEmpty()) {
            String prefix = overloadPrefix(key);
            if (prefix != null) {
                Map<String, Object> prefixParams = new HashMap<String, Object>();
                prefixParams.put("prefix", prefix);
                edges = toEdges(neo4jService.executeQuery(CALLERS_PREFIX_CYPHER, prefixParams));
            }
        }
        return edges;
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
