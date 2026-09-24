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

    private static final String CALLERS_CYPHER =
            "MATCH (to:Method {key: $key})<-[r:CALLS]-(from:Method) "
                    + "RETURN from.key AS fromKey, r.kind AS kind, r.origin AS origin, "
                    + "r.heuristic AS heuristic ORDER BY fromKey";

    private static final String ENTRY_CYPHER =
            "OPTIONAL MATCH (m:Method {key: $key}) "
                    + "OPTIONAL MATCH (e:EntryPoint)-[:EXPOSES]->(m) "
                    + "RETURN e IS NOT NULL AS isEntry, e.type AS type, e.ref AS ref";

    private final Neo4jService neo4jService;

    @Override
    public List<CallerEdge> callersOf(String nodeKey) {
        if (!StringUtils.hasText(nodeKey) || neo4jService == null) {
            return Collections.emptyList();
        }
        Map<String, Object> params = new HashMap<String, Object>();
        params.put("key", nodeKey);
        List<Map<String, Object>> rows = neo4jService.executeQuery(CALLERS_CYPHER, params);
        List<CallerEdge> edges = new ArrayList<CallerEdge>(rows == null ? 0 : rows.size());
        if (rows != null) {
            for (Map<String, Object> row : rows) {
                Object fromKey = row.get("fromKey");
                if (fromKey == null) {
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
        params.put("key", nodeKey);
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
