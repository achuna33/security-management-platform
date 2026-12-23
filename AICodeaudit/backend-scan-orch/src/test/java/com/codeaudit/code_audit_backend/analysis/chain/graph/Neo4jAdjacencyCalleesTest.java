package com.codeaudit.code_audit_backend.analysis.chain.graph;

import com.codeaudit.code_audit_backend.service.Neo4jService;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CALLEES 方向邻接（{@link Neo4jAdjacencyProvider#calleesOf}）：此前接口只有 callersOf，
 * agent 的 expand_frontier(direction=CALLEES) 一律返回 UNSUPPORTED——「这个方法往下会走到哪」
 * 在图上问不出来。口径与 callersOf 对称：同一套节点匹配、同一套重载合并兜底、同样的裸简名护栏。
 */
class Neo4jAdjacencyCalleesTest {

    private static final String KEY = "org.foo.OrderService.submit(Ljava/lang/String;)";

    /** 记录每次 Cypher + 参数的桩：按调用顺序回放预置行。 */
    private static final class RecordingNeo4j implements Neo4jService {
        private final List<String> cyphers = new ArrayList<String>();
        private final List<Map<String, Object>> params = new ArrayList<Map<String, Object>>();
        private final List<List<Map<String, Object>>> replies;

        RecordingNeo4j(List<Map<String, Object>>... replies) {
            this.replies = Arrays.asList(replies);
        }

        @Override
        public List<Map<String, Object>> executeQuery(String cypherQuery) {
            return executeQuery(cypherQuery, null);
        }

        @Override
        public List<Map<String, Object>> executeQuery(String cypherQuery, Map<String, Object> parameters) {
            cyphers.add(cypherQuery);
            params.add(parameters);
            int index = cyphers.size() - 1;
            return index < replies.size() ? replies.get(index) : new ArrayList<Map<String, Object>>();
        }
    }

    private static Map<String, Object> calleeRow(String toKey, String kind, Boolean heuristic) {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("toKey", toKey);
        row.put("kind", kind);
        row.put("origin", "SAST_SEEDED");
        row.put("heuristic", heuristic);
        return row;
    }

    @Test
    void calleesAreReadWithTheSameNodeMatchingAsCallers() {
        RecordingNeo4j neo4j = new RecordingNeo4j(Arrays.asList(
                calleeRow("org.foo.OrderMapper.save(Lorg/foo/Order;)V", "STATIC_CALL", Boolean.FALSE),
                // 同一被调用者在多条重载边上重复出现：按 toKey 去重
                calleeRow("org.foo.OrderMapper.save(Lorg/foo/Order;)V", "STATIC_CALL", Boolean.FALSE),
                calleeRow("org.foo.AuditClient.record(Ljava/lang/String;)", "DYNAMIC_DISPATCH", Boolean.TRUE)));

        List<CallGraphAdjacency.CalleeEdge> edges =
                new Neo4jAdjacencyProvider(neo4j).calleesOf(" " + KEY + " ");

        assertEquals(1, neo4j.cyphers.size(), "精确命中时不再发重载兜底查询");
        String cypher = neo4j.cyphers.get(0);
        assertTrue(cypher.contains("MATCH (from)-[r:CALLS]->(to)"), "下游方向：from 为被查询节点");
        assertTrue(cypher.contains("AS toKey"), "返回对端键 toKey（与上游 fromKey 对称）");
        assertTrue(cypher.contains("ORDER BY toKey"), "结果按 toKey 稳定排序");
        assertEquals(KEY, neo4j.params.get(0).get("key"));
        assertEquals("\u001f" + KEY, neo4j.params.get(0).get("sepKey"), "包限定键放行 id 后缀匹配");

        assertEquals(2, edges.size());
        assertEquals("org.foo.AuditClient.record(Ljava/lang/String;)", edges.get(0).getToKey(),
                "按 toKey 字典序");
        assertEquals("DYNAMIC_DISPATCH", edges.get(0).getKind());
        assertTrue(edges.get(0).isHeuristic());
        assertEquals("SAST_SEEDED", edges.get(0).getOrigin());
        assertEquals("org.foo.OrderMapper.save(Lorg/foo/Order;)V", edges.get(1).getToKey());
        assertEquals("STATIC_CALL", edges.get(1).getKind());
    }

    @Test
    void exactMissFallsBackToOverloadMergedCallees() {
        RecordingNeo4j neo4j = new RecordingNeo4j(
                new ArrayList<Map<String, Object>>(),
                Arrays.asList(calleeRow("org.foo.Log.info()", "STATIC_CALL", Boolean.FALSE)));

        List<CallGraphAdjacency.CalleeEdge> edges =
                new Neo4jAdjacencyProvider(neo4j).calleesOf(KEY);

        assertEquals(2, neo4j.cyphers.size(), "精确未命中 → 追加重载前缀查询");
        assertTrue(neo4j.cyphers.get(1).contains("STARTS WITH $prefix"));
        assertEquals("org.foo.OrderService.submit(", neo4j.params.get(1).get("prefix"));
        assertEquals(1, edges.size());
        assertEquals("org.foo.Log.info()", edges.get(0).getToKey());
    }

    @Test
    void bareSimpleNameKeySkipsFuzzyMatchingButKeepsExactMatch() {
        RecordingNeo4j neo4j = new RecordingNeo4j(
                new ArrayList<Map<String, Object>>(),
                Arrays.asList(calleeRow("x.y.z()", "STATIC_CALL", Boolean.FALSE)));

        List<CallGraphAdjacency.CalleeEdge> edges =
                new Neo4jAdjacencyProvider(neo4j).calleesOf("l.c(Ljava/lang/String;)");

        assertEquals(1, neo4j.cyphers.size(), "裸简名键不得走重载前缀模糊匹配（跨包碰撞）");
        assertNull(neo4j.params.get(0).get("sepKey"), "id 后缀匹配同样只对包限定键放行");
        assertTrue(edges.isEmpty());
    }

    @Test
    void nullRowFieldsFallBackToTheSameDefaultsAsCallers() {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("toKey", "org.foo.Bar.b()");
        List<Map<String, Object>> firstReply = new ArrayList<Map<String, Object>>();
        firstReply.add(row);
        firstReply.add(new LinkedHashMap<String, Object>()); // 缺 toKey 的行跳过
        RecordingNeo4j neo4j = new RecordingNeo4j(firstReply);

        List<CallGraphAdjacency.CalleeEdge> edges = new Neo4jAdjacencyProvider(neo4j).calleesOf(KEY);

        assertEquals(1, edges.size());
        assertEquals("UNKNOWN", edges.get(0).getKind());
        assertEquals("SAST_SEEDED", edges.get(0).getOrigin());
        assertNull(edges.get(0).getSources());
        assertNull(edges.get(0).getSyntheticReason());
    }

    @Test
    void blankKeyOrMissingStoreYieldsNoQuery() {
        RecordingNeo4j neo4j = new RecordingNeo4j();
        Neo4jAdjacencyProvider provider = new Neo4jAdjacencyProvider(neo4j);

        assertTrue(provider.calleesOf("  ").isEmpty());
        assertTrue(provider.calleesOf(null).isEmpty());
        assertTrue(neo4j.cyphers.isEmpty());
        assertTrue(new Neo4jAdjacencyProvider(null).calleesOf(KEY).isEmpty());
    }

    @Test
    void callersDirectionIsUnchangedByTheSharedParameterHelper() {
        Map<String, Object> callerRow = new LinkedHashMap<String, Object>();
        callerRow.put("fromKey", "org.foo.Web.create()");
        RecordingNeo4j neo4j = new RecordingNeo4j(Arrays.asList(callerRow));

        List<CallGraphAdjacency.CallerEdge> callers =
                new Neo4jAdjacencyProvider(neo4j).callersOf(KEY);

        assertEquals(1, neo4j.cyphers.size());
        assertTrue(neo4j.cyphers.get(0).contains("MATCH (from:Method)-[r:CALLS]->(to)"), "上游方向不变");
        assertEquals(KEY, neo4j.params.get(0).get("key"));
        assertEquals("\u001f" + KEY, neo4j.params.get(0).get("sepKey"));
        assertEquals("org.foo.Web.create()", callers.get(0).getFromKey());
    }

    @Test
    void adjacencyWithoutCalleeSupportFailsLoudInsteadOfReportingNoCallees() {
        // 缺省实现抛不支持：调用方（GraphTools）转成 UNSUPPORTED 引导语，
        // 不得把「本实现不提供该方向」伪装成「没有调用任何方法」
        CallGraphAdjacency callersOnly = new CallGraphAdjacency() {
            @Override
            public List<CallerEdge> callersOf(String nodeKey) {
                return new ArrayList<CallerEdge>();
            }

            @Override
            public EntryInfo entryInfoOf(String nodeKey) {
                return EntryInfo.builder().entry(false).type("INTERNAL").build();
            }
        };
        assertTrue(callersOnly.callersOf("x").isEmpty());
        try {
            callersOnly.calleesOf("x");
        } catch (UnsupportedOperationException expected) {
            return;
        }
        throw new AssertionError("缺省 calleesOf 应抛 UnsupportedOperationException");
    }
}
