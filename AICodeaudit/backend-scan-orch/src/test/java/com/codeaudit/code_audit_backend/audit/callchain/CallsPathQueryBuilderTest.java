package com.codeaudit.code_audit_backend.audit.callchain;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 断链架构重构 Phase 3 golden：CallsPathQueryBuilder 的查询文本必须与
 * SastCallChainQueryService 迁移前的字面量逐字节一致（主查询行为零漂移），
 * 诊断侧 count/sample 必须换成与真实扫描同源的反锚定形态（旧正向展开为
 * TODO-084 治理掉的易超时方向，且与真实查询口径漂移）。
 */
class CallsPathQueryBuilderTest {

    /** 迁移前 querySinkPathPage 的 sink key 分页字面量（含注释行拼接后的实际文本）。 */
    @Test
    void sinkKeyPageQuery_matchesLegacyLiteral() {
        assertEquals("MATCH (sink:Method) "
                        + "WHERE sink.projectId = $projectId "
                        + "AND coalesce(sink.pendingGraphBuildNew, false) = false "
                        + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                        + "RETURN coalesce(sink.logicalId, sink.id) AS sinkKey "
                        + "ORDER BY coalesce(sink.logicalId, sink.id), sink.id "
                        + "SKIP $sinkSkip LIMIT $sinkPageSize",
                CallsPathQueryBuilder.sinkKeyPageQuery());
    }

    /** 迁移前 querySinkPathPage 的反锚定路径枚举字面量（TODO-084/085/125 语义全保留）。 */
    @Test
    void reversePathsFromSinkKeys_matchesLegacyLiteral() {
        assertEquals("MATCH (sink:Method) "
                        + "WHERE sink.projectId = $projectId "
                        + "AND coalesce(sink.pendingGraphBuildNew, false) = false "
                        + "AND coalesce(sink.logicalId, sink.id) IN $sinkKeys "
                        + "MATCH path = (sink)<-[:CALLS*0..8]-(root:Method) "
                        + "WHERE root.projectId = $projectId "
                        + "AND coalesce(root.pendingGraphBuildNew, false) = false "
                        + "AND all(node IN nodes(path) WHERE node.projectId = $projectId "
                        + "AND coalesce(node.pendingGraphBuildNew, false) = false) "
                        + "AND all(rel IN relationships(path) "
                        + "WHERE coalesce(rel.pendingGraphBuildNew, false) = false) "
                        + "WITH reverse(nodes(path)) AS pathNodes, "
                        + "[r IN reverse(relationships(path)) | r.line] AS pathLines "
                        + "ORDER BY size(pathNodes) DESC, "
                        + "[node IN pathNodes | coalesce(node.logicalId, node.id)] "
                        + "RETURN pathNodes, pathLines LIMIT $queryLimit",
                CallsPathQueryBuilder.reversePathsFromSinkKeys(8));
    }

    /** 迁移前 queryMapperCallerGraph 的字面量（regex 选择器形态）。 */
    @Test
    void reversePathsFromSinkSelector_matchesLegacyLiteral() {
        assertEquals("MATCH (sink:Method) "
                        + "WHERE sink.projectId = $projectId "
                        + "AND coalesce(sink.pendingGraphBuildNew, false) = false "
                        + "AND coalesce(sink.logicalId, sink.id) =~ $sinkSelector "
                        + "WITH sink "
                        + "ORDER BY coalesce(sink.logicalId, sink.id), sink.id "
                        + "LIMIT $sinkScanLimit "
                        + "MATCH path = (sink)<-[:CALLS*1..6]-(root:Method) "
                        + "WHERE root.projectId = $projectId "
                        + "AND coalesce(root.pendingGraphBuildNew, false) = false "
                        + "AND all(node IN nodes(path) WHERE node.projectId = $projectId "
                        + "AND coalesce(node.pendingGraphBuildNew, false) = false) "
                        + "AND all(rel IN relationships(path) "
                        + "WHERE coalesce(rel.pendingGraphBuildNew, false) = false) "
                        + "WITH sink, reverse(nodes(path)) AS pathNodes, "
                        + "[r IN reverse(relationships(path)) | r.line] AS pathLines "
                        + "ORDER BY coalesce(sink.logicalId, sink.id), size(pathNodes) DESC, "
                        + "[node IN pathNodes | coalesce(node.logicalId, node.id)] "
                        + "RETURN sink, pathNodes, pathLines LIMIT $queryLimit",
                CallsPathQueryBuilder.reversePathsFromSinkSelector(6, false));
        assertTrue(CallsPathQueryBuilder.reversePathsFromSinkSelector(6, true)
                        .contains("AND (sink.id = $sinkSelector OR sink.logicalId = $sinkSelector) "),
                "精确 id 选择器形态保持");
    }

    /** 诊断 count/sample 必须是反锚定（与真实扫描同向），不得回退正向展开。 */
    @Test
    void diagnosticsQueriesUseReverseAnchoringSameAsRealScan() {
        String count = CallsPathQueryBuilder.reversePathCountOverFirstSinkPage(8);
        String sample = CallsPathQueryBuilder.reversePathSampleOverFirstSinkPage(8);
        for (String cypher : new String[] {count, sample}) {
            assertTrue(cypher.contains("MATCH path = (sink)<-[:CALLS*1..8]-(root:Method)"),
                    "诊断查询必须与真实扫描同向（sink 反锚定）: " + cypher);
            assertTrue(cypher.contains("LIMIT $sinkScanLimit"), "保持首 sink 页口径");
            assertTrue(!cypher.contains("CALLS*1..8]->(sink)"), "不得出现旧正向展开形态");
        }
        assertTrue(count.contains("RETURN count(path) AS cnt"));
        assertTrue(sample.contains("RETURN path LIMIT $limit"));
    }

    /** 影响面查询复用的路径可见性谓词（pathNode 别名形态）与旧内联文本一致。 */
    @Test
    void pathVisibilityPredicateForImpactMatchesLegacyInlineText() {
        assertEquals("all(pathNode IN nodes(path) WHERE pathNode.projectId = $projectId "
                        + "AND coalesce(pathNode.pendingGraphBuildNew, false) = false) "
                        + "AND all(rel IN relationships(path) "
                        + "WHERE coalesce(rel.pendingGraphBuildNew, false) = false)",
                CallsPathQueryBuilder.pathVisibilityPredicate("pathNode", "rel", "path"));
    }
}
