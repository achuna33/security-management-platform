package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CypherQueryValidatorTest {

    @Test
    void assertReadOnly_allowsMatchReturn() {
        assertDoesNotThrow(() -> CypherQueryValidator.assertReadOnly(
                "MATCH (m:Method)-[r:CALLS]->(n:Method) RETURN m, r, n LIMIT 10"));
    }

    @Test
    void assertReadOnly_allowsOptionalMatchAndUnion() {
        assertDoesNotThrow(() -> CypherQueryValidator.assertReadOnly(
                "MATCH (a:Method) RETURN a LIMIT 5 UNION MATCH (b:Method) RETURN b LIMIT 5"));
    }

    @Test
    void assertReadOnly_allowsKeywordInStringLiteral() {
        assertDoesNotThrow(() -> CypherQueryValidator.assertReadOnly(
                "MATCH (m:Method) WHERE m.name = 'CREATE node' RETURN m LIMIT 1"));
    }

    @Test
    void assertReadOnly_rejectsCreate() {
        assertReadOnlyFails("CREATE (n:Method {name: 'test'}) RETURN n");
    }

    @Test
    void assertReadOnly_rejectsMerge() {
        assertReadOnlyFails("MERGE (n:Method {id: '1'}) RETURN n");
    }

    @Test
    void assertReadOnly_rejectsDelete() {
        assertReadOnlyFails("MATCH (n:Method) DELETE n");
    }

    @Test
    void assertReadOnly_rejectsDetachDelete() {
        assertReadOnlyFails("MATCH (n:Method) DETACH DELETE n");
    }

    @Test
    void assertReadOnly_rejectsSet() {
        assertReadOnlyFails("MATCH (n:Method) SET n.name = 'x' RETURN n");
    }

    @Test
    void assertReadOnly_rejectsCallProcedure() {
        assertReadOnlyFails("CALL db.labels()");
    }

    @Test
    void assertReadOnly_rejectsCallSubqueryWrite() {
        assertReadOnlyFails("CALL { CREATE (n:Method) RETURN n } RETURN count(*)");
    }

    @Test
    void assertReadOnly_rejectsMultipleStatements() {
        assertReadOnlyFails("MATCH (n:Method) RETURN n; MATCH (m:Method) RETURN m");
    }

    @Test
    void assertReadOnly_rejectsCommentObfuscation() {
        assertReadOnlyFails("MATCH (n:Method) // CREATE safe\nCREATE (x:Method) RETURN x");
    }

    @Test
    void stripCommentsAndStrings_removesCommentsAndStrings() {
        String stripped = CypherQueryValidator.stripCommentsAndStrings(
                "MATCH (n) WHERE n.name = 'CREATE' /* DELETE */ RETURN n");
        // 字符串字面量以单空格占位替换（防 token 粘连），注释整体移除
        assertEquals("MATCH (n) WHERE n.name =    RETURN n", stripped);
    }

    private static void assertReadOnlyFails(String query) {
        assertThrows(IllegalArgumentException.class, () -> CypherQueryValidator.assertReadOnly(query));
    }

    // ------------------------------------------------------------------
    // assertMergeWrite（∪ 图幂等物化写入白名单）
    // ------------------------------------------------------------------

    @Test
    void assertMergeWrite_allowsUnionGraphMaterializeCypher() {
        // UnionGraphEdgeWriter 的真实形态：MERGE + ON CREATE/ON MATCH SET + coalesce
        assertDoesNotThrow(() -> CypherQueryValidator.assertMergeWrite(
                "MERGE (to:Method {logicalId: $toKey}) "
                        + "ON CREATE SET to.key = $toKey "
                        + "ON MATCH SET to.key = coalesce(to.key, $toKey) "
                        + "MERGE (from)-[r:CALLS]->(to) "
                        + "ON MATCH SET r.origin = CASE WHEN r.origin = 'SAST_SEEDED' THEN r.origin ELSE $origin END"));
        assertDoesNotThrow(() -> CypherQueryValidator.assertMergeWrite(
                "MERGE (m:Method {logicalId: $key}) MERGE (e:EntryPoint {type: $type}) "
                        + "MERGE (e)-[:EXPOSES]->(m)"));
    }

    @Test
    void assertMergeWrite_rejectsCreateDeleteAndBareSet() {
        assertMergeWriteFails("CREATE (n:Method)");
        assertMergeWriteFails("MERGE (n:Method) DELETE n");
        assertMergeWriteFails("MERGE (n:Method) SET n.key = 'x'");
        assertMergeWriteFails("MERGE (n:Method) DETACH DELETE n");
        assertMergeWriteFails("MATCH (n) CALL db.labels() RETURN n");
        assertMergeWriteFails("MERGE (n:Method); CREATE (m:Method)");
    }

    @Test
    void assertMergeWrite_rejectsEmptyAndNull() {
        assertMergeWriteFails(null);
        assertMergeWriteFails("   ");
    }

    @Test
    void assertMergeWrite_notFooledByStringLiterals() {
        // 字符串里的 CREATE/DELETE 已被剥离，不应误判合法 MERGE
        assertDoesNotThrow(() -> CypherQueryValidator.assertMergeWrite(
                "MERGE (n:Method {name: 'CREATE NODE'}) ON CREATE SET n.k = 1"));
        // 但夹带在字符串外的真实写子句仍被拦截
        assertMergeWriteFails("MERGE (n:Method {name: 'x'}) REMOVE n.k");
    }

    private static void assertMergeWriteFails(String query) {
        assertThrows(IllegalArgumentException.class, () -> CypherQueryValidator.assertMergeWrite(query));
    }
}
