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
}
