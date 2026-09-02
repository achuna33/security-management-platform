package com.codeaudit.code_audit_backend.service;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Neo4jGraphHealthServiceTest {

    @Test
    void statusIsErrorForCrossProjectEdgesOrDuplicateIds() {
        assertEquals("error", Neo4jGraphHealthService.resolveIntegrityStatus(
                true, 10L, 1L, 0L, 0L, 0L, 0L));
        assertEquals("error", Neo4jGraphHealthService.resolveIntegrityStatus(
                true, 10L, 0L, 1L, 0L, 0L, 0L));
    }

    @Test
    void statusIsWarningForLegacyOrEmptyProjectGraph() {
        assertEquals("warning", Neo4jGraphHealthService.resolveIntegrityStatus(
                true, 10L, 0L, 0L, 1L, 0L, 0L));
        assertEquals("warning", Neo4jGraphHealthService.resolveIntegrityStatus(
                true, 0L, 0L, 0L, 0L, 0L, 0L));
        assertEquals("warning", Neo4jGraphHealthService.resolveIntegrityStatus(
                true, 10L, 0L, 0L, 0L, 1L, 0L));
    }

    @Test
    void statusIsOkForConsistentGraph() {
        assertEquals("ok", Neo4jGraphHealthService.resolveIntegrityStatus(
                true, 10L, 0L, 0L, 0L, 0L, 2L));
    }

    @Test
    void warningsDescribeActionableIntegrityProblems() {
        List<String> warnings = Neo4jGraphHealthService.buildWarnings(
                true, 0L, 2L, 1L, 3L, 4L, 0L);

        assertEquals(5, warnings.size());
        assertTrue(warnings.get(0).contains("重复 Method.id"));
        assertTrue(warnings.get(1).contains("跨项目"));
        assertTrue(warnings.get(2).contains("旧版 logical ID"));
        assertTrue(warnings.get(3).contains("缺失 projectId"));
        assertTrue(warnings.get(4).contains("没有 Method 节点"));
    }

    @Test
    void projectScopedCypherKeepsProjectBoundary() {
        assertTrue(Neo4jGraphHealthService.relationshipCountCypher(true)
                .contains("a.projectId = $projectId AND b.projectId = $projectId"));
        assertTrue(Neo4jGraphHealthService.crossProjectRelationshipCountCypher(true)
                .contains("(a.projectId = $projectId OR b.projectId = $projectId)"));
        assertTrue(Neo4jGraphHealthService.crossProjectRelationshipCountCypher(true)
                .contains("coalesce(r.pendingGraphBuildNew, false) = false"));
        assertTrue(Neo4jGraphHealthService.duplicateMethodIdGroupCountCypher(true)
                .contains("coalesce(m.pendingGraphBuildNew, false) = false"));
        assertTrue(Neo4jGraphHealthService.legacyMethodIdCountCypher(true)
                .contains("m.projectId = $projectId"));
        assertTrue(Neo4jGraphHealthService.missingProjectIdMethodCountCypher()
                .contains("coalesce(m.pendingGraphBuildNew, false) = false"));
    }
}
