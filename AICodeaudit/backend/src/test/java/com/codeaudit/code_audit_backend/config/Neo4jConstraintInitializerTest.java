package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

class Neo4jConstraintInitializerTest {

    @Test
    void legacyIdAuditSeparatesMissingProjectsAndExistingCanonicalTargets() {
        String cypher = Neo4jConstraintInitializer.buildLegacyMethodIdAuditCypher();

        assertTrue(cypher.contains("NOT legacy.id CONTAINS $separator"));
        assertTrue(cypher.contains("legacy.projectId IS NULL"));
        assertTrue(cypher.contains("canonical.id = toString(legacy.projectId) + $separator + logicalId"));
        assertTrue(cypher.contains("AS canMigrate"));
        assertTrue(cypher.contains("AS targetExists"));
    }

    @Test
    void legacyIdMigrationPlanOnlyIncludesRowsWithProjectId() {
        String cypher = Neo4jConstraintInitializer.buildLegacyMethodIdMigrationPlanCypher();

        assertTrue(cypher.contains("legacy.projectId IS NOT NULL"));
        assertTrue(cypher.contains("id(legacy) AS legacyNodeId"));
        assertTrue(cypher.contains("toString(legacy.projectId) + $separator + logicalId AS targetId"));
        assertTrue(cypher.contains("canonical IS NOT NULL AS targetExists"));
    }

    @Test
    void legacyIdMigrationRewiresEdgesBeforeDeletingLegacyNode() {
        String cypher = Neo4jConstraintInitializer.buildLegacyMethodIdMigrationCypher();

        assertTrue(cypher.contains("MERGE (canonical:Method {id: targetId})"));
        assertTrue(cypher.contains("MERGE (canonical)-[merged:CALLS]->(target)"));
        assertTrue(cypher.contains("MERGE (source)-[merged:CALLS]->(canonical)"));
        assertTrue(cypher.contains("MATCH (legacy)-[rel:CALLS]->(legacy)"));
        assertTrue(cypher.contains("MERGE (canonical)-[merged:CALLS]->(canonical)"));
        assertTrue(cypher.contains("DELETE legacy"));
        assertTrue(cypher.contains("RETURN count(*) AS migrated"));
    }
}
