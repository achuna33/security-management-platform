package com.codeaudit.code_audit_backend.scan.incremental;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IncrementalImpactServiceTest {

    @Test
    void impactCypherUsesCallerDepthForIncomingCallersAndCalleeDepthForOutgoingCallees() {
        String cypher = IncrementalImpactService.buildImpactCypher(3, 2);

        assertTrue(cypher.contains("seed.className = className"));
        assertTrue(cypher.contains("seed.className STARTS WITH (className + '$')"),
                "outer-class changes should seed inner and anonymous classes");
        assertTrue(cypher.contains("(m)-[:CALLS*1..3]->(s)"),
                "caller depth should expand methods that call into changed seeds");
        assertTrue(cypher.contains("(s)-[:CALLS*1..2]->(m)"),
                "callee depth should expand methods called by changed seeds");
        assertTrue(cypher.contains("coalesce(seed.pendingGraphBuildNew, false) = false"));
        assertTrue(cypher.contains("coalesce(m.pendingGraphBuildNew, false) = false"));
        assertTrue(cypher.contains("all(pathNode IN nodes(path) WHERE pathNode.projectId = $projectId"));
        assertTrue(cypher.contains("coalesce(pathNode.pendingGraphBuildNew, false) = false"));
        assertTrue(cypher.contains("all(rel IN relationships(path) "
                + "WHERE coalesce(rel.pendingGraphBuildNew, false) = false)"));
    }

    @Test
    void impactCypherOmitsZeroDepthExpansions() {
        String cypher = IncrementalImpactService.buildImpactCypher(0, 0);

        assertTrue(cypher.contains("m IN seeds"));
        assertFalse(cypher.contains("CALLS*1..0"));
    }
}
