package com.codeaudit.code_audit_backend.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * M-G2 PhpGraphQueryService 单元测试（TODO-038）。
 * 验证参数绑定正确性、maxHops 帽、direction 子句、polymorphic 过滤。
 */
class PhpGraphQueryServiceTest {

    /** 捕获最后一次参数化调用的 stub。 */
    private static class CapturingNeo4jService implements Neo4jService {
        String lastCypher;
        Map<String, Object> lastParams;

        @Override
        public List<Map<String, Object>> executeQuery(String cypherQuery) {
            lastCypher = cypherQuery;
            lastParams = null;
            return Collections.emptyList();
        }

        @Override
        public List<Map<String, Object>> executeQuery(String cypherQuery, Map<String, Object> parameters) {
            lastCypher = cypherQuery;
            lastParams = parameters;
            return Collections.emptyList();
        }
    }

    private CapturingNeo4jService stub;
    private PhpGraphQueryService service;

    @BeforeEach
    void setUp() {
        stub = new CapturingNeo4jService();
        service = new PhpGraphQueryService(stub);
    }

    // ---------------------------------------------------------------- entry-chains

    @Test
    void entryChains_bindsProjectIdAndLogicalId() {
        service.queryEntryChains(42L, "php:app/Foo.php#Bar::baz", 3, true);
        assertNotNull(stub.lastParams);
        assertEquals(42L, stub.lastParams.get("projectId"));
        assertEquals("php:app/Foo.php#Bar::baz", stub.lastParams.get("logicalId"));
        assertEquals(Boolean.TRUE, stub.lastParams.get("includePolymorphic"));
    }

    @Test
    void entryChains_capsMaxHopsAtEight() {
        service.queryEntryChains(1L, "php:x.php#f", 99, false);
        assertTrue(stub.lastCypher.contains("[:CALLS*1.." + PhpGraphQueryService.MAX_HOPS_LIMIT + "]")
                || stub.lastCypher.contains("*1.." + PhpGraphQueryService.MAX_HOPS_LIMIT),
                "maxHops must be capped at " + PhpGraphQueryService.MAX_HOPS_LIMIT);
    }

    @Test
    void entryChains_polymorphicFalsePassedThrough() {
        service.queryEntryChains(1L, "php:x.php#f", 4, false);
        assertEquals(Boolean.FALSE, stub.lastParams.get("includePolymorphic"));
    }

    // ---------------------------------------------------------------- paths

    @Test
    void paths_bindsFromAndTo() {
        service.queryPaths(7L, "php:a.php#A::go", "php:b.php#B::sink", 5, true);
        assertEquals(7L, stub.lastParams.get("projectId"));
        assertEquals("php:a.php#A::go", stub.lastParams.get("fromLogicalId"));
        assertEquals("php:b.php#B::sink", stub.lastParams.get("toLogicalId"));
    }

    @Test
    void paths_usesAllShortestPaths() {
        service.queryPaths(1L, "php:a.php#f", "php:b.php#g", 4, true);
        assertTrue(stub.lastCypher.contains("allShortestPaths"),
                "paths query must use allShortestPaths");
    }

    @Test
    void paths_capsHopsAndPassesPolymorphic() {
        service.queryPaths(1L, "php:a.php#f", "php:b.php#g", 20, false);
        String cypher = stub.lastCypher;
        assertTrue(cypher.contains(".." + PhpGraphQueryService.MAX_HOPS_LIMIT),
                "hops must be capped");
        assertEquals(Boolean.FALSE, stub.lastParams.get("includePolymorphic"));
    }

    // ---------------------------------------------------------------- neighborhood

    @Test
    void neighborhood_bothDirection_usesBidirectionalPattern() {
        service.queryNeighborhood(3L, "php:c.php#C::handle", 2, "both", true);
        String cypher = stub.lastCypher;
        // bidirectional: neither "->" nor "<-" exclusively — pattern is (m)-[...]-(...) with no arrow
        assertTrue(cypher.contains("(m)-") && !cypher.contains("(m)<-"),
                "both direction should produce undirected pattern");
    }

    @Test
    void neighborhood_outDirection_usesOutgoingArrow() {
        service.queryNeighborhood(3L, "php:c.php#C::handle", 2, "out", true);
        assertTrue(stub.lastCypher.contains("(m)-") && stub.lastCypher.contains("->(neighbor"),
                "out direction should produce outgoing arrow");
    }

    @Test
    void neighborhood_inDirection_usesIncomingArrow() {
        service.queryNeighborhood(3L, "php:c.php#C::handle", 2, "in", true);
        assertTrue(stub.lastCypher.contains("(m)<-"),
                "in direction should produce incoming arrow");
    }

    @Test
    void neighborhood_unknownDirectionFallsToBoth() {
        service.queryNeighborhood(3L, "php:c.php#C::handle", 2, "sideways", true);
        String cypher = stub.lastCypher;
        assertTrue(cypher.contains("(m)-") && !cypher.contains("(m)<-"),
                "unknown direction should fall back to both");
    }

    @Test
    void neighborhood_returnsVendorAndSyntheticMarkersForLanguageNeutralFiltering() {
        service.queryNeighborhood(3L, "go:demo/internal/db.query func(string)", 1, "in", true);
        String cypher = stub.lastCypher;
        // Go / Python 的路由合成节点与 vendor 符号带标记返回，调用方侧据此剔除；逻辑 ID 缺失时回落存储 id
        assertTrue(cypher.contains("coalesce(neighbor.vendor, false) AS vendor"));
        assertTrue(cypher.contains("coalesce(neighbor.synthetic, false) AS synthetic"));
        assertTrue(cypher.contains("coalesce(neighbor.logicalId, neighbor.id) AS logicalId"));
    }

    @Test
    void neighborhood_capsHopsAtLimit() {
        service.queryNeighborhood(1L, "php:x.php#f", 50, "both", true);
        assertTrue(stub.lastCypher.contains(".." + PhpGraphQueryService.MAX_HOPS_LIMIT),
                "hops must be capped at " + PhpGraphQueryService.MAX_HOPS_LIMIT);
    }

    @Test
    void neighborhood_bindsProjectIdAndLogicalId() {
        service.queryNeighborhood(99L, "php:d.php#D::run", 1, "out", false);
        assertEquals(99L, stub.lastParams.get("projectId"));
        assertEquals("php:d.php#D::run", stub.lastParams.get("logicalId"));
        assertEquals(Boolean.FALSE, stub.lastParams.get("includePolymorphic"));
    }

    // ---------------------------------------------------------------- hops boundary

    @Test
    void hopsFloorIsOne() {
        service.queryNeighborhood(1L, "php:x.php#f", 0, "both", true);
        assertTrue(stub.lastCypher.contains("*1.."),
                "hops floor should be 1, not 0");
    }

    @Test
    void semanticNeighborhoodUsesWhitelistedPhpClassLabel() {
        service.querySemanticNeighborhood(5L, "php:app/Models/User.php#User", "PhpClass");
        assertTrue(stub.lastCypher.contains("MATCH (root:PhpClass)"),
                "semantic node type must select the PHP class label");
        assertEquals(5L, stub.lastParams.get("projectId"));
        assertEquals("php:app/Models/User.php#User", stub.lastParams.get("logicalId"));
    }

    @Test
    void semanticNeighborhoodUnknownNodeTypeFallsBackToMethod() {
        service.querySemanticNeighborhood(5L, "php:x.php#f", "NotARealLabel");
        assertTrue(stub.lastCypher.contains("MATCH (root:Method)"),
                "unknown labels must fall back to Method");
    }

    @Test
    void graphStatsBindsProjectAndCapsHotspotLimit() {
        Map<String, Object> stats = service.queryGraphStats(23L, 999);
        assertNotNull(stats);
        assertEquals(23L, stub.lastParams.get("projectId"));
        assertTrue(stub.lastCypher.contains("LIMIT " + PhpGraphQueryService.MAX_HOTSPOT_LIMIT),
                "hotspot limit must be capped");
        assertEquals(PhpGraphQueryService.MAX_HOTSPOT_LIMIT, stats.get("hotspotLimit"));
    }
}
