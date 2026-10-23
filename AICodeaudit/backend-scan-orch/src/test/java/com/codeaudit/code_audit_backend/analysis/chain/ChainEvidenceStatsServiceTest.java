package com.codeaudit.code_audit_backend.analysis.chain;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;

import javax.sql.DataSource;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PR-6 观测面：ChainEvidenceStatsService 的 SQL 聚合口径（H2 内存库集成测试，
 * 建表语句与生产 MySQL 同列名——LIKE/COUNT/CHAR_LENGTH 双兼容）。
 */
class ChainEvidenceStatsServiceTest {

    private ChainEvidenceStatsService service;
    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void setUp() {
        DataSource dataSource = new EmbeddedDatabaseBuilder()
                .setType(EmbeddedDatabaseType.H2)
                .generateUniqueName(true)
                .addScript("classpath:chain/chain-stats-schema.sql")
                .build();
        jdbcTemplate = new JdbcTemplate(dataSource);
        service = new ChainEvidenceStatsService(jdbcTemplate);
    }

    @Test
    void 项目指标聚合_有链率entry分布体积分位() {
        // 3 个漏洞行：2 个 v2 信封（含 paths），1 个无 call_graph
        insertVulnerability(1L, 75L, "{\"schemaVersion\":\"worker-call-graph/v2\",\"paths\":[]}");
        insertVulnerability(2L, 75L, "{\"schemaVersion\":\"worker-call-graph/v2\",\"paths\":[]}");
        insertVulnerability(3L, 75L, null);
        // 链：1 条双节点（2 边 + HTTP_ROUTE + COMPLETE）、1 条同帧单节点（UNKNOWN + BOUNDED）
        insertChain(101L, 75L, "chain-a", "HTTP_ROUTE", "{\"status\":\"COMPLETE\"}");
        insertChainEdge(101L);
        insertChainEdge(101L);
        insertChain(102L, 75L, "chain-b", "UNKNOWN", "{\"status\":\"BOUNDED\",\"boundKind\":\"DEPTH\"}");
        // 其它项目的行不计入
        insertChain(201L, 76L, "chain-x", "HTTP_ROUTE", null);

        Map<String, Object> stats = service.projectStats(75L);

        assertEquals(75L, stats.get("projectId"));
        @SuppressWarnings("unchecked")
        Map<String, Object> vulnerabilities = (Map<String, Object>) stats.get("vulnerabilities");
        assertEquals(3L, vulnerabilities.get("total"));
        assertEquals(2L, vulnerabilities.get("withCallGraphV2"));
        assertEquals(2L, vulnerabilities.get("withAiPaths"));

        @SuppressWarnings("unchecked")
        Map<String, Object> chains = (Map<String, Object>) stats.get("chains");
        assertEquals(2L, chains.get("rows"));
        assertEquals(2L, chains.get("distinctChainIds"));
        assertEquals(2L, chains.get("edges"));
        assertEquals(1L, chains.get("singleFrame"));
        @SuppressWarnings("unchecked")
        Map<String, Long> entryTypes = (Map<String, Long>) chains.get("entryTypes");
        assertEquals(1L, entryTypes.get("HTTP_ROUTE").longValue());
        assertEquals(1L, entryTypes.get("UNKNOWN").longValue());
        @SuppressWarnings("unchecked")
        Map<String, Long> coverage = (Map<String, Long>) chains.get("coverage");
        assertEquals(1L, coverage.get("COMPLETE").longValue());
        assertEquals(1L, coverage.get("BOUNDED").longValue());

        @SuppressWarnings("unchecked")
        Map<String, Object> envelope = (Map<String, Object>) stats.get("envelopeChars");
        assertEquals(2, envelope.get("count"));
        assertTrue(((Number) envelope.get("max")).longValue() > 0);
        assertTrue(((Number) envelope.get("p95")).longValue() > 0);

        @SuppressWarnings("unchecked")
        Map<String, Object> runtime = (Map<String, Object>) stats.get("runtime");
        assertTrue(runtime.containsKey("adapterSkippedChains"));
    }

    @Test
    void 空项目返回零值不抛() {
        Map<String, Object> stats = service.projectStats(999L);
        @SuppressWarnings("unchecked")
        Map<String, Object> vulnerabilities = (Map<String, Object>) stats.get("vulnerabilities");
        assertEquals(0L, vulnerabilities.get("total"));
        @SuppressWarnings("unchecked")
        Map<String, Object> chains = (Map<String, Object>) stats.get("chains");
        assertEquals(0L, chains.get("rows"));
        @SuppressWarnings("unchecked")
        Map<String, Object> envelope = (Map<String, Object>) stats.get("envelopeChars");
        assertEquals(0, envelope.get("count"));
        assertEquals(0L, envelope.get("p95"));
    }

    @Test
    void 全局指标聚合跨项目() {
        insertVulnerability(1L, 75L, "{\"schemaVersion\":\"worker-call-graph/v2\"}");
        insertVulnerability(2L, 76L, null);
        insertChain(101L, 75L, "chain-a", "HTTP_ROUTE", null);
        insertChain(201L, 76L, "chain-b", "UNKNOWN", "{\"status\":\"COMPLETE\"}");

        Map<String, Object> stats = service.globalStats();
        @SuppressWarnings("unchecked")
        Map<String, Object> vulnerabilities = (Map<String, Object>) stats.get("vulnerabilities");
        assertEquals(2L, vulnerabilities.get("total"));
        assertEquals(1L, vulnerabilities.get("withCallGraphV2"));
        @SuppressWarnings("unchecked")
        Map<String, Object> chains = (Map<String, Object>) stats.get("chains");
        assertEquals(2L, chains.get("rows"));
    }

    private void insertVulnerability(Long id, Long projectId, String callGraph) {
        jdbcTemplate.update("INSERT INTO vulnerabilities (id, project_id, call_graph) VALUES (?, ?, ?)",
                id, projectId, callGraph);
    }

    private void insertChain(Long id, Long projectId, String chainId, String entryType, String coverageJson) {
        jdbcTemplate.update("INSERT INTO audit_chain (id, project_id, chain_id, entry_type, coverage_json) "
                        + "VALUES (?, ?, ?, ?, ?)",
                id, projectId, chainId, entryType, coverageJson);
    }

    private void insertChainEdge(Long chainEntityId) {
        List<Long> ids = jdbcTemplate.queryForList(
                "SELECT COALESCE(MAX(id), 0) + 1 FROM audit_chain_edge", Long.class);
        jdbcTemplate.update("INSERT INTO audit_chain_edge (id, chain_entity_id) VALUES (?, ?)",
                ids.get(0), chainEntityId);
    }
}
