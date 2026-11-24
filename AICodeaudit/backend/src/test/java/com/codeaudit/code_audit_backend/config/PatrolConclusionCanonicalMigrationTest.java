package com.codeaudit.code_audit_backend.config;

import org.h2.Driver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SimpleDriverDataSource;

import java.sql.Connection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 巡检结论存量修复（TODO-226 / W0-2 接缝⑥）：启动时把巡检轨道写入的非规范结论归位为
 * 白名单规范值。读侧归一只认 ≤24 字的「存在漏洞！」前缀——深审曾把根因/触发/PoC 拼进
 * 结论列（400–500 字），全库 286 行 / 21 个项目被读成「需要人工复核」。
 *
 * <p>修复必须无损（长文本并入 description）、幂等（重启不重复处理）且只碰巡检轨道的
 * 三种已知串——按串识别而非按 discovery_source：巡检行经跨流归并会被改标 HYBRID，
 * 结论与指纹仍是巡检写的。</p>
 */
class PatrolConclusionCanonicalMigrationTest {

    private static final String CANONICAL = "存在漏洞！";
    private static final String FIRST_STAGE = "存在漏洞（入口巡检 Agent 确认）";
    private static final String SCOPE = "存在漏洞（scope 审计 Agent 确认）";
    private static final String DEEP_PREFIX = "存在漏洞（深审确认：未授权可绕过）——";
    private static final String DEEP_DETAIL =
            "根因第一行；触发: orderNo(path)=任意值；PoC: POST /api/orders/1/cancel";

    private JdbcTemplate jdbc;
    private PatrolConclusionCanonicalMigration migration;

    @BeforeEach
    void setUp() {
        SimpleDriverDataSource dataSource = new SimpleDriverDataSource(new Driver(),
                "jdbc:h2:mem:patrol-conclusion-" + System.nanoTime() + ";MODE=MySQL;DB_CLOSE_DELAY=-1", "sa", "");
        jdbc = new JdbcTemplate(dataSource);
        jdbc.execute("CREATE TABLE vulnerabilities ("
                + "id BIGINT AUTO_INCREMENT PRIMARY KEY,"
                + "project_id BIGINT NOT NULL,"
                + "audit_task_id BIGINT,"
                + "description CLOB NOT NULL,"
                + "ai_audit_conclusion CLOB,"
                + "discovery_source VARCHAR(64))");
        migration = new PatrolConclusionCanonicalMigration(dataSource);
    }

    @Test
    void 深审长结论_细节并入描述后置规范值() throws Exception {
        long id = insert("LLM", "一审论证：入口无属主校验", DEEP_PREFIX + DEEP_DETAIL);

        assertEquals(1, repair());

        assertEquals(CANONICAL, conclusion(id));
        assertEquals("一审论证：入口无属主校验\n\n【深审确认】" + DEEP_DETAIL, description(id),
                "结论列的长文本必须无损并入 description");
    }

    @Test
    void 一审与范围审计确认串_只置规范值不动描述() throws Exception {
        long firstStage = insert("LLM", "一审风险论证", FIRST_STAGE);
        long scope = insert("LLM", "范围审计论证", SCOPE);

        assertEquals(2, repair());

        assertEquals(CANONICAL, conclusion(firstStage));
        assertEquals("一审风险论证", description(firstStage));
        assertEquals(CANONICAL, conclusion(scope));
        assertEquals("范围审计论证", description(scope));
    }

    @Test
    void 描述已含深审细节的行_只置规范值不重复并入() throws Exception {
        long id = insert("LLM", "根因全文\n触发参数: orderNo(path)=任意值\nPoC: POST /api/orders/1/cancel",
                DEEP_PREFIX + DEEP_DETAIL);

        assertEquals(1, repair());

        assertEquals(CANONICAL, conclusion(id));
        assertEquals("根因全文\n触发参数: orderNo(path)=任意值\nPoC: POST /api/orders/1/cancel", description(id));
    }

    @Test
    void 重复执行幂等_第二次无行可修且描述不变() throws Exception {
        long id = insert("LLM", "一审论证：入口无属主校验", DEEP_PREFIX + DEEP_DETAIL);
        repair();
        String descriptionAfterFirstRun = description(id);

        assertEquals(0, repair());

        assertEquals(CANONICAL, conclusion(id));
        assertEquals(descriptionAfterFirstRun, description(id), "重启不得把深审段落再追加一遍");
    }

    @Test
    void 规范值_空值与未知串_一律不动() throws Exception {
        long vulnerable = insert("LLM", "a", CANONICAL);
        long notVulnerable = insert("LLM", "b", "不是漏洞！");
        long review = insert("LLM", "c", "需要人工复核");
        long blank = insert("LLM", "d", null);
        long unknownPhrase = insert("LLM", "e", "存在漏洞（别的自定义串）");

        assertEquals(0, repair());

        assertEquals(CANONICAL, conclusion(vulnerable));
        assertEquals("不是漏洞！", conclusion(notVulnerable));
        assertEquals("需要人工复核", conclusion(review));
        assertNull(conclusion(blank));
        assertEquals("存在漏洞（别的自定义串）", conclusion(unknownPhrase));
    }

    @Test
    void 跨流归并改标来源的巡检行_同样归位() throws Exception {
        long merged = insert("HYBRID", "一审论证：入口无属主校验", DEEP_PREFIX + DEEP_DETAIL);
        long noSource = insert(null, "一审风险论证", FIRST_STAGE);

        assertEquals(2, repair());

        assertEquals(CANONICAL, conclusion(merged), "归并只改来源标签，结论仍是巡检写的——按串识别而非按来源");
        assertEquals("一审论证：入口无属主校验\n\n【深审确认】" + DEEP_DETAIL, description(merged));
        assertEquals(CANONICAL, conclusion(noSource));
        assertEquals("一审风险论证", description(noSource));
    }

    @Test
    void 描述放不下的深审行_保持原样不丢细节() throws Exception {
        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < 21000; i++) {
            huge.append('论');
        }
        long id = insert("LLM", huge.toString(), DEEP_PREFIX + DEEP_DETAIL);

        assertEquals(0, repair());

        assertEquals(DEEP_PREFIX + DEEP_DETAIL, conclusion(id), "并入失败时宁可不修，也不丢结论列里的细节");
        assertEquals(huge.toString(), description(id));
    }

    private int repair() throws Exception {
        try (Connection connection = jdbc.getDataSource().getConnection()) {
            return migration.repair(connection);
        }
    }

    private long insert(String discoverySource, String description, String conclusion) {
        jdbc.update("INSERT INTO vulnerabilities (project_id, description, ai_audit_conclusion, discovery_source) "
                + "VALUES (226, ?, ?, ?)", description, conclusion, discoverySource);
        return jdbc.queryForObject("SELECT MAX(id) FROM vulnerabilities", Long.class);
    }

    private String conclusion(long id) {
        return jdbc.queryForObject("SELECT ai_audit_conclusion FROM vulnerabilities WHERE id = ?",
                String.class, id);
    }

    private String description(long id) {
        return jdbc.queryForObject("SELECT description FROM vulnerabilities WHERE id = ?", String.class, id);
    }
}
