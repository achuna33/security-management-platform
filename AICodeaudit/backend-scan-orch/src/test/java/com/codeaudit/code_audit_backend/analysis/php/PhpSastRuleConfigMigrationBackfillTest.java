package com.codeaudit.code_audit_backend.analysis.php;

import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * PHP 规则台账 rule_type 漏洞类型码回填（H2 集成）：
 * 早期种子写入的 TAINT/PATTERN 需幂等回填为漏洞类型码，
 * 已是类型码的行不重复触碰，非 PHP 行不受影响。
 */
class PhpSastRuleConfigMigrationBackfillTest {

    private JdbcDataSource dataSource;

    @BeforeEach
    void setUp() throws SQLException {
        dataSource = new JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:phpsastbackfill;MODE=MySQL;DB_CLOSE_DELAY=-1");
        try (Connection conn = dataSource.getConnection(); Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE TABLE sast_rules ("
                    + "id BIGINT AUTO_INCREMENT PRIMARY KEY, "
                    + "rule_name VARCHAR(100), rule_description VARCHAR(500), "
                    + "language VARCHAR(32), severity VARCHAR(16), rule_type VARCHAR(64), "
                    + "pattern VARCHAR(1024), source_code_pattern TEXT, "
                    + "rule_schema_version INT, enabled BOOLEAN, "
                    + "create_time TIMESTAMP, update_time TIMESTAMP)");
            // 存量遗留行：rule_type 还是引擎种类
            insertLegacyRow(stmt, "php-sql-injection-raw-query", "high", "TAINT");
            insertLegacyRow(stmt, "php-weak-crypto", "medium", "PATTERN");
            // 已回填过的行：值保持不变，且第二次运行不应再触碰
            insertLegacyRow(stmt, "php-xxe", "high", "XXE");
            // 历史 PHP 细粒度别名：应对齐到 Java 基准类型码
            insertLegacyRow(stmt, "php-unserialize-tainted", "critical", "DESERIALIZATION");
            insertLegacyRow(stmt, "php-path-traversal-read", "high", "PATH_TRAVERSAL_READ");
            insertLegacyRow(stmt, "php-path-traversal-write", "high", "PATH_TRAVERSAL_WRITE");
            // 同名但非 PHP 语言的行：不受回填影响
            stmt.execute("INSERT INTO sast_rules (rule_name, language, severity, rule_type, pattern, enabled) "
                    + "VALUES ('php-ssrf', 'java', 'high', 'TAINT', 'x', true)");
            // 种子外的新增行：不回填（无契约映射时不覆盖）
            insertLegacyRow(stmt, "php-future-custom", "high", "TAINT");
        }
    }

    @AfterEach
    void tearDown() throws SQLException {
        try (Connection conn = dataSource.getConnection(); Statement stmt = conn.createStatement()) {
            stmt.execute("DROP TABLE sast_rules");
        }
    }

    @Test
    void backfillsLegacyKindToVulnTypeAndIsIdempotent() throws SQLException {
        PhpSastRuleConfigMigration migration = new PhpSastRuleConfigMigration(dataSource);

        migration.run(new DefaultApplicationArguments());
        Map<String, String> afterFirst = ruleTypes();
        assertEquals("SQL_INJECTION", afterFirst.get("php-sql-injection-raw-query"), "TAINT 应回填为漏洞类型码");
        assertEquals("INSECURE_ENCRYPTION", afterFirst.get("php-weak-crypto"), "PATTERN 应回填为漏洞类型码");
        assertEquals("XXE", afterFirst.get("php-xxe"), "已回填的行不应被改动");
        assertEquals("UNSAFE_DESERIALIZATION", afterFirst.get("php-unserialize-tainted"),
                "历史 DESERIALIZATION 应对齐 Java 基准");
        assertEquals("PATH_TRAVERSAL", afterFirst.get("php-path-traversal-read"),
                "历史 PATH_TRAVERSAL_READ 应对齐 Java 基准");
        assertEquals("ARBITRARY_FILE_WRITE", afterFirst.get("php-path-traversal-write"),
                "历史 PATH_TRAVERSAL_WRITE 应对齐 Java 基准");
        assertEquals("TAINT", afterFirst.get("php-future-custom"), "种子外的行不应被触碰");
        assertEquals("TAINT", ruleTypeByLanguage("php-ssrf", "java"), "非 PHP 行不应被触碰");
        // 缺失的种子行按漏洞类型码直接插入
        assertEquals("SSRF", afterFirst.get("php-ssrf"), "缺失种子行应按类型码入库");

        // 第二次运行：幂等，值不再变化
        migration.run(new DefaultApplicationArguments());
        Map<String, String> afterSecond = ruleTypes();
        assertEquals(afterFirst, afterSecond, "回填必须幂等");
    }

    private void insertLegacyRow(Statement stmt, String ruleName, String severity, String ruleType) throws SQLException {
        stmt.execute("INSERT INTO sast_rules (rule_name, rule_description, language, severity, rule_type, pattern, "
                + "source_code_pattern, rule_schema_version, enabled, create_time, update_time) "
                + "VALUES ('" + ruleName + "', 'legacy', 'php', '" + severity + "', '" + ruleType + "', 'sink', "
                + "'sink', 2, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)");
    }

    private Map<String, String> ruleTypes() throws SQLException {
        Map<String, String> result = new HashMap<String, String>();
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT rule_name, rule_type FROM sast_rules WHERE language = 'php'")) {
            while (rs.next()) {
                result.put(rs.getString(1), rs.getString(2));
            }
        }
        return result;
    }

    private String ruleTypeByLanguage(String ruleName, String language) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT rule_type FROM sast_rules WHERE rule_name = '" + ruleName
                             + "' AND language = '" + language + "'")) {
            rs.next();
            return rs.getString(1);
        }
    }
}
