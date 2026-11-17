package com.codeaudit.code_audit_backend.analysis.cpp;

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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CPP 规则种子（H2 集成）：14 条 ruleCode 入 sast_rules（language='cpp'）、
 * 与 worker rules/rulepack.py 一一对应；幂等重跑不重复；存量行 severity/rule_type 漂移对齐。
 */
class CppSastRuleConfigMigrationTest {

    private JdbcDataSource dataSource;

    @BeforeEach
    void setUp() throws SQLException {
        dataSource = new JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:cppsastseed;MODE=MySQL;DB_CLOSE_DELAY=-1");
        try (Connection conn = dataSource.getConnection(); Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE TABLE sast_rules ("
                    + "id BIGINT AUTO_INCREMENT PRIMARY KEY, "
                    + "rule_name VARCHAR(100), rule_description VARCHAR(500), "
                    + "language VARCHAR(32), severity VARCHAR(16), rule_type VARCHAR(64), "
                    + "pattern VARCHAR(1024), source_code_pattern TEXT, "
                    + "rule_schema_version INT, enabled BOOLEAN, "
                    + "create_time TIMESTAMP, update_time TIMESTAMP)");
            // 存量漂移行：severity/rule_type 与种子目录不一致（运行后应对齐）
            insertRow(stmt, "cpp-command-injection", "cpp", "high", "TAINT");
            // 同名但非 cpp 语言的行：不被触碰
            stmt.execute("INSERT INTO sast_rules (rule_name, language, severity, rule_type, pattern, enabled) "
                    + "VALUES ('cpp-fake-shadow', 'java', 'high', 'TAINT', 'x', true)");
        }
    }

    @AfterEach
    void tearDown() throws SQLException {
        try (Connection conn = dataSource.getConnection(); Statement stmt = conn.createStatement()) {
            stmt.execute("DROP TABLE sast_rules");
        }
    }

    @Test
    void seedsFourteenCppRulesIdempotentlyAndAlignsDrift() throws SQLException {
        CppSastRuleConfigMigration migration = new CppSastRuleConfigMigration(dataSource);
        migration.run(new DefaultApplicationArguments());

        Map<String, String> types = ruleTypes("cpp");
        Map<String, String> severities = severities("cpp");
        assertEquals(CppSastRuleConfigMigration.CPP_RULES.size(), types.size(),
                "cpp 语言规则数应与种子目录一致（实测: " + types + "）");
        // 与 worker rules/rulepack.py 一一对应（抽查关键规则的类型码/严重度）
        assertEquals("COMMAND_INJECTION", types.get("cpp-command-injection"));
        assertEquals("critical", severities.get("cpp-command-injection"));
        assertEquals("FORMAT_STRING", types.get("cpp-format-string"));
        assertEquals("BUFFER_OVERFLOW", types.get("cpp-buffer-overflow"));
        assertEquals("SQL_INJECTION", types.get("cpp-sql-injection"));
        assertEquals("USE_AFTER_FREE", types.get("cpp-use-after-free"));
        assertEquals("HARDCODED_CREDENTIAL", types.get("cpp-hardcoded-secret"));
        assertEquals("WEAK_CRYPTO", types.get("cpp-weak-crypto"));
        // 存量漂移行已对齐（high/TAINT → critical/COMMAND_INJECTION）
        assertEquals("critical", severities.get("cpp-command-injection"));
        // 非 cpp 行不受影响
        assertEquals("TAINT", ruleTypeOf("cpp-fake-shadow", "java"));

        // 第二次运行：幂等
        migration.run(new DefaultApplicationArguments());
        assertEquals(types, ruleTypes("cpp"), "种子必须幂等");
        assertEquals(CppSastRuleConfigMigration.CPP_RULES.size(), countCppRows(),
                "不得重复插入");
        assertTrue(ruleEnabled("cpp-command-injection"), "种子规则默认启用");
    }

    private void insertRow(Statement stmt, String ruleName, String language, String severity,
                           String ruleType) throws SQLException {
        stmt.execute("INSERT INTO sast_rules (rule_name, rule_description, language, severity, rule_type, "
                + "pattern, source_code_pattern, rule_schema_version, enabled, create_time, update_time) "
                + "VALUES ('" + ruleName + "', 'legacy', '" + language + "', '" + severity + "', '"
                + ruleType + "', 'sink', 'sink', 2, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)");
    }

    private Map<String, String> ruleTypes(String language) throws SQLException {
        return columnByLanguage(language, "rule_type");
    }

    private Map<String, String> severities(String language) throws SQLException {
        return columnByLanguage(language, "severity");
    }

    private Map<String, String> columnByLanguage(String language, String column) throws SQLException {
        Map<String, String> result = new HashMap<String, String>();
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT rule_name, " + column + " FROM sast_rules WHERE language = '" + language + "'")) {
            while (rs.next()) {
                result.put(rs.getString(1), rs.getString(2));
            }
        }
        return result;
    }

    private String ruleTypeOf(String ruleName, String language) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT rule_type FROM sast_rules WHERE rule_name = '" + ruleName
                             + "' AND language = '" + language + "'")) {
            rs.next();
            return rs.getString(1);
        }
    }

    private int countCppRows() throws SQLException {
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT count(*) FROM sast_rules WHERE language = 'cpp'")) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private boolean ruleEnabled(String ruleName) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT enabled FROM sast_rules WHERE rule_name = '" + ruleName + "'")) {
            rs.next();
            return rs.getBoolean(1);
        }
    }
}
