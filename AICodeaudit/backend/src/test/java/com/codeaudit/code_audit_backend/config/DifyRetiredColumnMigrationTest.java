package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Open-Q2 决议回归：本期只停写、不 DROP 列——
 * dify_calls 数据搬移到 llm_calls 但旧列保留；dify_api_key 只清值不清列；其余 Dify 遗留列不动。
 */
class DifyRetiredColumnMigrationTest {

    @Test
    void migratesCallCountDataButKeepsDifyCallsColumn() throws Exception {
        DataSource dataSource = dataSource("callcount");
        createLegacySchema(dataSource);
        insertLegacyRows(dataSource);

        DifyRetiredColumnMigration migration = new DifyRetiredColumnMigration(dataSource);
        migration.run(null);
        migration.run(null); // 幂等

        assertTrue(columnExists(dataSource, "ai_audit_logs", "llm_calls"), "应新增 llm_calls 列");
        assertTrue(columnExists(dataSource, "ai_audit_logs", "dify_calls"), "Open-Q2：dify_calls 旧列本期保留");
        assertEquals(7, readInt(dataSource, "SELECT llm_calls FROM ai_audit_logs WHERE id = 1"));
        assertEquals(3, readInt(dataSource, "SELECT llm_calls FROM vulnerability_audit_paths WHERE id = 1"));
    }

    @Test
    void clearsDifyApiKeyValueButKeepsColumnAndOtherLegacyColumns() throws Exception {
        DataSource dataSource = dataSource("projects");
        createLegacySchema(dataSource);
        insertLegacyRows(dataSource);

        new DifyRetiredColumnMigration(dataSource).run(null);

        assertTrue(columnExists(dataSource, "projects", "dify_api_key"), "Open-Q2：dify_api_key 列本期保留");
        assertEquals(0, readInt(dataSource, "SELECT COUNT(*) FROM projects WHERE dify_api_key IS NOT NULL"),
                "残留凭据值应被清空");
        assertTrue(columnExists(dataSource, "projects", "dify_dsl_app_id"), "其余 Dify 遗留列不动");
        assertTrue(columnExists(dataSource, "projects", "rag_dataset_id"), "其余 Dify 遗留列不动");
        assertFalse(readString(dataSource, "SELECT dify_dsl_app_id FROM projects WHERE id = 1").isEmpty(),
                "非敏感遗留列的值不清理");
    }

    @Test
    void skipsWhenColumnsAlreadyMigrated() throws Exception {
        DataSource dataSource = dataSource("clean");
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("CREATE TABLE ai_audit_logs (id BIGINT PRIMARY KEY, llm_calls INT NULL)");
        }

        new DifyRetiredColumnMigration(dataSource).run(null);

        assertTrue(columnExists(dataSource, "ai_audit_logs", "llm_calls"));
        assertFalse(columnExists(dataSource, "ai_audit_logs", "dify_calls"));
    }

    private DataSource dataSource(String suffix) {
        DriverManagerDataSource dataSource = new DriverManagerDataSource();
        dataSource.setDriverClassName("org.h2.Driver");
        dataSource.setUrl("jdbc:h2:mem:dify-retired-" + suffix
                + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        dataSource.setUsername("sa");
        dataSource.setPassword("");
        return dataSource;
    }

    private void createLegacySchema(DataSource dataSource) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("CREATE TABLE ai_audit_logs (id BIGINT PRIMARY KEY, dify_calls INT NULL)");
            statement.execute("CREATE TABLE vulnerability_audit_paths (id BIGINT PRIMARY KEY, dify_calls INT NULL)");
            statement.execute("CREATE TABLE projects (id BIGINT PRIMARY KEY, dify_api_key VARCHAR(255), "
                    + "dify_dsl_app_id VARCHAR(255), dify_doc_id VARCHAR(255), "
                    + "dify_kb_section_meta VARCHAR(255), rag_dataset_id VARCHAR(255))");
        }
    }

    private void insertLegacyRows(DataSource dataSource) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("INSERT INTO ai_audit_logs (id, dify_calls) VALUES (1, 7)");
            statement.execute("INSERT INTO vulnerability_audit_paths (id, dify_calls) VALUES (1, 3)");
            statement.execute("INSERT INTO projects (id, dify_api_key, dify_dsl_app_id) VALUES (1, 'app-secret', 'dsl-1')");
        }
    }

    private boolean columnExists(DataSource dataSource, String table, String column) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(
                     "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS "
                             + "WHERE TABLE_NAME = '" + table + "' AND COLUMN_NAME = '" + column + "'")) {
            resultSet.next();
            return resultSet.getInt(1) > 0;
        }
    }

    private int readInt(DataSource dataSource, String sql) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            resultSet.next();
            return resultSet.getInt(1);
        }
    }

    private String readString(DataSource dataSource, String sql) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            resultSet.next();
            return resultSet.getString(1);
        }
    }
}
