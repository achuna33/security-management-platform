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
 * P2（TODO-155）物理删除回归：先搬移 dify_calls / 清空 dify_api_key，再 DROP 8 个遗留列与孤儿表；
 * 幂等可重跑；ai.dify.legacy-schema-drop=false 时只搬移/清值、保留库结构（回滚口）。
 */
class DifyRetiredColumnMigrationTest {

    @Test
    void dropsAllRetiredColumnsAndOrphanTableWhileKeepingData() throws Exception {
        DataSource dataSource = dataSource("drop");
        createLegacySchema(dataSource);
        insertLegacyRows(dataSource);

        DifyRetiredColumnMigration migration = new DifyRetiredColumnMigration(dataSource);
        migration.run(null);
        migration.run(null); // 幂等：第二次全部 skipped，不抛错
        migration.run(null);

        // 数据先搬移后删列：llm_calls 保留且值正确
        assertTrue(columnExists(dataSource, "ai_audit_logs", "llm_calls"), "应保留 llm_calls 列");
        assertTrue(columnExists(dataSource, "vulnerability_audit_paths", "llm_calls"), "应保留 llm_calls 列");
        assertEquals(7, readInt(dataSource, "SELECT llm_calls FROM ai_audit_logs WHERE id = 1"));
        assertEquals(3, readInt(dataSource, "SELECT llm_calls FROM vulnerability_audit_paths WHERE id = 1"));

        // 8 个遗留列全部物理删除
        assertFalse(columnExists(dataSource, "ai_audit_logs", "dify_calls"));
        assertFalse(columnExists(dataSource, "vulnerability_audit_paths", "dify_calls"));
        for (String column : new String[]{"dify_api_key", "dify_dsl_app_id", "dify_doc_id",
                "dify_kb_section_meta", "rag_dataset_id"}) {
            assertFalse(columnExists(dataSource, "projects", column), "projects." + column + " 应已删除");
        }
        assertFalse(columnExists(dataSource, "skill_engine_config", "skill_gray_project_ids_csv"),
                "skill_engine_config.skill_gray_project_ids_csv 应已删除");

        // 孤儿表物理删除
        assertFalse(tableExists(dataSource, "ai_model_config_sync_state"), "孤儿表应已删除");
    }

    @Test
    void switchOffMigratesAndClearsButKeepsLegacySchema() throws Exception {
        DataSource dataSource = dataSource("keep");
        createLegacySchema(dataSource);
        insertLegacyRows(dataSource);

        DifyRetiredColumnMigration migration = new DifyRetiredColumnMigration(dataSource);
        migration.legacySchemaDrop = false;
        migration.run(null);
        migration.run(null); // 幂等

        // 数据动作照常执行
        assertEquals(7, readInt(dataSource, "SELECT llm_calls FROM ai_audit_logs WHERE id = 1"));
        assertEquals(3, readInt(dataSource, "SELECT llm_calls FROM vulnerability_audit_paths WHERE id = 1"));
        assertEquals(0, readInt(dataSource, "SELECT COUNT(*) FROM projects WHERE dify_api_key IS NOT NULL"),
                "残留凭据值应被清空");

        // 库结构保留（回滚口）
        assertTrue(columnExists(dataSource, "ai_audit_logs", "dify_calls"), "开关 false 不得 DROP 列");
        assertTrue(columnExists(dataSource, "vulnerability_audit_paths", "dify_calls"), "开关 false 不得 DROP 列");
        for (String column : new String[]{"dify_api_key", "dify_dsl_app_id", "dify_doc_id",
                "dify_kb_section_meta", "rag_dataset_id"}) {
            assertTrue(columnExists(dataSource, "projects", column), "开关 false 不得 DROP projects." + column);
        }
        assertTrue(columnExists(dataSource, "skill_engine_config", "skill_gray_project_ids_csv"));
        assertTrue(tableExists(dataSource, "ai_model_config_sync_state"), "开关 false 不得 DROP 孤儿表");
    }

    @Test
    void alreadyRetiredDatabaseIsIdempotentAndNoop() throws Exception {
        DataSource dataSource = dataSource("clean");
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("CREATE TABLE ai_audit_logs (id BIGINT PRIMARY KEY, llm_calls INT NULL)");
            statement.execute("INSERT INTO ai_audit_logs (id, llm_calls) VALUES (1, 5)");
        }

        DifyRetiredColumnMigration migration = new DifyRetiredColumnMigration(dataSource);
        migration.run(null);
        migration.run(null);

        assertTrue(columnExists(dataSource, "ai_audit_logs", "llm_calls"));
        assertFalse(columnExists(dataSource, "ai_audit_logs", "dify_calls"));
        assertEquals(5, readInt(dataSource, "SELECT llm_calls FROM ai_audit_logs WHERE id = 1"));
    }

    @Test
    void mixedStateBackfillsNullLlmCallsBeforeDroppingLegacyColumn() throws Exception {
        DataSource dataSource = dataSource("mixed");
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("CREATE TABLE ai_audit_logs (id BIGINT PRIMARY KEY, "
                    + "dify_calls INT NULL, llm_calls INT NULL)");
            statement.execute("INSERT INTO ai_audit_logs (id, dify_calls, llm_calls) VALUES (1, 9, NULL)");
            statement.execute("INSERT INTO ai_audit_logs (id, dify_calls, llm_calls) VALUES (2, 4, 2)");
        }

        new DifyRetiredColumnMigration(dataSource).run(null);

        assertFalse(columnExists(dataSource, "ai_audit_logs", "dify_calls"));
        assertEquals(9, readInt(dataSource, "SELECT llm_calls FROM ai_audit_logs WHERE id = 1"));
        assertEquals(2, readInt(dataSource, "SELECT llm_calls FROM ai_audit_logs WHERE id = 2"),
                "既有非空 llm_calls 不被旧值覆盖");
    }

    private DataSource dataSource(String suffix) {
        DriverManagerDataSource dataSource = new DriverManagerDataSource();
        dataSource.setDriverClassName("org.h2.Driver");
        dataSource.setUrl("jdbc:h2:mem:dify-retired-drop-" + suffix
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
            statement.execute("CREATE TABLE skill_engine_config (id BIGINT PRIMARY KEY, "
                    + "skill_mode VARCHAR(16), skill_gray_project_ids_csv VARCHAR(1024))");
            statement.execute("CREATE TABLE ai_model_config_sync_state (id BIGINT PRIMARY KEY, "
                    + "status VARCHAR(32))");
        }
    }

    private void insertLegacyRows(DataSource dataSource) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("INSERT INTO ai_audit_logs (id, dify_calls) VALUES (1, 7)");
            statement.execute("INSERT INTO vulnerability_audit_paths (id, dify_calls) VALUES (1, 3)");
            statement.execute("INSERT INTO projects (id, dify_api_key, dify_dsl_app_id, dify_doc_id, "
                    + "dify_kb_section_meta, rag_dataset_id) "
                    + "VALUES (1, 'app-secret', 'dsl-1', 'doc-1', 'meta-1', 'dataset-1')");
            statement.execute("INSERT INTO skill_engine_config (id, skill_mode, skill_gray_project_ids_csv) "
                    + "VALUES (1, 'SKILL', '3,7')");
            statement.execute("INSERT INTO ai_model_config_sync_state (id, status) VALUES (1, 'SYNCED')");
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

    private boolean tableExists(DataSource dataSource, String table) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(
                     "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = '" + table + "'")) {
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
}
