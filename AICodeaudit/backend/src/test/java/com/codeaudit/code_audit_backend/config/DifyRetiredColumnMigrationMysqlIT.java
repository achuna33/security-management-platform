package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.AbstractDataSource;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 真机 MySQL 迁移集成测试（P4/TODO-157）：默认跳过，仅在提供外部 MySQL 时运行。
 *
 * <p>启用方式（二选一提供 URL）：</p>
 * <pre>
 * -Ddify.mysql.it.url=jdbc:mysql://127.0.0.1:13306/?useSSL=false&amp;allowPublicKeyRetrieval=true&amp;serverTimezone=UTC
 * 或 MYSQL_IT_URL=...
 * </pre>
 *
 * <p>凭据（二选一）：</p>
 * <ul>
 *   <li>URL 查询参数自带：{@code ...?user=root&password=secret&useSSL=false}；</li>
 *   <li>额外系统属性/环境变量：{@code -Ddify.mysql.it.user=root -Ddify.mysql.it.password=secret}
 *       或 {@code MYSQL_IT_USER / MYSQL_IT_PASSWORD}（URL 无 userinfo 时使用）。</li>
 * </ul>
 *
 * <p>流程：创建随机库 {@code dify_it_<ts>} → 建 P1 前老结构并插数据 →
 * flag=false 只搬移/清值（结构保留）→ flag=true 物理删 8 列 + 孤儿表（数据保留）→ 再跑一次验幂等 →
 * finally DROP DATABASE 清理。只应对一次性/本地 MySQL 实例执行。</p>
 */
class DifyRetiredColumnMigrationMysqlIT {

    private static final String[] PROJECT_LEGACY_COLUMNS = {
            "dify_api_key", "dify_dsl_app_id", "dify_doc_id", "dify_kb_section_meta", "rag_dataset_id"
    };

    @Test
    void migratesLegacySchemaOnRealMysql() throws Exception {
        String url = firstNonBlank(System.getProperty("dify.mysql.it.url"), System.getenv("MYSQL_IT_URL"));
        Assumptions.assumeTrue(firstNonBlank(url) != null,
                "跳过 MySQL IT：未提供 -Ddify.mysql.it.url 或 MYSQL_IT_URL");
        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
        } catch (ClassNotFoundException e) {
            Assumptions.assumeTrue(false, "跳过 MySQL IT：classpath 缺少 com.mysql.cj.jdbc.Driver: " + e.getMessage());
            return;
        }

        String user = firstNonBlank(System.getProperty("dify.mysql.it.user"), System.getenv("MYSQL_IT_USER"));
        String password = firstNonBlank(System.getProperty("dify.mysql.it.password"),
                System.getenv("MYSQL_IT_PASSWORD"));

        String database = "dify_it_" + System.currentTimeMillis();
        String scopedUrl = withDatabase(url, database);
        DataSource admin = dataSource(url, user, password);
        DataSource scoped = dataSource(scopedUrl, user, password);

        boolean created = false;
        try {
            try (Connection connection = admin.getConnection();
                 Statement statement = connection.createStatement()) {
                statement.executeUpdate("CREATE DATABASE `" + database + "` CHARACTER SET utf8mb4");
                created = true;
            }
            createLegacySchema(scoped);
            insertLegacyRows(scoped);

            DifyRetiredColumnMigration migration = new DifyRetiredColumnMigration(scoped);

            // 阶段 1：开关 false —— 搬数据/清凭据，但 8 列与孤儿表全部保留（回滚口）
            migration.legacySchemaDrop = false;
            migration.run(null);
            assertEquals(7, readInt(scoped, "SELECT llm_calls FROM ai_audit_logs WHERE id = 1"),
                    "dify_calls 应搬移到 llm_calls");
            assertEquals(3, readInt(scoped, "SELECT llm_calls FROM vulnerability_audit_paths WHERE id = 1"),
                    "dify_calls 应搬移到 llm_calls");
            assertEquals(0, readInt(scoped, "SELECT COUNT(*) FROM projects WHERE dify_api_key IS NOT NULL"),
                    "projects.dify_api_key 应清空");
            assertTrue(columnExists(scoped, "ai_audit_logs", "dify_calls"), "flag=false 不得 DROP 列");
            assertTrue(columnExists(scoped, "vulnerability_audit_paths", "dify_calls"), "flag=false 不得 DROP 列");
            for (String column : PROJECT_LEGACY_COLUMNS) {
                assertTrue(columnExists(scoped, "projects", column), "flag=false 不得 DROP projects." + column);
            }
            assertTrue(columnExists(scoped, "skill_engine_config", "skill_gray_project_ids_csv"),
                    "flag=false 不得 DROP skill_engine_config 遗留列");
            assertTrue(tableExists(scoped, "ai_model_config_sync_state"), "flag=false 不得 DROP 孤儿表");

            // 阶段 2：开关 true —— 物理删除 8 列 + 孤儿表，llm_calls 数据保留
            migration.legacySchemaDrop = true;
            migration.run(null);
            assertEquals(7, readInt(scoped, "SELECT llm_calls FROM ai_audit_logs WHERE id = 1"),
                    "DROP 后 llm_calls 数据必须保留");
            assertEquals(3, readInt(scoped, "SELECT llm_calls FROM vulnerability_audit_paths WHERE id = 1"),
                    "DROP 后 llm_calls 数据必须保留");
            assertFalse(columnExists(scoped, "ai_audit_logs", "dify_calls"));
            assertFalse(columnExists(scoped, "vulnerability_audit_paths", "dify_calls"));
            for (String column : PROJECT_LEGACY_COLUMNS) {
                assertFalse(columnExists(scoped, "projects", column), "projects." + column + " 应已 DROP");
            }
            assertFalse(columnExists(scoped, "skill_engine_config", "skill_gray_project_ids_csv"));
            assertFalse(tableExists(scoped, "ai_model_config_sync_state"), "孤儿表应已 DROP");

            // 阶段 3：重复执行幂等（不抛错，状态不变）
            migration.run(null);
            assertFalse(columnExists(scoped, "ai_audit_logs", "dify_calls"));
            assertFalse(tableExists(scoped, "ai_model_config_sync_state"));
            assertEquals(7, readInt(scoped, "SELECT llm_calls FROM ai_audit_logs WHERE id = 1"));
        } finally {
            if (created) {
                try (Connection connection = admin.getConnection();
                     Statement statement = connection.createStatement()) {
                    statement.executeUpdate("DROP DATABASE IF EXISTS `" + database + "`");
                } catch (SQLException e) {
                    // 清理失败不掩盖主断言，输出定位信息
                    System.err.println("WARN: DROP DATABASE " + database + " failed: " + e.getMessage());
                }
            }
        }
    }

    /** 内联 DataSource：无连接池，每次 getConnection 走 DriverManager（纯 JDBC）。 */
    private static DataSource dataSource(final String jdbcUrl, final String user, final String password) {
        return new AbstractDataSource() {
            @Override
            public Connection getConnection() throws SQLException {
                return user == null
                        ? DriverManager.getConnection(jdbcUrl)
                        : DriverManager.getConnection(jdbcUrl, user, password == null ? "" : password);
            }

            @Override
            public Connection getConnection(String username, String pass) throws SQLException {
                return DriverManager.getConnection(jdbcUrl, username, pass);
            }
        };
    }

    /** 把 jdbc:mysql://host:port[/db]?params 的库名替换为随机库。 */
    private static String withDatabase(String url, String database) {
        int queryIndex = url.indexOf('?');
        String base = queryIndex >= 0 ? url.substring(0, queryIndex) : url;
        String params = queryIndex >= 0 ? url.substring(queryIndex) : "";
        int schemeIndex = base.indexOf("://");
        int slashIndex = base.indexOf('/', schemeIndex >= 0 ? schemeIndex + 3 : 0);
        String prefix = slashIndex >= 0 ? base.substring(0, slashIndex + 1) : base + "/";
        return prefix + database + params;
    }

    private static void createLegacySchema(DataSource dataSource) throws SQLException {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.executeUpdate("CREATE TABLE `ai_audit_logs` (`id` BIGINT PRIMARY KEY, "
                    + "`dify_calls` INT NULL) ENGINE=InnoDB");
            statement.executeUpdate("CREATE TABLE `vulnerability_audit_paths` (`id` BIGINT PRIMARY KEY, "
                    + "`dify_calls` INT NULL) ENGINE=InnoDB");
            statement.executeUpdate("CREATE TABLE `projects` (`id` BIGINT PRIMARY KEY, "
                    + "`dify_api_key` VARCHAR(255), `dify_dsl_app_id` VARCHAR(255), `dify_doc_id` VARCHAR(255), "
                    + "`dify_kb_section_meta` VARCHAR(255), `rag_dataset_id` VARCHAR(255)) ENGINE=InnoDB");
            statement.executeUpdate("CREATE TABLE `skill_engine_config` (`id` BIGINT PRIMARY KEY, "
                    + "`skill_mode` VARCHAR(16), `skill_gray_project_ids_csv` VARCHAR(1024)) ENGINE=InnoDB");
            statement.executeUpdate("CREATE TABLE `ai_model_config_sync_state` (`id` BIGINT PRIMARY KEY, "
                    + "`status` VARCHAR(32)) ENGINE=InnoDB");
        }
    }

    private static void insertLegacyRows(DataSource dataSource) throws SQLException {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.executeUpdate("INSERT INTO `ai_audit_logs` (`id`, `dify_calls`) VALUES (1, 7)");
            statement.executeUpdate("INSERT INTO `vulnerability_audit_paths` (`id`, `dify_calls`) VALUES (1, 3)");
            statement.executeUpdate("INSERT INTO `projects` (`id`, `dify_api_key`, `dify_dsl_app_id`, "
                    + "`dify_doc_id`, `dify_kb_section_meta`, `rag_dataset_id`) VALUES "
                    + "(1, 'app-secret', 'dsl-1', 'doc-1', 'meta-1', 'dataset-1')");
            statement.executeUpdate("INSERT INTO `skill_engine_config` (`id`, `skill_mode`, "
                    + "`skill_gray_project_ids_csv`) VALUES (1, 'SKILL', '3,7')");
            statement.executeUpdate("INSERT INTO `ai_model_config_sync_state` (`id`, `status`) "
                    + "VALUES (1, 'SYNCED')");
        }
    }

    private static boolean columnExists(DataSource dataSource, String table, String column) throws SQLException {
        String sql = "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?";
        try (Connection connection = dataSource.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, table);
            ps.setString(2, column);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getInt(1) > 0;
            }
        }
    }

    private static boolean tableExists(DataSource dataSource, String table) throws SQLException {
        String sql = "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES "
                + "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?";
        try (Connection connection = dataSource.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, table);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getInt(1) > 0;
            }
        }
    }

    private static int readInt(DataSource dataSource, String sql) throws SQLException {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            resultSet.next();
            return resultSet.getInt(1);
        }
    }

    private static String firstNonBlank(String... values) {
        if (values == null) {
            return null;
        }
        for (String value : values) {
            if (value != null && !value.trim().isEmpty()) {
                return value.trim();
            }
        }
        return null;
    }
}
