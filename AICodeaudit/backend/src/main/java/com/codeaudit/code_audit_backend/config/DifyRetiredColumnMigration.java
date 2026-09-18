package com.codeaudit.code_audit_backend.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * 将 Dify 遗留列迁到 llm_calls 并删除已停用的 Dify 项目列。
 * Hibernate ddl-auto=update 不会 DROP，故启动时按需 ALTER。
 */
@Component
@Order(0)
public class DifyRetiredColumnMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DifyRetiredColumnMigration.class);

    private final DataSource dataSource;

    public DifyRetiredColumnMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                return;
            }
            retireCallCount(conn, schema, "ai_audit_logs");
            retireCallCount(conn, schema, "vulnerability_audit_paths");
            dropIfExists(conn, schema, "projects", "dify_api_key");
            dropIfExists(conn, schema, "projects", "dify_dsl_app_id");
            dropIfExists(conn, schema, "projects", "dify_doc_id");
            dropIfExists(conn, schema, "projects", "dify_kb_section_meta");
            dropIfExists(conn, schema, "projects", "rag_dataset_id");
        } catch (Exception e) {
            log.warn("Dify retired column migration skipped or failed: {}", e.getMessage());
        }
    }

    private void retireCallCount(Connection conn, String schema, String table) throws Exception {
        boolean hasOld = columnExists(conn, schema, table, "dify_calls");
        boolean hasNew = columnExists(conn, schema, table, "llm_calls");
        if (!hasOld && hasNew) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            if (hasOld && !hasNew) {
                st.executeUpdate("ALTER TABLE `" + table + "` ADD COLUMN `llm_calls` INT NULL");
                st.executeUpdate("UPDATE `" + table + "` SET `llm_calls` = `dify_calls` WHERE `llm_calls` IS NULL");
                log.info("Copied {}.dify_calls to llm_calls", table);
            } else if (hasOld && hasNew) {
                st.executeUpdate("UPDATE `" + table + "` SET `llm_calls` = `dify_calls` WHERE `llm_calls` IS NULL AND `dify_calls` IS NOT NULL");
            }
        }
        if (hasOld) {
            dropIfExists(conn, schema, table, "dify_calls");
        }
    }

    private void dropIfExists(Connection conn, String schema, String table, String column) throws Exception {
        if (!columnExists(conn, schema, table, column)) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate("ALTER TABLE `" + table + "` DROP COLUMN `" + column + "`");
            log.info("Dropped {}.`{}`", table, column);
        }
    }

    private boolean columnExists(Connection conn, String schema, String table, String column) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, table);
            ps.setString(3, column);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }
}
