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
 * 补齐 project_configs 中的调用图构建状态字段，兼容已部署旧库。
 */
@Component
@Order(0)
public class CallGraphBuildStateColumnMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(CallGraphBuildStateColumnMigration.class);

    private final DataSource dataSource;

    public CallGraphBuildStateColumnMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty() || !tableExists(conn, schema, "project_configs")) {
                return;
            }
            addColumnIfAbsent(conn, schema, "call_graph_build_status", "VARCHAR(16) NULL");
            addColumnIfAbsent(conn, schema, "call_graph_build_id", "VARCHAR(128) NULL");
            addColumnIfAbsent(conn, schema, "call_graph_build_started_at", "TIMESTAMP NULL");
            addColumnIfAbsent(conn, schema, "call_graph_build_finished_at", "TIMESTAMP NULL");
            addColumnIfAbsent(conn, schema, "call_graph_build_error", "TEXT NULL");
            addColumnIfAbsent(conn, schema, "call_graph_cache_metadata_json", "TEXT NULL");
        } catch (Exception e) {
            log.debug("project_configs call graph build state migration skipped or failed: {}", e.getMessage());
        }
    }

    private void addColumnIfAbsent(Connection conn,
                                   String schema,
                                   String column,
                                   String definition) throws Exception {
        if (columnExists(conn, schema, "project_configs", column)) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate("ALTER TABLE project_configs ADD COLUMN " + column + " " + definition);
            log.info("Added project_configs.{} column", column);
        }
    }

    private boolean tableExists(Connection conn, String schema, String table) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.TABLES "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, table);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private boolean columnExists(Connection conn, String schema, String table, String column) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?";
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
