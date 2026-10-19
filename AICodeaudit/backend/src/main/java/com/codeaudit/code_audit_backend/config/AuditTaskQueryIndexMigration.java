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
 * 为 audit_tasks 的“查找上一条成功任务”场景补齐专用索引，避免 MySQL 走 filesort。
 */
@Component
@Order(1)
public class AuditTaskQueryIndexMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AuditTaskQueryIndexMigration.class);
    private static final String INDEX_NAME = "idx_audit_tasks_project_status_id";

    private final DataSource dataSource;

    public AuditTaskQueryIndexMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip audit_tasks index migration");
                return;
            }
            if (indexExists(conn, schema, INDEX_NAME)) {
                return;
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("CREATE INDEX " + INDEX_NAME
                        + " ON audit_tasks (project_id, status, id)");
                log.info("Created audit_tasks index {} for previous-success-task lookup", INDEX_NAME);
            }
        } catch (Exception e) {
            log.debug("audit_tasks query index migration skipped or failed: {}", e.getMessage());
        }
    }

    private boolean indexExists(Connection conn, String schema, String indexName) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.STATISTICS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'audit_tasks' AND INDEX_NAME = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, indexName);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }
}
