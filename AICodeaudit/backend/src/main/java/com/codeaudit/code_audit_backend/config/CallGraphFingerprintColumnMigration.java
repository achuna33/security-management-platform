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
 * 调用图缓存字段从纯 SHA-256 扩展为 sha256 + 解包层数指纹，旧库 varchar(64) 会截断。
 */
@Component
@Order(0)
public class CallGraphFingerprintColumnMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(CallGraphFingerprintColumnMigration.class);
    private static final int TARGET_LENGTH = 96;

    private final DataSource dataSource;

    public CallGraphFingerprintColumnMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip project_configs.call_graph_content_sha256 column check");
                return;
            }
            Integer currentLength = readColumnLength(conn, schema);
            if (currentLength == null || currentLength.intValue() >= TARGET_LENGTH) {
                return;
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("ALTER TABLE project_configs MODIFY COLUMN "
                        + "call_graph_content_sha256 VARCHAR(" + TARGET_LENGTH + ") NULL "
                        + "COMMENT '调用图缓存指纹：sha256 + 解包层数'");
                log.info("Migrated project_configs.call_graph_content_sha256 length {} -> {}",
                        currentLength, TARGET_LENGTH);
            }
        } catch (Exception e) {
            log.debug("project_configs.call_graph_content_sha256 migration skipped or failed: {}",
                    e.getMessage());
        }
    }

    private Integer readColumnLength(Connection conn, String schema) throws Exception {
        String sql = "SELECT CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'project_configs' "
                + "AND COLUMN_NAME = 'call_graph_content_sha256'";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    int value = rs.getInt(1);
                    return rs.wasNull() ? null : Integer.valueOf(value);
                }
            }
        }
        return null;
    }
}
