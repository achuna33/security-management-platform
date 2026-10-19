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
 * Allows credential keys to store SSH private keys, which can exceed VARCHAR(2048).
 */
@Component
@Order(4)
public class CredentialAccessKeyColumnMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(CredentialAccessKeyColumnMigration.class);

    private final DataSource dataSource;

    public CredentialAccessKeyColumnMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty() || !tableExists(conn, schema)) {
                return;
            }
            String dataType = accessKeyDataType(conn, schema);
            if ("text".equals(dataType) || "mediumtext".equals(dataType) || "longtext".equals(dataType)) {
                return;
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("ALTER TABLE credentials MODIFY COLUMN access_key TEXT NULL");
                log.info("Migrated credentials.access_key to TEXT for SSH private keys");
            }
        } catch (Exception e) {
            log.debug("credentials.access_key migration skipped or failed: {}", e.getMessage());
        }
    }

    private boolean tableExists(Connection conn, String schema) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.TABLES "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'credentials' LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private String accessKeyDataType(Connection conn, String schema) throws Exception {
        String sql = "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'credentials' "
                + "AND COLUMN_NAME = 'access_key' LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString("DATA_TYPE").toLowerCase() : "";
            }
        }
    }
}
