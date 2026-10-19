package com.codeaudit.code_audit_backend.config;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

@Component
@Order(5)
@RequiredArgsConstructor
@Slf4j
public class VulnIntelFullTextIndexMigration implements ApplicationRunner {

    public static final String TABLE_NAME = "vuln_intel_entries";
    public static final String INDEX_NAME = "ft_vuln_intel_package_name";

    private final DataSource dataSource;

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip vuln intel FULLTEXT index migration");
                return;
            }
            if (!tableExists(conn, schema)) {
                log.debug("{} table does not exist; skip FULLTEXT index migration", TABLE_NAME);
                return;
            }
            if (indexExists(conn, schema, INDEX_NAME)) {
                return;
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("ALTER TABLE " + TABLE_NAME
                        + " ADD FULLTEXT INDEX " + INDEX_NAME + " (package_name)");
                log.info("Created {}.{} for package name fuzzy search", TABLE_NAME, INDEX_NAME);
            }
        } catch (Exception ex) {
            log.debug("{} FULLTEXT index migration skipped or failed: {}", TABLE_NAME, ex.getMessage());
        }
    }

    private boolean tableExists(Connection conn, String schema) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.TABLES "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, TABLE_NAME);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private boolean indexExists(Connection conn, String schema, String indexName) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.STATISTICS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND INDEX_NAME = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, TABLE_NAME);
            ps.setString(3, indexName);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }
}
