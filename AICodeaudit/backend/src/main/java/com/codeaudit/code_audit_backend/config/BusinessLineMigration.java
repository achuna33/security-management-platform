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
import java.util.Arrays;
import java.util.List;

/**
 * 业务线主数据表创建，以及 systems.business_line 文本列迁移为 business_line_id 外键。
 */
@Component
@Order(1)
public class BusinessLineMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BusinessLineMigration.class);

    private static final List<String> DEFAULT_NAMES = Arrays.asList(
            "金融业务线", "电商业务线", "物流业务线", "医疗业务线", "教育业务线", "其他业务线"
    );

    private final DataSource dataSource;

    public BusinessLineMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            ensureBusinessLinesTable(conn);
            ensureBusinessLineColumns(conn);
            ensureSystemsMetadataColumns(conn);
            seedDefaultBusinessLines(conn);
            repairBusinessLineTimestamps(conn);
            migrateSystemsBusinessLine(conn);
        } catch (Exception e) {
            log.debug("Business line migration skipped or failed: {}", e.getMessage());
        }
    }

    private void ensureBusinessLinesTable(Connection conn) throws Exception {
        try (Statement st = conn.createStatement()) {
            st.executeUpdate(
                    "CREATE TABLE IF NOT EXISTS business_lines ("
                            + "id BIGINT PRIMARY KEY AUTO_INCREMENT, "
                            + "name VARCHAR(255) NOT NULL UNIQUE COMMENT '业务线名称', "
                            + "type VARCHAR(32) NOT NULL DEFAULT 'business_line' COMMENT '类型', "
                            + "parent_id BIGINT NULL COMMENT '父级ID', "
                            + "description VARCHAR(500) COMMENT '描述', "
                            + "sort_order INT NOT NULL DEFAULT 0 COMMENT '排序', "
                            + "enabled BOOLEAN NOT NULL DEFAULT TRUE COMMENT '是否启用', "
                            + "create_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                            + "update_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP"
                            + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
    }

    private void ensureBusinessLineColumns(Connection conn) throws Exception {
        if (!tableExists(conn, "business_lines")) {
            return;
        }
        addColumnIfAbsent(conn, "business_lines", "type",
                "ALTER TABLE business_lines ADD COLUMN type VARCHAR(32) NOT NULL DEFAULT 'business_line' COMMENT '类型'");
        addColumnIfAbsent(conn, "business_lines", "parent_id",
                "ALTER TABLE business_lines ADD COLUMN parent_id BIGINT NULL COMMENT '父级ID'");
        addColumnIfAbsent(conn, "business_lines", "sort_order",
                "ALTER TABLE business_lines ADD COLUMN sort_order INT NOT NULL DEFAULT 0 COMMENT '排序'");
        addColumnIfAbsent(conn, "business_lines", "enabled",
                "ALTER TABLE business_lines ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT TRUE COMMENT '是否启用'");
        try (Statement st = conn.createStatement()) {
            st.executeUpdate("UPDATE business_lines SET type = 'business_line' WHERE type IS NULL OR type = ''");
            st.executeUpdate("UPDATE business_lines SET sort_order = 0 WHERE sort_order IS NULL");
            st.executeUpdate("UPDATE business_lines SET enabled = TRUE WHERE enabled IS NULL");
        }
    }

    private void ensureSystemsMetadataColumns(Connection conn) throws Exception {
        if (!tableExists(conn, "systems")) {
            return;
        }
        addColumnIfAbsent(conn, "systems", "test_info",
                "ALTER TABLE systems ADD COLUMN test_info VARCHAR(600) NULL COMMENT '测试信息'");
    }

    /** 仅在 business_lines 表为空时插入默认 6 条，避免每次启动重复写入或刷新时间戳。 */
    private void seedDefaultBusinessLines(Connection conn) throws Exception {
        if (!tableExists(conn, "business_lines")) {
            return;
        }
        long count = 0;
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM business_lines")) {
            if (rs.next()) {
                count = rs.getLong(1);
            }
        }
        if (count > 0) {
            log.debug("business_lines already has {} row(s), skip default seed", count);
            return;
        }
        log.info("business_lines is empty, seeding {} default business line(s)", DEFAULT_NAMES.size());
        for (String name : DEFAULT_NAMES) {
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO business_lines (name, type, sort_order, enabled, create_time, update_time) "
                            + "VALUES (?, 'business_line', 0, TRUE, NOW(), NOW())")) {
                ps.setString(1, name);
                ps.executeUpdate();
            }
        }
    }

    /**
     * 修复 create_time/update_time 为 MySQL 零日期（0000-00-00）导致 JDBC 读取报 Zero date value prohibited。
     * 使用无 WHERE 的 UPDATE，避免在条件中读取非法日期。
     */
    private void repairBusinessLineTimestamps(Connection conn) throws Exception {
        if (!tableExists(conn, "business_lines")) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            int updated = st.executeUpdate(
                    "UPDATE business_lines SET create_time = CURRENT_TIMESTAMP, update_time = CURRENT_TIMESTAMP "
                            + "WHERE create_time IS NULL OR update_time IS NULL "
                            + "OR UNIX_TIMESTAMP(create_time) = 0 OR UNIX_TIMESTAMP(update_time) = 0");
            if (updated > 0) {
                log.info("Repaired business_lines timestamps for {} row(s)", updated);
            }
        }
    }

    private void migrateSystemsBusinessLine(Connection conn) throws Exception {
        if (!tableExists(conn, "systems")) {
            return;
        }
        if (!columnExists(conn, "systems", "business_line_id")) {
            try (Statement st = conn.createStatement()) {
                st.executeUpdate(
                        "ALTER TABLE systems ADD COLUMN business_line_id BIGINT NULL COMMENT '业务线ID'");
            }
        }

        if (columnExists(conn, "systems", "business_line")) {
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery(
                         "SELECT DISTINCT business_line FROM systems WHERE business_line IS NOT NULL AND business_line <> ''")) {
                while (rs.next()) {
                    String name = rs.getString(1);
                    insertBusinessLineIfAbsent(conn, name);
                }
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate(
                        "UPDATE systems s INNER JOIN business_lines bl ON s.business_line = bl.name "
                                + "SET s.business_line_id = bl.id WHERE s.business_line_id IS NULL");
            }
            Long fallbackId = getBusinessLineIdByName(conn, "其他业务线");
            if (fallbackId == null) {
                insertBusinessLineIfAbsent(conn, "其他业务线");
                fallbackId = getBusinessLineIdByName(conn, "其他业务线");
            }
            if (fallbackId != null) {
                try (PreparedStatement ps = conn.prepareStatement(
                        "UPDATE systems SET business_line_id = ? WHERE business_line_id IS NULL")) {
                    ps.setLong(1, fallbackId);
                    ps.executeUpdate();
                }
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("ALTER TABLE systems DROP COLUMN business_line");
                log.info("Dropped systems.business_line column after migration");
            }
        }

        if (columnExists(conn, "systems", "business_line_id")) {
            try (Statement st = conn.createStatement()) {
                st.executeUpdate(
                        "ALTER TABLE systems MODIFY COLUMN business_line_id BIGINT NOT NULL COMMENT '业务线ID'");
            } catch (Exception e) {
                log.debug("business_line_id NOT NULL modify skipped: {}", e.getMessage());
            }
            addForeignKeyIfAbsent(conn);
        }
    }

    private void addForeignKeyIfAbsent(Connection conn) throws Exception {
        String schema = conn.getCatalog();
        if (schema == null || schema.isEmpty()) {
            return;
        }
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS "
                        + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'systems' AND CONSTRAINT_NAME = 'fk_systems_business_line'")) {
            ps.setString(1, schema);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next() && rs.getInt(1) > 0) {
                    return;
                }
            }
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate(
                    "ALTER TABLE systems ADD CONSTRAINT fk_systems_business_line "
                            + "FOREIGN KEY (business_line_id) REFERENCES business_lines(id)");
            log.info("Added fk_systems_business_line constraint");
        } catch (Exception e) {
            log.debug("FK fk_systems_business_line may already exist: {}", e.getMessage());
        }
    }

    private void insertBusinessLineIfAbsent(Connection conn, String name) throws Exception {
        if (name == null || name.trim().isEmpty()) {
            return;
        }
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT IGNORE INTO business_lines (name, type, sort_order, enabled) VALUES (?, 'business_line', 0, TRUE)")) {
            ps.setString(1, name.trim());
            ps.executeUpdate();
        }
    }

    private void addColumnIfAbsent(Connection conn, String table, String column, String ddl) throws Exception {
        if (columnExists(conn, table, column)) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate(ddl);
            log.info("Added column {}.{}", table, column);
        } catch (Exception e) {
            log.debug("Add column {}.{} skipped: {}", table, column, e.getMessage());
        }
    }

    private Long getBusinessLineIdByName(Connection conn, String name) throws Exception {
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT id FROM business_lines WHERE name = ?")) {
            ps.setString(1, name);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getLong(1);
                }
            }
        }
        return null;
    }

    private boolean tableExists(Connection conn, String table) throws Exception {
        String schema = conn.getCatalog();
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?")) {
            ps.setString(1, schema);
            ps.setString(2, table);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt(1) > 0;
            }
        }
    }

    private boolean columnExists(Connection conn, String table, String column) throws Exception {
        String schema = conn.getCatalog();
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS "
                        + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?")) {
            ps.setString(1, schema);
            ps.setString(2, table);
            ps.setString(3, column);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt(1) > 0;
            }
        }
    }
}
