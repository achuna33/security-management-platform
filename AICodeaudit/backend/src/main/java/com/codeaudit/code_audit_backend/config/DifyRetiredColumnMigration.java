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
 * Dify 遗留数据收口（自建 Agent 方案 Open-Q2 决议：本期只停写、不 DROP 列，下个大版本再物理删除）。
 * <ul>
 *   <li>{@code dify_calls → llm_calls}：仅搬数据，旧列保留（读路径已切 llm_calls，JSON 层双写兼容一版）；</li>
 *   <li>{@code projects.dify_api_key}：值清空（清除残留凭据），列保留；</li>
 *   <li>其余 Dify 遗留列（dify_dsl_app_id / dify_doc_id / dify_kb_section_meta / rag_dataset_id）不动。</li>
 * </ul>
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
            clearRetiredDifyApiKey(conn, schema);
        } catch (Exception e) {
            log.debug("Dify retired column migration skipped or failed: {}", e.getMessage());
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
        // Open-Q2：dify_calls 旧列本期保留（列名/JSON 双写兼容一版），下个大版本随物理 DROP 迁移统一删除。
    }

    /** 只清值不清结构：dify_api_key 可能残留真实凭据，置 NULL；列保留到下个大版本。 */
    private void clearRetiredDifyApiKey(Connection conn, String schema) throws Exception {
        if (!columnExists(conn, schema, "projects", "dify_api_key")) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            int cleared = st.executeUpdate(
                    "UPDATE `projects` SET `dify_api_key` = NULL WHERE `dify_api_key` IS NOT NULL");
            if (cleared > 0) {
                log.info("Cleared {} retired projects.dify_api_key value(s); column kept for next major drop", cleared);
            }
        }
    }

    private boolean columnExists(Connection conn, String schema, String table, String column) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, table);
            ps.setString(3, column);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return true;
                }
            }
        }
        // H2（单库测试）的 catalog 与 TABLE_SCHEMA 不一致，回退为仅按表/列名匹配（对齐 Slink 迁移的口径）
        String fallback = "SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = '" + table
                + "' AND COLUMN_NAME = '" + column + "'";
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(fallback)) {
            return rs.next();
        }
    }
}
