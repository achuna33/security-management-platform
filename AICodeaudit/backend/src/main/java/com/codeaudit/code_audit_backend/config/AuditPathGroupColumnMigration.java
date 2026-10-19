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
 * 为 vulnerability_audit_paths 补齐语义分组两列（实体已声明，Hibernate ddl-auto=update
 * 对新列可自动补建，但生产库存在 ddl 关闭部署形态，启动时按需 ADD COLUMN 兜底，
 * 与 {@link AiAuditResultColumnMigration} 同模式）：
 * <ul>
 *   <li>{@code group_key}：语义组键（findingKey|root|sink|proofStatus 的 sha256），
 *       同组路径共享一次 AI 会话（AuditTargetGrouper）；</li>
 *   <li>{@code derived_from}：派生来源路径 id，标记该行结论由代表路径的组会话派生回填。</li>
 * </ul>
 */
@Component
@Order(2)
public class AuditPathGroupColumnMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AuditPathGroupColumnMigration.class);

    private final DataSource dataSource;

    public AuditPathGroupColumnMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip audit path group column check");
                return;
            }
            addColumnIfMissing(conn, schema, "group_key",
                    "ALTER TABLE vulnerability_audit_paths ADD COLUMN group_key VARCHAR(128) NULL");
            addColumnIfMissing(conn, schema, "derived_from",
                    "ALTER TABLE vulnerability_audit_paths ADD COLUMN derived_from BIGINT NULL");
        } catch (Exception e) {
            log.debug("vulnerability_audit_paths group column migration skipped or failed: {}", e.getMessage());
        }
    }

    private void addColumnIfMissing(Connection conn, String schema, String column, String alterSql) throws Exception {
        String sql = "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'vulnerability_audit_paths' AND COLUMN_NAME = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, column);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next() && rs.getInt(1) > 0) {
                    return;
                }
            }
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate(alterSql);
            log.info("Added vulnerability_audit_paths.{} for path semantic grouping", column);
        }
    }
}
