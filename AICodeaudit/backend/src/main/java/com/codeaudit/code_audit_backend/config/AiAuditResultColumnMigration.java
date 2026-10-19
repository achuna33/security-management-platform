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
import java.util.Locale;

/**
 * 将 vulnerabilities / vulnerability_audit_paths / project_findings 的 ai_audit_result（及
 * project_findings.ai_audit_conclusion）从旧版 TEXT/VARCHAR 升级为 MEDIUMTEXT：批次 #28 实测
 * 多路径缺陷（16 条路径、聚合 JSON 含逐路径 callGraphJson）超过 TEXT 64KB 上限，报 Data
 * truncation 导致该缺陷结论丢失、整批被标记 failed——且台账与 project_findings 的双写在同一
 * 事务内，扫描编排侧溢出会连带回滚台账写入（FindingAiSyncService#syncAiAuditByFindingId）。
 * （实体侧 TT-21 已声明 MEDIUMTEXT，但 Hibernate ddl-auto=update 对已有列类型变更不生效，
 * 旧库需要启动时按需执行一次 ALTER，与 {@link FindingEvidenceJsonColumnMigration} 同模式）。
 */
@Component
@Order(1)
public class AiAuditResultColumnMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AiAuditResultColumnMigration.class);

    private final DataSource dataSource;

    public AiAuditResultColumnMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip ai_audit_result column check");
                return;
            }
            migrateIfNeeded(conn, schema, "vulnerabilities", "ai_audit_result");
            migrateIfNeeded(conn, schema, "vulnerability_audit_paths", "ai_audit_result");
            migrateIfNeeded(conn, schema, "project_findings", "ai_audit_result");
            migrateIfNeeded(conn, schema, "project_findings", "ai_audit_conclusion");
        } catch (Exception e) {
            log.debug("ai_audit_result MEDIUMTEXT migration skipped or failed: {}", e.getMessage());
        }
    }

    private void migrateIfNeeded(Connection conn, String schema, String table, String column) throws Exception {
        boolean needAlter = false;
        String sql = "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, table);
            ps.setString(3, column);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String dataType = rs.getString(1);
                    if (dataType != null) {
                        String t = dataType.toLowerCase(Locale.ROOT);
                        // 旧库为 text/tinytext（或更短 varchar）；已是 mediumtext/longtext 则跳过
                        boolean shortColumn = t.contains("varchar")
                                || (t.contains("text") && !"mediumtext".equals(t) && !"longtext".equals(t));
                        if (shortColumn) {
                            needAlter = true;
                        }
                    }
                }
            }
        }
        if (!needAlter) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate("ALTER TABLE " + table + " MODIFY COLUMN " + column + " MEDIUMTEXT NULL");
            log.info("Migrated {}.{} to MEDIUMTEXT (was TEXT/shorter)", table, column);
        }
    }
}
