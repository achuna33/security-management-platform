package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.analysis.rule.DefaultSastRuleCatalog;
import com.codeaudit.code_audit_backend.entity.SastRule;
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
 * 为内置 SAST 规则补齐 JavaDeep 专用配置字段，支持旧库平滑升级。
 */
@Component
@Order(3)
public class SastRuleJavaDeepConfigMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(SastRuleJavaDeepConfigMigration.class);

    private final DataSource dataSource;

    public SastRuleJavaDeepConfigMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip sast_rules JavaDeep config migration");
                return;
            }
            if (!tableExists(conn, schema)) {
                log.debug("sast_rules table does not exist; skip JavaDeep config migration");
                return;
            }
            addColumnIfMissing(conn, schema, "language",
                    "ALTER TABLE sast_rules ADD COLUMN language VARCHAR(32) NOT NULL DEFAULT 'java' "
                            + "COMMENT '规则适用语言：java/go/php/all'");
            backfillLegacyRuleLanguages(conn);
            addColumnIfMissing(conn, schema, "java_deep_source_patterns",
                    "ALTER TABLE sast_rules ADD COLUMN java_deep_source_patterns TEXT NULL "
                            + "COMMENT 'JavaDeep 专用 source patterns，JSON 数组或换行分隔'");
            addColumnIfMissing(conn, schema, "java_deep_sink_patterns",
                    "ALTER TABLE sast_rules ADD COLUMN java_deep_sink_patterns TEXT NULL "
                            + "COMMENT 'JavaDeep 专用 sink patterns，JSON 数组或换行分隔'");
            addColumnIfMissing(conn, schema, "java_deep_sanitizer_patterns",
                    "ALTER TABLE sast_rules ADD COLUMN java_deep_sanitizer_patterns TEXT NULL "
                            + "COMMENT 'JavaDeep 专用 sanitizer patterns，JSON 数组或换行分隔'");
            addColumnIfMissing(conn, schema, "java_deep_options_json",
                    "ALTER TABLE sast_rules ADD COLUMN java_deep_options_json TEXT NULL "
                            + "COMMENT 'JavaDeep 专用 rule options JSON'");
            migrateBroadPathTraversalRule(conn);
        } catch (Exception e) {
            log.warn("sast_rules JavaDeep config migration skipped or failed: {}", e.getMessage());
        }
    }

    private void addColumnIfMissing(Connection conn, String schema, String columnName, String ddl) throws Exception {
        if (columnExists(conn, schema, columnName)) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate(ddl);
            log.info("Added sast_rules.{} column for JavaDeep rule configuration", columnName);
        }
    }

    private void backfillLegacyRuleLanguages(Connection conn) throws Exception {
        String sql = "UPDATE sast_rules SET language = 'java' "
                + "WHERE language IS NULL OR TRIM(language) = ''";
        try (Statement st = conn.createStatement()) {
            int updated = st.executeUpdate(sql);
            if (updated > 0) {
                log.info("Backfilled language=java for {} legacy SAST rules", updated);
            }
        }
    }

    /**
     * Upgrade the old built-in path rule on existing installations. The old
     * sink included Paths.get/File constructors, which are path builders rather
     * than reads and created a very large candidate set. Match the exact
     * managed default shape so an operator's same-named custom rule is kept.
     */
    private void migrateBroadPathTraversalRule(Connection conn) throws Exception {
        DefaultSastRuleCatalog.Definition definition =
                DefaultSastRuleCatalog.findByName("路径遍历检测");
        if (definition == null) {
            return;
        }
        String select = "SELECT id, pattern, method_sink_pattern FROM sast_rules WHERE rule_name = ?";
        try (PreparedStatement ps = conn.prepareStatement(select)) {
            ps.setString(1, definition.getRuleName());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    SastRule existing = new SastRule();
                    existing.setRuleName(definition.getRuleName());
                    existing.setPattern(rs.getString("pattern"));
                    existing.setMethodSinkPattern(rs.getString("method_sink_pattern"));
                    if (!DefaultSastRuleCatalog.isManagedDefault(existing, definition)) {
                        continue;
                    }
                    SastRule upgraded = definition.newRule();
                    String update = "UPDATE sast_rules SET pattern = ?, method_sink_pattern = ?, "
                            + "rule_description = ?, source_pattern = ?, sanitizer_pattern = ?, "
                            + "source_code_pattern = ?, rule_schema_version = ? WHERE id = ?";
                    try (PreparedStatement updatePs = conn.prepareStatement(update)) {
                        updatePs.setString(1, upgraded.getPattern());
                        updatePs.setString(2, upgraded.getMethodSinkPattern());
                        updatePs.setString(3, upgraded.getRuleDescription());
                        updatePs.setString(4, upgraded.getSourcePattern());
                        updatePs.setString(5, upgraded.getSanitizerPattern());
                        updatePs.setString(6, upgraded.getSourceCodePattern());
                        updatePs.setInt(7, upgraded.getRuleSchemaVersion());
                        updatePs.setLong(8, rs.getLong("id"));
                        int updated = updatePs.executeUpdate();
                        if (updated > 0) {
                            log.info("Upgraded built-in Java path traversal rule to read-only sinks, id={}",
                                    rs.getLong("id"));
                        }
                    }
                }
            }
        }
    }

    private boolean tableExists(Connection conn, String schema) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.TABLES "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'sast_rules' LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private boolean columnExists(Connection conn, String schema, String columnName) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'sast_rules' "
                + "AND COLUMN_NAME = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, columnName);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }
}
