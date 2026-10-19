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
            log.debug("sast_rules JavaDeep config migration skipped or failed: {}", e.getMessage());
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
     * Upgrade stale built-in rules on existing installations. The old path rule
     * sink included Paths.get/File constructors, which are path builders rather
     * than reads and created a very large candidate set; other managed defaults
     * can equally be frozen on legacy shapes (historically because stored rows
     * used unescaped dots). Match the exact managed default shape so an
     * operator's same-named custom rule is kept. Only upgrades recognized
     * managed rows whose content drifted; never inserts new rules.
     */
    private void migrateBroadPathTraversalRule(Connection conn) throws Exception {
        String select = "SELECT id, pattern, method_sink_pattern, source_pattern, sanitizer_pattern, "
                + "rule_type FROM sast_rules WHERE rule_name = ?";
        String update = "UPDATE sast_rules SET pattern = ?, method_sink_pattern = ?, "
                + "rule_description = ?, source_pattern = ?, sanitizer_pattern = ?, "
                + "source_code_pattern = ?, rule_type = ?, rule_schema_version = ? WHERE id = ?";
        for (DefaultSastRuleCatalog.Definition definition : DefaultSastRuleCatalog.definitions()) {
            try (PreparedStatement ps = conn.prepareStatement(select)) {
                ps.setString(1, definition.getRuleName());
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        SastRule existing = new SastRule();
                        existing.setRuleName(definition.getRuleName());
                        existing.setPattern(rs.getString("pattern"));
                        existing.setMethodSinkPattern(rs.getString("method_sink_pattern"));
                        existing.setSourcePattern(rs.getString("source_pattern"));
                        existing.setSanitizerPattern(rs.getString("sanitizer_pattern"));
                        existing.setRuleType(rs.getString("rule_type"));
                        if (!DefaultSastRuleCatalog.isManagedDefault(existing, definition)) {
                            continue;
                        }
                        SastRule upgraded = definition.newRule();
                        if (!contentDrifted(existing, upgraded)) {
                            continue;
                        }
                        try (PreparedStatement updatePs = conn.prepareStatement(update)) {
                            updatePs.setString(1, upgraded.getPattern());
                            updatePs.setString(2, upgraded.getMethodSinkPattern());
                            updatePs.setString(3, upgraded.getRuleDescription());
                            updatePs.setString(4, upgraded.getSourcePattern());
                            updatePs.setString(5, upgraded.getSanitizerPattern());
                            updatePs.setString(6, upgraded.getSourceCodePattern());
                            updatePs.setString(7, upgraded.getRuleType());
                            updatePs.setInt(8, upgraded.getRuleSchemaVersion());
                            updatePs.setLong(9, rs.getLong("id"));
                            int updated = updatePs.executeUpdate();
                            if (updated > 0) {
                                log.info("Upgraded stale managed default SAST rule, id={}, name={}",
                                        rs.getLong("id"), definition.getRuleName());
                            }
                        }
                    }
                }
            }
        }
    }

    /** 比较库行与默认定义是否漂移（`\\.`→`.` 归一化，容忍历史未转义存储形态）。 */
    private boolean contentDrifted(SastRule existing, SastRule upgraded) {
        return !patternEquals(upgraded.getPattern(), existing.getPattern())
                || !patternEquals(upgraded.getMethodSinkPattern(), existing.getMethodSinkPattern())
                || !patternEquals(upgraded.getSourcePattern(), existing.getSourcePattern())
                || !patternEquals(upgraded.getSanitizerPattern(), existing.getSanitizerPattern())
                || textDrifted(upgraded.getRuleType(), existing.getRuleType());
    }

    /**
     * 非正则文本字段（rule_type）漂移判定：去空白精确比较。
     * rule_type 参与 finding 指纹计算，同型规则错配会导致跨规则指纹碰撞
     * （如「任意文件写入检测」被错置为「任意文件上传漏洞」后与上传规则指纹一致被去重吞掉）。
     */
    static boolean textDrifted(String expected, String actual) {
        if (expected == null || actual == null) {
            return expected != actual;
        }
        return !expected.trim().equals(actual.trim());
    }

    private boolean patternEquals(String expected, String actual) {
        if (expected == null || actual == null) {
            return expected == actual;
        }
        return expected.trim().equals(actual.trim())
                || expected.trim().replace("\\.", ".").equals(actual.trim());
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
