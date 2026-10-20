package com.codeaudit.code_audit_backend.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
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
 * Dify 遗留库结构收口（自建 Agent 方案 Open-Q2：P1 只停写、不 DROP；P2 物理删除，TODO-155）。
 * <p>固定顺序，先安全动作再破坏性 DROP：</p>
 * <ol>
 *   <li>{@code dify_calls → llm_calls}：搬移历史调用次数（llm_calls 缺失时先补列）；</li>
 *   <li>{@code projects.dify_api_key}：置 NULL 清除残留凭据；</li>
 *   <li>（开关开启时）逐列 DROP Dify 遗留列，并 DROP 孤儿表 {@code ai_model_config_sync_state}。</li>
 * </ol>
 * <p>开关 {@code ai.dify.legacy-schema-drop}（默认 true）：false 时只执行 1/2，保留库结构作为回滚口。
 * 全流程幂等：列/表已不存在则 skipped；每项独立 try/catch，失败仅告警、不阻断启动。</p>
 */
@Component
@Order(0)
public class DifyRetiredColumnMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DifyRetiredColumnMigration.class);

    /** 物理 DROP 开关：false=只搬移/清值不删结构（回滚口）。 */
    @Value("${ai.dify.legacy-schema-drop:true}")
    boolean legacySchemaDrop = true;

    /** 待物理删除的 Dify 遗留列：{table, column}，按依赖顺序（先 dify_calls 数据搬移完成后再删）。 */
    private static final String[][] RETIRED_COLUMNS = {
            {"ai_audit_logs", "dify_calls"},
            {"vulnerability_audit_paths", "dify_calls"},
            {"projects", "dify_api_key"},
            {"projects", "dify_dsl_app_id"},
            {"projects", "dify_doc_id"},
            {"projects", "dify_kb_section_meta"},
            {"projects", "rag_dataset_id"},
            {"skill_engine_config", "skill_gray_project_ids_csv"}
    };

    /** P1 已删除实体/仓库/服务后遗留的孤儿表。 */
    private static final String ORPHAN_TABLE = "ai_model_config_sync_state";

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
            // ① 数据搬移（必须发生在 DROP dify_calls 之前）
            migrateCallCount(conn, schema, "ai_audit_logs");
            migrateCallCount(conn, schema, "vulnerability_audit_paths");
            // ② 凭据清值（必须发生在 DROP dify_api_key 之前）
            clearRetiredDifyApiKey(conn, schema);

            if (!legacySchemaDrop) {
                log.info("ai.dify.legacy-schema-drop=false：跳过 Dify 遗留列/表物理删除（仅完成数据搬移与清值）");
                return;
            }
            // ③ 破坏性 DROP：逐列 + 孤儿表，各自独立容错
            for (String[] retired : RETIRED_COLUMNS) {
                dropColumn(conn, schema, retired[0], retired[1]);
            }
            dropOrphanTable(conn, schema, ORPHAN_TABLE);
        } catch (Exception e) {
            log.warn("Dify retired schema migration skipped or failed（启动继续）: {}", e.getMessage());
        }
    }

    private void migrateCallCount(Connection conn, String schema, String table) {
        try {
            boolean hasOld = columnExists(conn, schema, table, "dify_calls");
            boolean hasNew = columnExists(conn, schema, table, "llm_calls");
            if (!hasOld) {
                return;
            }
            try (Statement st = conn.createStatement()) {
                if (!hasNew) {
                    st.executeUpdate("ALTER TABLE `" + table + "` ADD COLUMN `llm_calls` INT NULL");
                    st.executeUpdate("UPDATE `" + table + "` SET `llm_calls` = `dify_calls` WHERE `llm_calls` IS NULL");
                    log.info("Migrated {}.dify_calls to llm_calls (column added first)", table);
                } else {
                    int copied = st.executeUpdate("UPDATE `" + table + "` SET `llm_calls` = `dify_calls`"
                            + " WHERE `llm_calls` IS NULL AND `dify_calls` IS NOT NULL");
                    if (copied > 0) {
                        log.info("Backfilled {} row(s) of {}.dify_calls to llm_calls", copied, table);
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Migrating {}.dify_calls to llm_calls failed（启动继续，旧列暂不删除）: {}",
                    table, e.getMessage());
        }
    }

    /** 只清值：dify_api_key 可能残留真实凭据，置 NULL；随后由 DROP 步骤删除该列。 */
    private void clearRetiredDifyApiKey(Connection conn, String schema) {
        try {
            if (!columnExists(conn, schema, "projects", "dify_api_key")) {
                return;
            }
            try (Statement st = conn.createStatement()) {
                int cleared = st.executeUpdate(
                        "UPDATE `projects` SET `dify_api_key` = NULL WHERE `dify_api_key` IS NOT NULL");
                if (cleared > 0) {
                    log.info("Cleared {} retired projects.dify_api_key value(s)", cleared);
                }
            }
        } catch (Exception e) {
            log.warn("Clearing retired projects.dify_api_key failed（启动继续）: {}", e.getMessage());
        }
    }

    private void dropColumn(Connection conn, String schema, String table, String column) {
        try {
            if (!tableExists(conn, schema, table)) {
                log.info("Skip DROP {}.{}: table absent", table, column);
                return;
            }
            if (!columnExists(conn, schema, table, column)) {
                log.info("Skip DROP {}.{}: column absent（已幂等收敛）", table, column);
                return;
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("ALTER TABLE `" + table + "` DROP COLUMN `" + column + "`");
            }
            log.info("Dropped retired column {}.{}", table, column);
        } catch (Exception e) {
            log.warn("DROP COLUMN {}.{} failed（启动继续，下次启动重试）: {}", table, column, e.getMessage());
        }
    }

    private void dropOrphanTable(Connection conn, String schema, String table) {
        try {
            if (!tableExists(conn, schema, table)) {
                log.info("Skip DROP TABLE {}: table absent（已幂等收敛）", table);
                return;
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("DROP TABLE IF EXISTS `" + table + "`");
            }
            log.info("Dropped orphan table {}", table);
        } catch (Exception e) {
            log.warn("DROP TABLE {} failed（启动继续，下次启动重试）: {}", table, e.getMessage());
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

    private boolean tableExists(Connection conn, String schema, String table) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, table);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return true;
                }
            }
        }
        // H2（单库测试）回退：仅按表名匹配
        String fallback = "SELECT 1 FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = '" + table + "'";
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(fallback)) {
            return rs.next();
        }
    }
}
