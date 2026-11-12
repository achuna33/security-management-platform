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
 * 巡检轨道三态开关落地迁移（TODO-191 双轨道默认接线）：
 * project_configs.ai_audit_entry_patrol_enabled 旧列为 NOT NULL DEFAULT 0，叠加实体默认
 * false 与 DTO 归一化 false，使 EntryPatrolAutoListener「NULL 继承 aiAuditEnabled」的
 * 产品语义成为死代码——开启 AI 审计的项目从未默认获得入口巡检。
 *
 * <p>本迁移把列改为 NULL DEFAULT NULL，并把存量 0 值归位 NULL。前端从未暴露该开关
 * （全库无引用），存量 0 均为系统默认而非用户显式关闭，归位安全；显式 TRUE/FALSE
 * 经配置 API 写入后不再被触碰。归位与 ALTER 捆绑执行，保证一次性：列已可空则整体
 * 跳过（幂等），后续用户显式 FALSE 不会被重启翻转。
 *
 * <p>（实体侧已声明可空三态，但 Hibernate ddl-auto=update 不修改已有列定义，
 * 旧库需启动时按需执行一次 ALTER，与 {@link AiAuditResultColumnMigration} 同模式。）
 */
@Component
@Order(1)
public class EntryPatrolFlagInheritMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(EntryPatrolFlagInheritMigration.class);

    private final DataSource dataSource;

    public EntryPatrolFlagInheritMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip entry patrol flag migration");
                return;
            }
            if (!needAlter(conn, schema)) {
                return;
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("ALTER TABLE project_configs "
                        + "MODIFY COLUMN ai_audit_entry_patrol_enabled TINYINT(1) NULL DEFAULT NULL");
                int inherited = st.executeUpdate("UPDATE project_configs "
                        + "SET ai_audit_entry_patrol_enabled = NULL WHERE ai_audit_entry_patrol_enabled = 0");
                log.info("入口巡检开关已迁移为三态继承（列改可空，系统默认 0 归位 NULL={} 行）", inherited);
            }
        } catch (Exception e) {
            log.warn("entry patrol flag inherit migration skipped or failed: {}", e.getMessage());
        }
    }

    private boolean needAlter(Connection conn, String schema) throws Exception {
        String sql = "SELECT IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'project_configs' "
                + "AND COLUMN_NAME = 'ai_audit_entry_patrol_enabled'";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && "NO".equalsIgnoreCase(rs.getString(1));
            }
        }
    }
}
