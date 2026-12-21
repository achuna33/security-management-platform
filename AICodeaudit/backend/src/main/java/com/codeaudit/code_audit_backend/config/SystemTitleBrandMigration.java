package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.controller.UiConfigController;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

/**
 * 系统标题品牌改名迁移：产品更名为「随影·代码审计系统」，把存量库里仍是旧默认标题
 * 「代码审计系统」的 ui.systemTitle 行改为新默认值（{@link UiConfigController#DEFAULT_SYSTEM_TITLE}）。
 *
 * <p>为什么必须动数据：{@code SystemSettingServiceImpl#getSettingByKey} 首次读取即把默认值落库，
 * 已部署实例的 ui.systemTitle 早已是旧行——只改代码默认值，登录页 / 侧边栏 / 标签页仍是旧名。
 * 只改恰好等于旧默认名的行，管理员自定义过的标题一律不动。
 * 幂等：改完后不再命中旧名，重启只处理仍是旧名的行。</p>
 *
 * <p>与 {@link PatrolConclusionCanonicalMigration} 同模式：ApplicationRunner + 原生 JDBC，
 * 失败只告警不阻断启动。</p>
 */
@Component
@Order(1)
public class SystemTitleBrandMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(SystemTitleBrandMigration.class);

    /** 改名前的默认系统标题。 */
    static final String LEGACY_SYSTEM_TITLE = "代码审计系统";

    private final DataSource dataSource;

    public SystemTitleBrandMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            int renamed = migrate(conn);
            if (renamed > 0) {
                log.info("系统标题已由旧默认名改为新品牌名（存量修复，幂等）={} 行", renamed);
            }
        } catch (Exception e) {
            log.warn("system title brand migration skipped or failed: {}", e.getMessage());
        }
    }

    /** 改名并返回更新行数；只碰等于旧默认名的 ui.systemTitle 行。 */
    int migrate(Connection conn) throws SQLException {
        String sql = "UPDATE system_settings SET setting_value = ? WHERE setting_key = ? AND setting_value = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, UiConfigController.DEFAULT_SYSTEM_TITLE);
            ps.setString(2, UiConfigController.SYSTEM_TITLE_KEY);
            ps.setString(3, LEGACY_SYSTEM_TITLE);
            return ps.executeUpdate();
        }
    }
}
