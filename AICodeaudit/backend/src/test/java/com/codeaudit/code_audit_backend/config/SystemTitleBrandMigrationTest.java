package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.controller.UiConfigController;
import org.h2.Driver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SimpleDriverDataSource;

import java.sql.Connection;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 系统标题品牌改名：产品更名为「随影·代码审计系统」后，存量库里仍是旧默认标题的
 * ui.systemTitle 行必须跟着改，且只改旧行——管理员自定义过的标题不动，其它设置键不动。
 */
class SystemTitleBrandMigrationTest {

    private JdbcTemplate jdbc;
    private SystemTitleBrandMigration migration;
    private SimpleDriverDataSource dataSource;

    @BeforeEach
    void setUp() {
        dataSource = new SimpleDriverDataSource(new Driver(),
                "jdbc:h2:mem:system-title-brand-" + System.nanoTime() + ";MODE=MySQL;DB_CLOSE_DELAY=-1", "sa", "");
        jdbc = new JdbcTemplate(dataSource);
        jdbc.execute("CREATE TABLE system_settings ("
                + "id BIGINT AUTO_INCREMENT PRIMARY KEY,"
                + "setting_key VARCHAR(100) NOT NULL UNIQUE,"
                + "setting_value VARCHAR(1000) NOT NULL)");
        migration = new SystemTitleBrandMigration(dataSource);
    }

    @Test
    void 旧默认标题_改为新品牌名_其它设置键不动() throws Exception {
        insert(UiConfigController.SYSTEM_TITLE_KEY, SystemTitleBrandMigration.LEGACY_SYSTEM_TITLE);
        // 同值但不同键：WHERE 必须按 setting_key 限定，不能按值全表替换
        insert("notification.emailUsername", SystemTitleBrandMigration.LEGACY_SYSTEM_TITLE);

        assertEquals(1, migrate());

        assertEquals(UiConfigController.DEFAULT_SYSTEM_TITLE, title());
        assertEquals(SystemTitleBrandMigration.LEGACY_SYSTEM_TITLE, value("notification.emailUsername"));
    }

    @Test
    void 管理员自定义过的标题_一律不动() throws Exception {
        insert(UiConfigController.SYSTEM_TITLE_KEY, "内部安全审计台");

        assertEquals(0, migrate());

        assertEquals("内部安全审计台", title());
    }

    @Test
    void 重复执行幂等_第二次无行可改() throws Exception {
        insert(UiConfigController.SYSTEM_TITLE_KEY, SystemTitleBrandMigration.LEGACY_SYSTEM_TITLE);

        assertEquals(1, migrate());
        assertEquals(0, migrate());

        assertEquals(UiConfigController.DEFAULT_SYSTEM_TITLE, title());
    }

    @Test
    void 尚无该设置行的新库_不报错_留给默认值兜底() throws Exception {
        assertEquals(0, migrate());

        // 启动入口同样不抛异常（run 失败只告警）
        migration.run(null);
    }

    private void insert(String key, String value) {
        jdbc.update("INSERT INTO system_settings (setting_key, setting_value) VALUES (?, ?)", key, value);
    }

    private int migrate() throws Exception {
        try (Connection conn = dataSource.getConnection()) {
            return migration.migrate(conn);
        }
    }

    private String title() {
        return value(UiConfigController.SYSTEM_TITLE_KEY);
    }

    private String value(String key) {
        return jdbc.queryForObject("SELECT setting_value FROM system_settings WHERE setting_key = ?",
                String.class, key);
    }
}
