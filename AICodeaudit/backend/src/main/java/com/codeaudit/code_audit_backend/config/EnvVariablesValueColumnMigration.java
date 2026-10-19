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
 * 将 env_variables.var_value 从旧版 VARCHAR(1000) 升级为 MEDIUMTEXT，避免保存长提示词等时报 DataException。
 * Hibernate ddl-auto=update 对已有列类型变更可能不生效，故在启动时按需执行一次 ALTER。
 */
@Component
@Order(0)
public class EnvVariablesValueColumnMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(EnvVariablesValueColumnMigration.class);

    private final DataSource dataSource;

    public EnvVariablesValueColumnMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip env_variables column check");
                return;
            }
            boolean needAlter = false;
            String sql = "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS "
                    + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'env_variables' AND COLUMN_NAME = 'var_value'";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, schema);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        String dataType = rs.getString(1);
                        if (dataType != null) {
                            String t = dataType.toLowerCase(Locale.ROOT);
                            // 旧库多为 varchar(1000)；tinytext 仅 255 字节也需升级
                            if (t.contains("varchar") || "char".equals(t) || "tinytext".equals(t)) {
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
                st.executeUpdate(
                        "ALTER TABLE env_variables MODIFY COLUMN var_value MEDIUMTEXT NOT NULL COMMENT '变量值'");
                log.info("Migrated env_variables.var_value to MEDIUMTEXT (was short varchar)");
            }
        } catch (Exception e) {
            log.debug("env_variables.var_value migration skipped or failed: {}", e.getMessage());
        }
    }
}
