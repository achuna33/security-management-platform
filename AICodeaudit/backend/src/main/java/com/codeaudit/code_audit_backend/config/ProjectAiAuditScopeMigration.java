package com.codeaudit.code_audit_backend.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * 将旧全局 Hit_faile_to_ai 开关迁移到每个项目的 AI 审计范围配置。
 */
@Component
@Order(1)
public class ProjectAiAuditScopeMigration implements ApplicationRunner {

    static final String LEGACY_VARIABLE_NAME = "Hit_faile_to_ai";
    static final String TARGET_COLUMN = "include_unhit_findings_in_ai_audit";

    private static final Logger log = LoggerFactory.getLogger(ProjectAiAuditScopeMigration.class);

    private final DataSource dataSource;

    public ProjectAiAuditScopeMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection connection = dataSource.getConnection()) {
            if (!tableExists(connection, "project_configs")) {
                log.debug("project_configs table is absent; skip AI audit scope migration");
                return;
            }

            ensureTargetColumn(connection);
            if (!tableExists(connection, "env_variables")) {
                return;
            }

            LegacySetting legacySetting = readLegacySetting(connection);
            if (legacySetting == null) {
                return;
            }

            boolean previousAutoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try {
                int updatedProjects = updateProjects(connection, legacySetting.includeUnhitFindings);
                int deletedVariables = deleteLegacySetting(connection);
                connection.commit();
                log.info("Migrated {}={} to {} project configs and removed {} legacy row(s)",
                        LEGACY_VARIABLE_NAME,
                        legacySetting.includeUnhitFindings ? "YES" : "NO",
                        updatedProjects,
                        deletedVariables);
            } catch (Exception e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(previousAutoCommit);
            }
        } catch (Exception e) {
            log.warn("{} migration skipped or failed: {}", LEGACY_VARIABLE_NAME, e.getMessage());
        }
    }

    private void ensureTargetColumn(Connection connection) throws Exception {
        if (columnExists(connection, "project_configs", TARGET_COLUMN)) {
            return;
        }
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate("ALTER TABLE project_configs ADD COLUMN "
                    + TARGET_COLUMN + " BOOLEAN NOT NULL DEFAULT FALSE");
            log.info("Added project_configs.{} column", TARGET_COLUMN);
        }
    }

    private LegacySetting readLegacySetting(Connection connection) throws Exception {
        String sql = "SELECT enabled, var_value FROM env_variables WHERE var_name = ?";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, LEGACY_VARIABLE_NAME);
            try (ResultSet resultSet = statement.executeQuery()) {
                if (!resultSet.next()) {
                    return null;
                }
                boolean enabled = resultSet.getBoolean("enabled") && !resultSet.wasNull();
                String value = resultSet.getString("var_value");
                return new LegacySetting(enabled && "YES".equalsIgnoreCase(trim(value)));
            }
        }
    }

    private int updateProjects(Connection connection, boolean includeUnhitFindings) throws Exception {
        String sql = "UPDATE project_configs SET " + TARGET_COLUMN + " = ?";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setBoolean(1, includeUnhitFindings);
            return statement.executeUpdate();
        }
    }

    private int deleteLegacySetting(Connection connection) throws Exception {
        try (PreparedStatement statement =
                     connection.prepareStatement("DELETE FROM env_variables WHERE var_name = ?")) {
            statement.setString(1, LEGACY_VARIABLE_NAME);
            return statement.executeUpdate();
        }
    }

    private boolean tableExists(Connection connection, String tableName) throws Exception {
        DatabaseMetaData metadata = connection.getMetaData();
        return metadataEntryExists(metadata.getTables(connection.getCatalog(), null, tableName, null))
                || metadataEntryExists(metadata.getTables(connection.getCatalog(), null,
                tableName.toUpperCase(), null));
    }

    private boolean columnExists(Connection connection, String tableName, String columnName) throws Exception {
        DatabaseMetaData metadata = connection.getMetaData();
        return metadataEntryExists(metadata.getColumns(connection.getCatalog(), null, tableName, columnName))
                || metadataEntryExists(metadata.getColumns(connection.getCatalog(), null,
                tableName.toUpperCase(), columnName.toUpperCase()));
    }

    private boolean metadataEntryExists(ResultSet resultSet) throws Exception {
        try (ResultSet closeable = resultSet) {
            return closeable.next();
        }
    }

    private String trim(String value) {
        return value == null ? "" : value.trim();
    }

    private static final class LegacySetting {
        private final boolean includeUnhitFindings;

        private LegacySetting(boolean includeUnhitFindings) {
            this.includeUnhitFindings = includeUnhitFindings;
        }
    }
}
