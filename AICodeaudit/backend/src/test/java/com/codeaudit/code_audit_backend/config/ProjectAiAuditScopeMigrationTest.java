package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProjectAiAuditScopeMigrationTest {

    @Test
    void migratesEnabledYesToAllProjectsAndRemovesLegacyVariable() throws Exception {
        DataSource dataSource = dataSource("yes");
        createSchema(dataSource, true, "YES");

        ProjectAiAuditScopeMigration migration = new ProjectAiAuditScopeMigration(dataSource);
        migration.run(null);
        migration.run(null);

        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            assertTrue(readBoolean(statement,
                    "SELECT include_unhit_findings_in_ai_audit FROM project_configs WHERE id = 1"));
            assertTrue(readBoolean(statement,
                    "SELECT include_unhit_findings_in_ai_audit FROM project_configs WHERE id = 2"));
            assertEquals(0, readInt(statement,
                    "SELECT COUNT(*) FROM env_variables WHERE var_name = 'Hit_faile_to_ai'"));
        }
    }

    @Test
    void disabledLegacyVariableMigratesAsFalse() throws Exception {
        DataSource dataSource = dataSource("disabled");
        createSchema(dataSource, false, "YES");

        new ProjectAiAuditScopeMigration(dataSource).run(null);

        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            assertFalse(readBoolean(statement,
                    "SELECT include_unhit_findings_in_ai_audit FROM project_configs WHERE id = 1"));
            assertEquals(0, readInt(statement,
                    "SELECT COUNT(*) FROM env_variables WHERE var_name = 'Hit_faile_to_ai'"));
        }
    }

    private DataSource dataSource(String suffix) {
        DriverManagerDataSource dataSource = new DriverManagerDataSource();
        dataSource.setDriverClassName("org.h2.Driver");
        dataSource.setUrl("jdbc:h2:mem:project-ai-audit-" + suffix
                + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        dataSource.setUsername("sa");
        dataSource.setPassword("");
        return dataSource;
    }

    private void createSchema(DataSource dataSource, boolean enabled, String value) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("CREATE TABLE project_configs (id BIGINT PRIMARY KEY)");
            statement.execute("INSERT INTO project_configs (id) VALUES (1), (2)");
            statement.execute("CREATE TABLE env_variables ("
                    + "id BIGINT PRIMARY KEY, var_name VARCHAR(100), enabled BOOLEAN, var_value VARCHAR(1000))");
            statement.execute("INSERT INTO env_variables (id, var_name, enabled, var_value) VALUES "
                    + "(1, 'Hit_faile_to_ai', " + enabled + ", '" + value + "')");
        }
    }

    private boolean readBoolean(Statement statement, String sql) throws Exception {
        try (ResultSet resultSet = statement.executeQuery(sql)) {
            assertTrue(resultSet.next());
            return resultSet.getBoolean(1);
        }
    }

    private int readInt(Statement statement, String sql) throws Exception {
        try (ResultSet resultSet = statement.executeQuery(sql)) {
            assertTrue(resultSet.next());
            return resultSet.getInt(1);
        }
    }
}
