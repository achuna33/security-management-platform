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
import java.sql.ResultSet;
import java.sql.Statement;

@Component
@Order(3)
public class SecurityAgentEvidenceMetadataMigration implements ApplicationRunner {

    private static final Logger log =
            LoggerFactory.getLogger(SecurityAgentEvidenceMetadataMigration.class);

    private final DataSource dataSource;

    public SecurityAgentEvidenceMetadataMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection connection = dataSource.getConnection()) {
            createTable(connection, "security_agent_verify_jobs",
                    "CREATE TABLE security_agent_verify_jobs ("
                            + "id BIGINT PRIMARY KEY AUTO_INCREMENT, "
                            + "run_id BIGINT NOT NULL, "
                            + "project_id BIGINT NOT NULL, "
                            + "audit_task_id BIGINT NOT NULL, "
                            + "fingerprint VARCHAR(512) NOT NULL, "
                            + "module VARCHAR(32) NOT NULL, "
                            + "rule_key VARCHAR(128) NOT NULL, "
                            + "rule_version VARCHAR(32) NULL, "
                            + "query_key VARCHAR(128) NOT NULL, "
                            + "query_version VARCHAR(32) NOT NULL, "
                            + "artifact_sha256 VARCHAR(64) NULL, "
                            + "file_path VARCHAR(1024) NULL, "
                            + "line_number INT NULL, "
                            + "status VARCHAR(32) NOT NULL, "
                            + "attempt_count INT NOT NULL DEFAULT 0, "
                            + "last_error TEXT NULL, "
                            + "started_at TIMESTAMP NULL, "
                            + "completed_at TIMESTAMP NULL, "
                            + "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                            + "updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)");
            createTable(connection, "security_agent_verification_results",
                    "CREATE TABLE security_agent_verification_results ("
                            + "id BIGINT PRIMARY KEY AUTO_INCREMENT, "
                            + "job_id BIGINT NOT NULL, "
                            + "run_id BIGINT NOT NULL, "
                            + "project_id BIGINT NOT NULL, "
                            + "audit_task_id BIGINT NOT NULL, "
                            + "fingerprint VARCHAR(512) NOT NULL, "
                            + "query_key VARCHAR(128) NOT NULL, "
                            + "query_version VARCHAR(32) NOT NULL, "
                            + "status VARCHAR(32) NOT NULL, "
                            + "evidence_level VARCHAR(8) NULL, "
                            + "reason_code VARCHAR(128) NULL, "
                            + "reason TEXT NULL, "
                            + "facts_json TEXT NULL, "
                            + "path_json TEXT NULL, "
                            + "limitations_json TEXT NULL, "
                            + "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)");
            addIndex(connection, "security_agent_verify_jobs", "idx_security_agent_verify_job_run",
                    "CREATE INDEX idx_security_agent_verify_job_run "
                            + "ON security_agent_verify_jobs (run_id, id)");
            addIndex(connection, "security_agent_verify_jobs", "idx_security_agent_verify_job_project",
                    "CREATE INDEX idx_security_agent_verify_job_project "
                            + "ON security_agent_verify_jobs (project_id, created_at)");
            addIndex(connection, "security_agent_verify_jobs", "idx_security_agent_verify_job_status",
                    "CREATE INDEX idx_security_agent_verify_job_status "
                            + "ON security_agent_verify_jobs (status)");
            addIndex(connection, "security_agent_verify_jobs", "idx_security_agent_verify_job_fingerprint",
                    "CREATE INDEX idx_security_agent_verify_job_fingerprint "
                            + "ON security_agent_verify_jobs (fingerprint)");
            addIndex(connection, "security_agent_verification_results", "idx_security_agent_verify_result_job",
                    "CREATE INDEX idx_security_agent_verify_result_job "
                            + "ON security_agent_verification_results (job_id)");
            addIndex(connection, "security_agent_verification_results", "idx_security_agent_verify_result_run",
                    "CREATE INDEX idx_security_agent_verify_result_run "
                            + "ON security_agent_verification_results (run_id, id)");
            addIndex(connection, "security_agent_verification_results", "idx_security_agent_verify_result_status",
                    "CREATE INDEX idx_security_agent_verify_result_status "
                            + "ON security_agent_verification_results (status)");
            if (tableExists(connection, "security_agent_runs")) {
                addColumn(connection, "security_agent_runs", "static_candidate_count",
                        "ALTER TABLE security_agent_runs ADD COLUMN static_candidate_count "
                                + "INT NOT NULL DEFAULT 0");
                addColumn(connection, "security_agent_runs", "reviewed_candidate_count",
                        "ALTER TABLE security_agent_runs ADD COLUMN reviewed_candidate_count "
                                + "INT NOT NULL DEFAULT 0");
                addColumn(connection, "security_agent_runs", "rejected_candidate_count",
                        "ALTER TABLE security_agent_runs ADD COLUMN rejected_candidate_count "
                                + "INT NOT NULL DEFAULT 0");
                addColumn(connection, "security_agent_runs", "analysis_snapshot_json",
                        "ALTER TABLE security_agent_runs ADD COLUMN analysis_snapshot_json TEXT NULL");
            }
            if (tableExists(connection, "security_agent_findings")) {
                addColumn(connection, "security_agent_findings", "rule_version",
                        "ALTER TABLE security_agent_findings ADD COLUMN rule_version VARCHAR(32) NULL");
                addColumn(connection, "security_agent_findings", "evidence_level",
                        "ALTER TABLE security_agent_findings ADD COLUMN evidence_level VARCHAR(8) NULL");
                addColumn(connection, "security_agent_findings", "review_status",
                        "ALTER TABLE security_agent_findings ADD COLUMN review_status VARCHAR(32) NULL");
                addColumn(connection, "security_agent_findings", "review_reason",
                        "ALTER TABLE security_agent_findings ADD COLUMN review_reason TEXT NULL");
                addIndex(connection, "security_agent_findings", "idx_security_agent_finding_review",
                        "CREATE INDEX idx_security_agent_finding_review "
                                + "ON security_agent_findings (review_status)");
                addIndex(connection, "security_agent_findings", "idx_security_agent_finding_rule_version",
                        "CREATE INDEX idx_security_agent_finding_rule_version "
                                + "ON security_agent_findings (rule_key, rule_version)");
            }
        } catch (Exception error) {
            log.debug("Security Agent evidence metadata migration skipped or failed: {}",
                    error.getMessage());
        }
    }

    private void addColumn(Connection connection,
                           String table,
                           String column,
                           String ddl) throws Exception {
        if (columnExists(connection, table, column)) {
            return;
        }
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate(ddl);
            log.info("Added {}.{} column", table, column);
        }
    }

    private void createTable(Connection connection,
                             String table,
                             String ddl) throws Exception {
        if (tableExists(connection, table)) {
            return;
        }
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate(ddl);
            log.info("Created {} table", table);
        }
    }

    private void addIndex(Connection connection,
                          String table,
                          String index,
                          String ddl) throws Exception {
        if (indexExists(connection, table, index)) {
            return;
        }
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate(ddl);
            log.info("Added {} index {}", table, index);
        }
    }

    private boolean tableExists(Connection connection, String table) throws Exception {
        DatabaseMetaData metadata = connection.getMetaData();
        return exists(metadata.getTables(connection.getCatalog(), null, table, null))
                || exists(metadata.getTables(connection.getCatalog(), null, table.toUpperCase(), null));
    }

    private boolean columnExists(Connection connection, String table, String column) throws Exception {
        DatabaseMetaData metadata = connection.getMetaData();
        return exists(metadata.getColumns(connection.getCatalog(), null, table, column))
                || exists(metadata.getColumns(connection.getCatalog(), null,
                table.toUpperCase(), column.toUpperCase()));
    }

    private boolean indexExists(Connection connection, String table, String index) throws Exception {
        DatabaseMetaData metadata = connection.getMetaData();
        return indexNameExists(metadata, connection, table, index);
    }

    private boolean indexNameExists(DatabaseMetaData metadata,
                                    Connection connection,
                                    String table,
                                    String index) throws Exception {
        if (containsIndex(metadata.getIndexInfo(connection.getCatalog(), null,
                table, false, false), index)) {
            return true;
        }
        return containsIndex(metadata.getIndexInfo(connection.getCatalog(), null,
                table.toUpperCase(), false, false), index);
    }

    private boolean containsIndex(ResultSet resultSet, String index) throws Exception {
        try (ResultSet closeable = resultSet) {
            while (closeable.next()) {
                String value = closeable.getString("INDEX_NAME");
                if (index.equalsIgnoreCase(value)) {
                    return true;
                }
            }
            return false;
        }
    }

    private boolean exists(ResultSet resultSet) throws Exception {
        try (ResultSet closeable = resultSet) {
            return closeable.next();
        }
    }
}
