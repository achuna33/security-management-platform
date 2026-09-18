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

/**
 * PHP graph-diff 快照表的兼容迁移。生产库与 schema.sql 均支持重复启动。
 */
@Component
@Order(4)
public class PhpGraphSnapshotMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(PhpGraphSnapshotMigration.class);
    private final DataSource dataSource;

    public PhpGraphSnapshotMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("CREATE TABLE IF NOT EXISTS php_graph_snapshots ("
                    + "id BIGINT PRIMARY KEY AUTO_INCREMENT, "
                    + "project_id BIGINT NOT NULL, "
                    + "build_id VARCHAR(255) NOT NULL, "
                    + "analysis_run_id VARCHAR(255) NULL, "
                    + "node_count INT NOT NULL DEFAULT 0, "
                    + "edge_count INT NOT NULL DEFAULT 0, "
                    + "snapshot_json LONGTEXT NOT NULL, "
                    + "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                    + "UNIQUE KEY uk_php_graph_snapshot_project_build (project_id, build_id), "
                    + "INDEX idx_php_graph_snapshot_project_created (project_id, created_at)"
                    + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        } catch (Exception error) {
            log.warn("PHP graph snapshot migration skipped: {}", error.getMessage());
        }
    }
}
