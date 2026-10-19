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
 * 为 audit_tasks 补齐任务绑定制品快照字段，避免增量扫描读取项目当前制品。
 */
@Component
@Order(2)
public class AuditTaskArtifactSnapshotMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AuditTaskArtifactSnapshotMigration.class);
    private static final String ARTIFACT_INDEX_NAME = "idx_audit_tasks_project_artifact";
    private static final String BRANCH_INDEX_NAME = "idx_audit_tasks_project_branch_status_id";
    private static final String ENGINE_INDEX_NAME = "idx_audit_tasks_project_engine_status_id";
    private static final String BRANCH_ENGINE_INDEX_NAME = "idx_audit_tasks_project_branch_engine_status_id";

    private final DataSource dataSource;

    public AuditTaskArtifactSnapshotMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip audit_tasks artifact snapshot migration");
                return;
            }
            addColumnIfMissing(conn, schema, "artifact_sha256",
                    "ALTER TABLE audit_tasks ADD COLUMN artifact_sha256 VARCHAR(64) NULL "
                            + "COMMENT '任务绑定扫描制品 SHA-256 快照'");
            addColumnIfMissing(conn, schema, "artifact_size",
                    "ALTER TABLE audit_tasks ADD COLUMN artifact_size BIGINT NULL "
                            + "COMMENT '任务绑定扫描制品大小快照'");
            addColumnIfMissing(conn, schema, "branch_name",
                    "ALTER TABLE audit_tasks ADD COLUMN branch_name VARCHAR(255) NULL "
                            + "COMMENT '代码分支名称'");
            addColumnIfMissing(conn, schema, "parent_revision",
                    "ALTER TABLE audit_tasks ADD COLUMN parent_revision VARCHAR(255) NULL "
                            + "COMMENT '当前版本的父提交号'");
            addColumnIfMissing(conn, schema, "parent_task_id",
                    "ALTER TABLE audit_tasks ADD COLUMN parent_task_id BIGINT NULL "
                            + "COMMENT '当前版本对应的父扫描任务 ID'");
            if (!indexExists(conn, schema, ARTIFACT_INDEX_NAME)) {
                try (Statement st = conn.createStatement()) {
                    st.executeUpdate("CREATE INDEX " + ARTIFACT_INDEX_NAME
                            + " ON audit_tasks (project_id, artifact_sha256)");
                    log.info("Created audit_tasks index {} for artifact idempotency lookup", ARTIFACT_INDEX_NAME);
                }
            }
            if (!indexExists(conn, schema, BRANCH_INDEX_NAME)) {
                try (Statement st = conn.createStatement()) {
                    st.executeUpdate("CREATE INDEX " + BRANCH_INDEX_NAME
                            + " ON audit_tasks (project_id, branch_name, status, id)");
                    log.info("Created audit_tasks index {} for branch baseline lookup", BRANCH_INDEX_NAME);
                }
            }
            if (!indexExists(conn, schema, ENGINE_INDEX_NAME)) {
                try (Statement st = conn.createStatement()) {
                    st.executeUpdate("CREATE INDEX " + ENGINE_INDEX_NAME
                            + " ON audit_tasks (project_id, engine(32), status(32), id)");
                    log.info("Created audit_tasks index {} for engine baseline lookup", ENGINE_INDEX_NAME);
                }
            }
            if (!indexExists(conn, schema, BRANCH_ENGINE_INDEX_NAME)) {
                try (Statement st = conn.createStatement()) {
                    st.executeUpdate("CREATE INDEX " + BRANCH_ENGINE_INDEX_NAME
                            + " ON audit_tasks (project_id, branch_name(128), engine(32), status(32), id)");
                    log.info("Created audit_tasks index {} for branch+engine baseline lookup",
                            BRANCH_ENGINE_INDEX_NAME);
                }
            }
        } catch (Exception e) {
            log.debug("audit_tasks artifact snapshot migration skipped or failed: {}", e.getMessage());
        }
    }

    private void addColumnIfMissing(Connection conn, String schema, String columnName, String ddl) throws Exception {
        if (columnExists(conn, schema, columnName)) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate(ddl);
            log.info("Added audit_tasks.{} column", columnName);
        }
    }

    private boolean columnExists(Connection conn, String schema, String columnName) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'audit_tasks' "
                + "AND COLUMN_NAME = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, columnName);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private boolean indexExists(Connection conn, String schema, String indexName) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.STATISTICS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'audit_tasks' AND INDEX_NAME = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, indexName);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }
}
