package com.codeaudit.code_audit_backend.config;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

@Component
@Order(6)
@RequiredArgsConstructor
@Slf4j
public class ProjectFindingLifecycleMigration implements ApplicationRunner {

    private final DataSource dataSource;

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip project_findings lifecycle migration");
                return;
            }
            if (!tableExists(conn, schema)) {
                log.debug("project_findings table does not exist; skip lifecycle migration");
                return;
            }
            addColumnIfMissing(conn, schema, "last_seen_engine",
                    "ALTER TABLE project_findings ADD COLUMN last_seen_engine VARCHAR(32) NULL "
                            + "COMMENT '最近命中的扫描引擎'");
            addColumnIfMissing(conn, schema, "last_seen_branch",
                    "ALTER TABLE project_findings ADD COLUMN last_seen_branch VARCHAR(255) NULL "
                            + "COMMENT '最近命中的分支'");
            addColumnIfMissing(conn, schema, "last_absent_task_id",
                    "ALTER TABLE project_findings ADD COLUMN last_absent_task_id BIGINT NULL "
                            + "COMMENT '最近一次同范围完整扫描未命中的任务 ID'");
            addColumnIfMissing(conn, schema, "last_absent_at",
                    "ALTER TABLE project_findings ADD COLUMN last_absent_at TIMESTAMP NULL "
                            + "COMMENT '最近一次同范围完整扫描未命中的时间'");
            addColumnIfMissing(conn, schema, "absent_count",
                    "ALTER TABLE project_findings ADD COLUMN absent_count INT NOT NULL DEFAULT 0 "
                            + "COMMENT '连续同范围完整扫描未命中次数'");
            addColumnIfMissing(conn, schema, "fixed_candidate_at",
                    "ALTER TABLE project_findings ADD COLUMN fixed_candidate_at TIMESTAMP NULL "
                            + "COMMENT '进入疑似已修复状态时间'");
            addColumnIfMissing(conn, schema, "verified_fixed_at",
                    "ALTER TABLE project_findings ADD COLUMN verified_fixed_at TIMESTAMP NULL "
                            + "COMMENT '人工或策略确认修复时间'");
            // TODO-235：修复证据分级——位置快照、缺席证据、驳回记忆
            addColumnIfMissing(conn, schema, "last_seen_location",
                    "ALTER TABLE project_findings ADD COLUMN last_seen_location TEXT NULL "
                            + "COMMENT '最近一次被报出时的位置快照(JSON)'");
            addColumnIfMissing(conn, schema, "absence_evidence",
                    "ALTER TABLE project_findings ADD COLUMN absence_evidence TEXT NULL "
                            + "COMMENT '最近一次缺席的证据(JSON)'");
            addColumnIfMissing(conn, schema, "absence_dismissed_at",
                    "ALTER TABLE project_findings ADD COLUMN absence_dismissed_at TIMESTAMP NULL "
                            + "COMMENT '人工驳回疑似已修复的时间'");
            addColumnIfMissing(conn, schema, "absence_dismissed_by",
                    "ALTER TABLE project_findings ADD COLUMN absence_dismissed_by VARCHAR(64) NULL "
                            + "COMMENT '人工驳回疑似已修复的操作人'");
            addColumnIfMissing(conn, schema, "absence_dismissed_evidence",
                    "ALTER TABLE project_findings ADD COLUMN absence_dismissed_evidence VARCHAR(32) NULL "
                            + "COMMENT '驳回时的证据等级(code)'");
        } catch (Exception ex) {
            log.debug("project_findings lifecycle migration skipped or failed: {}", ex.getMessage());
        }
    }

    private void addColumnIfMissing(Connection conn, String schema, String columnName, String ddl) throws Exception {
        if (columnExists(conn, schema, columnName)) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate(ddl);
            log.info("Added project_findings.{} lifecycle column", columnName);
        }
    }

    private boolean tableExists(Connection conn, String schema) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.TABLES "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'project_findings' LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private boolean columnExists(Connection conn, String schema, String columnName) throws Exception {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'project_findings' "
                + "AND COLUMN_NAME = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, columnName);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }
}
