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
 * 将 finding_evidence.evidence_json 从旧版 TEXT 升级为 MEDIUMTEXT：证据 envelope 同时包含
 * 调用链步骤与 callGraph（制品检测链携带 mapperCallerGraph），双份内容可能超过 TEXT 64KB，
 * 报 Data truncation（同 TT-21 ai_audit_result 的扩列原因）。
 * Hibernate ddl-auto=update 对已有列类型变更不生效，故在启动时按需执行一次 ALTER。
 */
@Component
@Order(0)
public class FindingEvidenceJsonColumnMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(FindingEvidenceJsonColumnMigration.class);

    private final DataSource dataSource;

    public FindingEvidenceJsonColumnMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip finding_evidence column check");
                return;
            }
            boolean needAlter = false;
            String sql = "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS "
                    + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'finding_evidence' AND COLUMN_NAME = 'evidence_json'";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, schema);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        String dataType = rs.getString(1);
                        if (dataType != null) {
                            String t = dataType.toLowerCase(Locale.ROOT);
                            // 旧库为 text/tinytext（或更短 varchar）；已是 mediumtext/longtext 则跳过
                            boolean shortColumn = t.contains("varchar")
                                    || (t.contains("text") && !"mediumtext".equals(t) && !"longtext".equals(t));
                            if (shortColumn) {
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
                        "ALTER TABLE finding_evidence MODIFY COLUMN evidence_json MEDIUMTEXT NULL");
                log.info("Migrated finding_evidence.evidence_json to MEDIUMTEXT (was TEXT/shorter)");
            }
        } catch (Exception e) {
            log.debug("finding_evidence.evidence_json migration skipped or failed: {}", e.getMessage());
        }
    }
}
