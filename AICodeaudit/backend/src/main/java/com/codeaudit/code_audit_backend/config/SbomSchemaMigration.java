package com.codeaudit.code_audit_backend.config;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.Statement;

@Component
@Order(4)
@RequiredArgsConstructor
@Slf4j
public class SbomSchemaMigration implements ApplicationRunner {

    private final DataSource dataSource;

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection();
             Statement st = conn.createStatement()) {
            st.executeUpdate(sbomDocumentsDdl());
            st.executeUpdate(sbomComponentsDdl());
            st.executeUpdate(sbomSummaryDdl());
            log.info("SBOM schema migration completed");
        } catch (Exception ex) {
            log.debug("SBOM schema migration skipped or failed: {}", ex.getMessage());
        }
    }

    private String sbomDocumentsDdl() {
        return "CREATE TABLE IF NOT EXISTS sbom_documents ("
                + "id BIGINT PRIMARY KEY AUTO_INCREMENT,"
                + "system_id BIGINT NOT NULL,"
                + "project_id BIGINT NOT NULL,"
                + "project_version VARCHAR(128) NULL,"
                + "audit_task_id BIGINT NOT NULL,"
                + "source_type VARCHAR(32) NOT NULL DEFAULT 'SCAN',"
                + "format_type VARCHAR(32) NOT NULL DEFAULT 'CYCLONEDX_JSON',"
                + "schema_version VARCHAR(16) NOT NULL DEFAULT '1.5',"
                + "artifact_sha256 VARCHAR(64) NULL,"
                + "component_count INT NOT NULL DEFAULT 0,"
                + "vulnerability_count INT NOT NULL DEFAULT 0,"
                + "is_current BOOLEAN NOT NULL DEFAULT FALSE,"
                + "status VARCHAR(24) NOT NULL DEFAULT 'BUILDING',"
                + "raw_bom_json MEDIUMTEXT NULL,"
                + "error_message TEXT NULL,"
                + "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                + "updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,"
                + "UNIQUE KEY uk_sbom_document_task (audit_task_id),"
                + "INDEX idx_sbom_doc_project_current (project_id,is_current,status),"
                + "INDEX idx_sbom_doc_system_current (system_id,is_current,status)"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci "
                + "COMMENT='项目版本 SBOM 快照'";
    }

    private String sbomComponentsDdl() {
        return "CREATE TABLE IF NOT EXISTS sbom_components ("
                + "id BIGINT PRIMARY KEY AUTO_INCREMENT,"
                + "sbom_document_id BIGINT NOT NULL,"
                + "system_id BIGINT NOT NULL,"
                + "project_id BIGINT NOT NULL,"
                + "project_name VARCHAR(255) NULL,"
                + "project_version VARCHAR(128) NULL,"
                + "audit_task_id BIGINT NOT NULL,"
                + "ecosystem VARCHAR(32) NOT NULL,"
                + "package_name VARCHAR(255) NOT NULL,"
                + "normalized_name VARCHAR(255) NOT NULL,"
                + "group_name VARCHAR(255) NULL,"
                + "artifact_name VARCHAR(255) NULL,"
                + "version VARCHAR(128) NULL,"
                + "purl VARCHAR(512) NULL,"
                + "scope VARCHAR(32) NULL,"
                + "source_path VARCHAR(1024) NULL,"
                + "direct BOOLEAN NOT NULL DEFAULT TRUE,"
                + "version_resolved BOOLEAN NOT NULL DEFAULT TRUE,"
                + "resolution_confidence VARCHAR(16) NULL,"
                + "resolution_source VARCHAR(32) NULL,"
                + "detected_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                + "INDEX idx_sbom_component_document (sbom_document_id),"
                + "INDEX idx_sbom_component_system_search (system_id,ecosystem,normalized_name),"
                + "INDEX idx_sbom_component_project (project_id,project_version),"
                + "INDEX idx_sbom_component_package_version (ecosystem,package_name,version),"
                + "INDEX idx_sbom_component_purl (purl(191))"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci "
                + "COMMENT='SBOM 组件资产明细'";
    }

    private String sbomSummaryDdl() {
        return "CREATE TABLE IF NOT EXISTS sbom_component_vuln_summary ("
                + "id BIGINT PRIMARY KEY AUTO_INCREMENT,"
                + "sbom_component_id BIGINT NOT NULL,"
                + "vuln_count INT NOT NULL DEFAULT 0,"
                + "critical_count INT NOT NULL DEFAULT 0,"
                + "high_count INT NOT NULL DEFAULT 0,"
                + "medium_count INT NOT NULL DEFAULT 0,"
                + "low_count INT NOT NULL DEFAULT 0,"
                + "unknown_count INT NOT NULL DEFAULT 0,"
                + "reachable_vuln_count INT NOT NULL DEFAULT 0,"
                + "open_vuln_count INT NOT NULL DEFAULT 0,"
                + "max_cvss_score DOUBLE NULL,"
                + "UNIQUE KEY uk_sbom_summary_component (sbom_component_id),"
                + "INDEX idx_sbom_summary_vuln_count (vuln_count),"
                + "INDEX idx_sbom_summary_severity (critical_count,high_count)"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci "
                + "COMMENT='SBOM 组件漏洞聚合摘要'";
    }
}
