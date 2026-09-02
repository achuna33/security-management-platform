package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "sbom_documents",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_sbom_document_task", columnNames = "audit_task_id")
        },
        indexes = {
                @Index(name = "idx_sbom_doc_project_current", columnList = "project_id,is_current,status"),
                @Index(name = "idx_sbom_doc_system_current", columnList = "system_id,is_current,status")
        })
public class SbomDocument {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "system_id", nullable = false)
    private Long systemId;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "project_version", length = 128)
    private String projectVersion;

    @Column(name = "audit_task_id", nullable = false)
    private Long auditTaskId;

    @Column(name = "source_type", nullable = false, length = 32)
    private String sourceType = "SCAN";

    @Column(name = "format_type", nullable = false, length = 32)
    private String formatType = "CYCLONEDX_JSON";

    @Column(name = "schema_version", nullable = false, length = 16)
    private String schemaVersion = "1.5";

    @Column(name = "artifact_sha256", length = 64)
    private String artifactSha256;

    @Column(name = "component_count", nullable = false)
    private Integer componentCount = 0;

    @Column(name = "vulnerability_count", nullable = false)
    private Integer vulnerabilityCount = 0;

    @Column(name = "is_current", nullable = false)
    private Boolean currentSnapshot = Boolean.FALSE;

    @Column(nullable = false, length = 24)
    private String status = "BUILDING";

    @Column(name = "raw_bom_json", columnDefinition = "MEDIUMTEXT")
    private String rawBomJson;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt = LocalDateTime.now();

    @PreUpdate
    protected void onUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
