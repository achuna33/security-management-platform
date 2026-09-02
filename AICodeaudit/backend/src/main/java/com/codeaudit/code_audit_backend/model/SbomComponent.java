package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.Table;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "sbom_components", indexes = {
        @Index(name = "idx_sbom_component_document", columnList = "sbom_document_id"),
        @Index(name = "idx_sbom_component_system_search",
                columnList = "system_id,ecosystem,normalized_name"),
        @Index(name = "idx_sbom_component_project", columnList = "project_id,project_version"),
        @Index(name = "idx_sbom_component_package_version", columnList = "ecosystem,package_name,version")
})
public class SbomComponent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "sbom_document_id", nullable = false)
    private Long sbomDocumentId;

    @Column(name = "system_id", nullable = false)
    private Long systemId;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "project_name", length = 255)
    private String projectName;

    @Column(name = "project_version", length = 128)
    private String projectVersion;

    @Column(name = "audit_task_id", nullable = false)
    private Long auditTaskId;

    @Column(nullable = false, length = 32)
    private String ecosystem;

    @Column(name = "package_name", nullable = false, length = 255)
    private String packageName;

    @Column(name = "normalized_name", nullable = false, length = 255)
    private String normalizedName;

    @Column(name = "group_name", length = 255)
    private String groupName;

    @Column(name = "artifact_name", length = 255)
    private String artifactName;

    @Column(length = 128)
    private String version;

    @Column(length = 512)
    private String purl;

    @Column(length = 32)
    private String scope;

    @Column(name = "source_path", length = 1024)
    private String sourcePath;

    @Column(nullable = false)
    private Boolean direct = Boolean.TRUE;

    @Column(name = "version_resolved", nullable = false)
    private Boolean versionResolved = Boolean.TRUE;

    @Column(name = "resolution_confidence", length = 16)
    private String resolutionConfidence;

    @Column(name = "resolution_source", length = 32)
    private String resolutionSource;

    @Column(name = "detected_time", nullable = false)
    private LocalDateTime detectedTime = LocalDateTime.now();
}
