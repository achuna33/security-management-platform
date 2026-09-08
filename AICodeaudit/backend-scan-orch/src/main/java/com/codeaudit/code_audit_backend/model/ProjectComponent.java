package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.JoinColumn;
import javax.persistence.ManyToOne;
import javax.persistence.Table;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "project_components", indexes = {
        @Index(name = "idx_pc_project_task", columnList = "project_id,audit_task_id")
})
public class ProjectComponent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne
    @JoinColumn(name = "audit_task_id", nullable = false)
    private AuditTask auditTask;

    @Column(nullable = false, length = 32)
    private String ecosystem;

    @Column(name = "package_name", nullable = false, length = 255)
    private String packageName;

    @Column(length = 64)
    private String version;

    @Column(length = 32)
    private String scope;

    @Column(name = "source_path", length = 512)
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
