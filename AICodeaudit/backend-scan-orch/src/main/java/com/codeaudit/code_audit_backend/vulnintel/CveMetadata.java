package com.codeaudit.code_audit_backend.vulnintel;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.Id;
import javax.persistence.Table;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "cve_metadata")
public class CveMetadata {

    @Id
    @Column(name = "cve_id", length = 32)
    private String cveId;

    @Column(name = "cvss_score")
    private Double cvssScore;

    @Column(name = "cvss_severity", length = 20)
    private String cvssSeverity;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column
    private LocalDateTime published;

    @Column
    private LocalDateTime modified;

    @Column(name = "nvd_url", length = 512)
    private String nvdUrl;

    @Column(name = "synced_at", nullable = false)
    private LocalDateTime syncedAt;
}
