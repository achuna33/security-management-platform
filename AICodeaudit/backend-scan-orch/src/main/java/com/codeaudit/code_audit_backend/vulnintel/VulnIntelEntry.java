package com.codeaudit.code_audit_backend.vulnintel;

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
@Table(name = "vuln_intel_entries", indexes = {
        @Index(name = "idx_vuln_intel_eco_pkg", columnList = "ecosystem,package_name"),
        @Index(name = "idx_vuln_intel_osv", columnList = "osv_id"),
        @Index(name = "idx_vuln_intel_synced_at", columnList = "ecosystem,synced_at")
}, uniqueConstraints = {
        @javax.persistence.UniqueConstraint(name = "uk_vuln_intel_entry", columnNames = {"ecosystem", "package_name", "osv_id"})
})
public class VulnIntelEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 32)
    private String ecosystem;

    @Column(name = "package_name", nullable = false, length = 512)
    private String packageName;

    @Column(name = "osv_id", nullable = false, length = 128)
    private String osvId;

    @Column(name = "cve_ids", length = 1024)
    private String cveIds;

    @Column(length = 20)
    private String severity;

    @Column(columnDefinition = "TEXT")
    private String summary;

    @Column
    private LocalDateTime published;

    @Column
    private LocalDateTime modified;

    @Column(name = "affected_versions", columnDefinition = "TEXT")
    private String affectedVersions;

    @Column(name = "details_url", length = 512)
    private String detailsUrl;

    @Column(name = "synced_at", nullable = false)
    private LocalDateTime syncedAt;

    @Column(name = "cvss_score")
    private Double cvssScore;

    @Column(name = "primary_cve", length = 32)
    private String primaryCve;
}
