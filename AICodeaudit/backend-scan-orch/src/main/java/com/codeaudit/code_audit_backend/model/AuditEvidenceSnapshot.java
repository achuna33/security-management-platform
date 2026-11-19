package com.codeaudit.code_audit_backend.model;

import lombok.Data;
import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "audit_evidence_snapshot", uniqueConstraints = {
        @UniqueConstraint(name = "uk_audit_snapshot_key", columnNames = {"project_id", "snapshot_key"})
}, indexes = {
        @Index(name = "idx_audit_snapshot_project_task", columnList = "project_id,scan_task_id")
})
public class AuditEvidenceSnapshot {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(name = "project_id", nullable = false)
    private Long projectId;
    @Column(name = "scan_task_id")
    private Long scanTaskId;
    @Column(name = "contract_version", nullable = false)
    private int contractVersion = 2;
    @Column(nullable = false, length = 24)
    private String state;
    @Column(name = "artifact_ref", nullable = false, length = 2048)
    private String artifactRef;
    @Column(name = "artifact_sha256", nullable = false, length = 64)
    private String artifactSha256;
    @Column(name = "snapshot_key", nullable = false, length = 64)
    private String snapshotKey;
    @Column(name = "facts_digest", nullable = false, length = 64)
    private String factsDigest;
    @Column(name = "inventory_version", nullable = false, length = 128)
    private String inventoryVersion = "entry-variant/2";
    @Column(name = "extractor_version", nullable = false, length = 128)
    private String extractorVersion = "source-and-worker/2";
    @Column(name = "inventory_completeness", nullable = false, length = 24)
    private String inventoryCompleteness;
    @Column(name = "manifest_json", nullable = false, columnDefinition = "LONGTEXT")
    private String manifestJson;
    @Column(name = "entries_json", nullable = false, columnDefinition = "LONGTEXT")
    private String entriesJson;
    @Column(name = "facts_json", nullable = false, columnDefinition = "LONGTEXT")
    private String factsJson;
    @Column(name = "debts_json", nullable = false, columnDefinition = "LONGTEXT")
    private String debtsJson;
    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();
}
