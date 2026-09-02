package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.Lob;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "artifact_manifest_cache",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_artifact_manifest_sha_profile",
                columnNames = {"artifact_sha256", "profile_key"}),
        indexes = {
                @Index(name = "idx_artifact_manifest_updated_at", columnList = "updated_at")
        })
public class ArtifactManifestCache {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "artifact_sha256", nullable = false, length = 64)
    private String artifactSha256;

    @Column(name = "profile_key", nullable = false, length = 64)
    private String profileKey;

    @Lob
    @Column(name = "manifest_payload", nullable = false, columnDefinition = "LONGBLOB")
    private byte[] manifestPayload;

    @Column(name = "entry_count", nullable = false)
    private Integer entryCount;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt = LocalDateTime.now();
}
