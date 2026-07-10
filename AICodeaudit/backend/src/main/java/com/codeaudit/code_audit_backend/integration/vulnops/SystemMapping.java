package com.codeaudit.code_audit_backend.integration.vulnops;

import lombok.Data;

import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "system_mappings", indexes = {
        @Index(name = "idx_sm_status", columnList = "status"),
        @Index(name = "idx_sm_vuln_ops_system", columnList = "vuln_ops_system_id")
})
public class SystemMapping {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "sast_system_id", nullable = false, unique = true)
    private Long sastSystemId;

    @Column(name = "vuln_ops_system_id")
    private Long vulnOpsSystemId;

    @Column(name = "sast_system_name", nullable = false)
    private String sastSystemName;

    @Column(name = "sast_business_line")
    private String sastBusinessLine;

    @Column(name = "sast_system_owner")
    private String sastSystemOwner;

    @Column(name = "match_score")
    private Integer matchScore;

    @Column(name = "match_basis", length = 64)
    private String matchBasis;

    @Column(nullable = false, length = 32)
    private String status = SystemMappingStatus.PENDING.getCode();

    @Column(name = "sync_enabled", nullable = false)
    private Boolean syncEnabled = Boolean.TRUE;

    @Column(name = "last_sync_at")
    private LocalDateTime lastSyncAt;

    @Column(name = "last_sync_error", columnDefinition = "TEXT")
    private String lastSyncError;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt = LocalDateTime.now();
}
