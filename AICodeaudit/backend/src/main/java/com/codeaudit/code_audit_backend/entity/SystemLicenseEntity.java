package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "system_license")
@EntityListeners(AuditingEntityListener.class)
public class SystemLicenseEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "license_id", nullable = false, length = 64)
    private String licenseId;

    @Column(name = "customer", nullable = false, length = 255)
    private String customer;

    @Column(name = "issued_at", length = 40)
    private String issuedAt;

    @Column(name = "expires_at", nullable = false, length = 40)
    private String expiresAt;

    @Lob
    @Column(name = "raw_content", nullable = false, columnDefinition = "LONGTEXT")
    private String rawContent;

    @Column(name = "content_hash", nullable = false, length = 64)
    private String contentHash;

    @Column(name = "last_validated_at")
    @Temporal(TemporalType.TIMESTAMP)
    private Date lastValidatedAt;

    @Column(name = "status", nullable = false, length = 20)
    private String status = "ACTIVE";

    @Column(name = "uploaded_by", length = 100)
    private String uploadedBy;

    @CreatedDate
    @Column(name = "uploaded_at", nullable = false, updatable = false)
    @Temporal(TemporalType.TIMESTAMP)
    private Date uploadedAt;
}
