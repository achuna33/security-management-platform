package com.codeaudit.code_audit_backend.model;

import lombok.Data;
import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "audit_unit_assessment", uniqueConstraints = {
        @UniqueConstraint(name = "uk_assessment_attempt", columnNames = {"plan_unit_id", "attempt_no"}),
        @UniqueConstraint(name = "uk_assessment_key", columnNames = {"assessment_key"})
}, indexes = {
        @Index(name = "idx_assessment_project_plan", columnList = "project_id,plan_id")
})
public class AuditUnitAssessmentEntity {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(name = "project_id", nullable = false)
    private Long projectId;
    @Column(name = "plan_id", nullable = false)
    private Long planId;
    @Column(name = "plan_unit_id", nullable = false)
    private Long planUnitId;
    @Column(name = "attempt_no", nullable = false)
    private int attemptNo;
    @Column(name = "contract_version", nullable = false)
    private int contractVersion = 2;
    @Column(name = "run_fingerprint", nullable = false, length = 64)
    private String runFingerprint;
    @Column(name = "assessment_key", nullable = false, length = 64)
    private String assessmentKey;
    @Column(name = "assessment_json", nullable = false, columnDefinition = "LONGTEXT", updatable = false)
    private String assessmentJson;
    @Column(name = "publication_json", nullable = false, columnDefinition = "LONGTEXT")
    private String publicationJson;
    @Version
    private Long version = 0L;
    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt = LocalDateTime.now();
}
