package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PrePersist;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import javax.persistence.Version;
import java.time.LocalDateTime;

/** S6/TODO-074：计划单元（planId 关联；origins 多源 CSV 并记）。 */
@Data
@Entity
@Table(name = "audit_plan_unit", uniqueConstraints = {
        @UniqueConstraint(name = "uk_audit_plan_unit_hash", columnNames = {"plan_id", "unit_key_hash"})
}, indexes = {
        @Index(name = "idx_audit_plan_unit_plan", columnList = "plan_id"),
        @Index(name = "idx_audit_plan_unit_key", columnList = "plan_id,unit_key"),
        @Index(name = "idx_audit_plan_unit_mandatory", columnList = "plan_id,mandatory")
})
public class AuditPlanUnitEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "plan_id", nullable = false)
    private Long planId;

    @Column(name = "unit_key", nullable = false, length = 512)
    private String unitKey;

    /** 多来源并记（逗号分隔的 AuditPlanOrigin 名）。 */
    @Column(name = "origins", length = 256)
    private String origins;

    @Column(name = "mandatory", nullable = false)
    private boolean mandatory;

    @Column(name = "priority")
    private Double priority;

    @Column(name = "depth", length = 16)
    private String depth;

    /** PENDING / DISPATCHED / AUDITED / SKIPPED。 */
    @Column(name = "status", length = 16)
    private String status;

    @Column(name = "evidence_json", columnDefinition = "TEXT")
    private String evidenceJson;

    @Column(name = "unit_key_hash", length = 64)
    private String unitKeyHash;
    @Column(name = "scope_json", columnDefinition = "LONGTEXT")
    private String scopeJson;
    @Column(name = "v2_execution_state", length = 24)
    private String v2ExecutionState;
    @Column(name = "semantic_coverage", length = 24)
    private String semanticCoverage;
    @Column(name = "attempt_no")
    private Integer attemptNo;
    @Version
    @Column(name = "version", columnDefinition = "bigint default 0")
    private Long version = 0L;
    @Column(name = "lease_owner", length = 128)
    private String leaseOwner;
    @Column(name = "lease_until")
    private LocalDateTime leaseUntil;
    @Column(name = "lease_epoch")
    private Long leaseEpoch;
    @Column(name = "attempt_deadline")
    private LocalDateTime attemptDeadline;
    @Column(name = "current_assessment_id")
    private Long currentAssessmentId;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }
}
