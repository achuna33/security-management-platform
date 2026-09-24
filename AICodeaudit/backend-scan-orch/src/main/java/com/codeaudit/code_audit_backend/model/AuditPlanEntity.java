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
import java.time.LocalDateTime;

/**
 * S6/TODO-074：审计计划（批）——范围定义权移交后的载体（持久化）。
 * 幂等：同输入重合成 unitKey 稳定；未完结计划重入时合并新 mandatory 单元。
 */
@Data
@Entity
@Table(name = "audit_plan", indexes = {
        @Index(name = "idx_audit_plan_project", columnList = "project_id,scene")
})
public class AuditPlanEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "scene", length = 64)
    private String scene;

    /** SAST_ONLY（兼容模式，行为等价现状）/ STRUCTURED（多源合成）。 */
    @Column(name = "mode", length = 32)
    private String mode;

    /** RUNNING / COMPLETED。 */
    @Column(name = "status", length = 32)
    private String status;

    @Column(name = "total_before_cap")
    private Integer totalBeforeCap;

    @Column(name = "truncated")
    private Boolean truncated;

    @Column(name = "mandatory_count")
    private Integer mandatoryCount;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
        updatedAt = LocalDateTime.now();
    }
}
