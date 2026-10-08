package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.EntityListeners;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.util.Date;

/**
 * 平台级审计技能开关：按 skill_id 覆盖技能清单的默认开关，全项目统一生效。
 */
@Data
@Entity
@Table(name = "audit_skill_global_config",
        uniqueConstraints = @UniqueConstraint(name = "uk_audit_skill_global", columnNames = {"skill_id"}))
@EntityListeners(AuditingEntityListener.class)
public class AuditSkillGlobalConfig {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 技能 ID（对应技能清单 manifest.id） */
    @Column(name = "skill_id", nullable = false, length = 64)
    private String skillId;

    /** 覆盖后的启用状态 */
    @Column(name = "enabled", nullable = false)
    private boolean enabled;

    @CreatedDate
    @Column(name = "created_at", updatable = false)
    private Date createdAt;

    @LastModifiedDate
    @Column(name = "updated_at")
    private Date updatedAt;
}
