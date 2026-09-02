package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

/**
 * 项目级审计技能配置：按 (project_id, skill_id) 覆盖技能清单的默认开关。
 */
@Data
@Entity
@Table(name = "project_skill_config",
        uniqueConstraints = @UniqueConstraint(name = "uk_project_skill", columnNames = {"project_id", "skill_id"}))
@EntityListeners(AuditingEntityListener.class)
public class ProjectSkillConfig {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 项目 ID */
    @Column(name = "project_id", nullable = false)
    private Long projectId;

    /** 技能 ID（对应技能清单 manifest.id） */
    @Column(name = "skill_id", nullable = false, length = 64)
    private String skillId;

    /** 覆盖后的启用状态 */
    @Column(name = "enabled", nullable = false)
    private boolean enabled;

    /** 技能参数化预留（JSON） */
    @Column(name = "params_json", columnDefinition = "MEDIUMTEXT")
    private String paramsJson;

    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}
