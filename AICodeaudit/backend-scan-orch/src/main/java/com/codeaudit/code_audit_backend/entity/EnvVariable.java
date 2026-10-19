package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

/**
 * 环境变量实体类
 */
@Data
@Entity
@Table(name = "env_variables")
@EntityListeners(AuditingEntityListener.class)
public class EnvVariable {

    /** 读取端脱敏占位符：编辑表单原样提交该值时视为"不修改原值"。 */
    public static final String MASKED_VALUE = "【系统密钥，不予显示】";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 变量名（全局唯一） */
    @Column(name = "var_name", nullable = false, unique = true, length = 100)
    private String varName;

    /** 变量描述 */
    @Column(name = "var_description", length = 500)
    private String varDescription;

    /** 变量值（支持长文本，如 AI 审计提示词模板） */
    @Column(name = "var_value", nullable = false, columnDefinition = "MEDIUMTEXT")
    private String varValue;

    /**
     * 值类型：STRING / JSON / LIST
     */
    @Column(name = "var_type", nullable = false, length = 20)
    private String varType = "STRING";

    /** 是否启用 */
    @Column(name = "enabled", nullable = false)
    private boolean enabled = true;

    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}
