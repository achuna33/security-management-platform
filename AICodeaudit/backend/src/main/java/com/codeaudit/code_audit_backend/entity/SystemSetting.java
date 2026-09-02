package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "system_settings")
@EntityListeners(AuditingEntityListener.class)
public class SystemSetting {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * 设置键名
     */
    @Column(name = "setting_key", nullable = false, unique = true, length = 100)
    private String settingKey;

    /**
     * 设置值
     */
    @Column(name = "setting_value", nullable = false, length = 1000)
    private String settingValue;

    /**
     * 设置描述
     */
    @Column(name = "description", length = 500)
    private String description;

    /**
     * 设置类型
     */
    @Column(name = "setting_type", nullable = false, length = 50)
    private String settingType;

    /**
     * 是否启用
     */
    @Column(name = "enabled", nullable = false)
    private boolean enabled = true;

    /**
     * 创建时间
     */
    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    /**
     * 更新时间
     */
    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}