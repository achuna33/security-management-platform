package com.codeaudit.code_audit_backend.model;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Data;
import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "users")
public class User {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id; // 用户ID

    @Column(nullable = false, unique = true)
    private String username; // 用户名

    @Column(nullable = false)
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    private String password; // 密码

    @Column(nullable = false, unique = true)
    private String email; // 邮箱

    @Column(nullable = false)
    @Enumerated(EnumType.STRING)
    private UserRole role; // 兼容历史数据的内置角色

    @Column(name = "role_code", length = 50)
    private String roleCode; // 实际 RBAC 角色编码，支持动态角色

    @Column(nullable = false)
    @Enumerated(EnumType.STRING)
    private UserStatus status = UserStatus.active; // 用户状态

    @Column(name = "create_time", nullable = false, updatable = false)
    private LocalDateTime createTime = LocalDateTime.now(); // 创建时间

    @Column(name = "update_time", nullable = false)
    private LocalDateTime updateTime = LocalDateTime.now(); // 更新时间

    /** 界面皮肤偏好：default-light / default-dark / soft-light */
    @Column(name = "ui_skin", length = 32)
    private String uiSkin;

    public enum UserRole {
        super_admin,
        user, admin
    }

    public enum UserStatus {
        active, inactive, locked
    }

    @PreUpdate
    protected void onUpdate() {
        updateTime = LocalDateTime.now();
    }
}
