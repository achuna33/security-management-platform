package com.codeaudit.code_audit_backend.security;

import lombok.Getter;

import java.time.LocalDateTime;

/**
 * 不含密码的用户快照，供认证与当前用户解析复用，避免热路径重复查库。
 */
@Getter
final class CachedUserSnapshot {

    private final Long id;
    private final String username;
    private final String email;
    private final String role;
    private final String status;
    private final String uiSkin;
    private final LocalDateTime createTime;
    private final LocalDateTime updateTime;
    private final String roleCode;

    private CachedUserSnapshot(Long id, String username, String email, String role, String status,
                               String uiSkin, LocalDateTime createTime, LocalDateTime updateTime,
                               String roleCode) {
        this.id = id;
        this.username = username;
        this.email = email;
        this.role = role;
        this.status = status;
        this.uiSkin = uiSkin;
        this.createTime = createTime;
        this.updateTime = updateTime;
        this.roleCode = roleCode;
    }

    static CachedUserSnapshot of(Long id, String username, String email, String role, String status,
                                 String uiSkin, LocalDateTime createTime, LocalDateTime updateTime,
                                 String roleCode) {
        return new CachedUserSnapshot(id, username, email, role, status, uiSkin, createTime, updateTime, roleCode);
    }
}
