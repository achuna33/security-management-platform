package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class UserProfileDTO {
    private Long id;
    private String username;
    private String email;
    private String role;
    private String roleCode;
    private String status;
    private String uiSkin;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
