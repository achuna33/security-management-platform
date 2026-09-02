package com.codeaudit.code_audit_backend.dto;

import lombok.Data;
import java.time.LocalDateTime;
import java.util.List;

@Data
public class LoginResponseDTO {
    private Long userId;
    private String username;
    private String email;
    private String role;
    private String roleCode;
    private String status;
    private LocalDateTime loginTime;
    private String token;
    private List<String> menus;
    private List<String> permissions;
}
