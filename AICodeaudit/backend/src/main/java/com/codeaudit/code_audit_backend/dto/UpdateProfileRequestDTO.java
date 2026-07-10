package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class UpdateProfileRequestDTO {
    private String username;
    private String email;
}
