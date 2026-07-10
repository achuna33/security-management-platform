package com.codeaudit.code_audit_backend.dto.rbac;

import lombok.Data;

import java.util.List;

@Data
public class RbacAuthorizationDTO {
    private String roleCode;
    private List<String> menus;
    private List<String> permissions;
}
