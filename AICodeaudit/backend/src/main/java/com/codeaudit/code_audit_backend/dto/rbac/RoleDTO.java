package com.codeaudit.code_audit_backend.dto.rbac;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class RoleDTO {
    private String roleCode;
    private String roleName;
    private boolean builtIn;
    private long userCount;
}
