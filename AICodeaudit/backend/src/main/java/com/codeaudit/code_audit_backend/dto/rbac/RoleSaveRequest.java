package com.codeaudit.code_audit_backend.dto.rbac;

import lombok.Data;

@Data
public class RoleSaveRequest {
    private String roleCode;
    private String roleName;
    private String copyFromRoleCode;
}
