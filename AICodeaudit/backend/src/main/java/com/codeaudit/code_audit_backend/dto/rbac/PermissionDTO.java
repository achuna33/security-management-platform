package com.codeaudit.code_audit_backend.dto.rbac;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class PermissionDTO {
    private String permissionCode;
    private String permissionName;
}
