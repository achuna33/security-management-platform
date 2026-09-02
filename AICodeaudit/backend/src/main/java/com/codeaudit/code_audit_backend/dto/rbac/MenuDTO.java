package com.codeaudit.code_audit_backend.dto.rbac;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class MenuDTO {
    private String menuKey;
    private String menuName;
    private String parentKey;
    private String path;
}
