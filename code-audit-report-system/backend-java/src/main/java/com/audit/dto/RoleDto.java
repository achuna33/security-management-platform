package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RoleDto {
    private String roleCode;
    private String roleName;
    private String description;
    private long userCount;
    private long permissionCount;
    private boolean editable;
}
