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
    /** admin | auditor | developer | user */
    private String capability;
    private boolean builtin;
    private boolean deletable;
    private long userCount;
    private long permissionCount;
    /** Whether menu permissions can be edited (false for super_admin). */
    private boolean editable;
}
