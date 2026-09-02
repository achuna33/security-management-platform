package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RoleCreateRequest {
    private String roleCode;
    private String roleName;
    private String description;
    /** auditor | developer | user */
    private String capability;
    /** Optional: copy menu permissions from this role code */
    private String copyFromRole;
}
