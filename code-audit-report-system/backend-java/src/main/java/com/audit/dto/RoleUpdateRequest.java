package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RoleUpdateRequest {
    private String roleName;
    private String description;
    /** For custom roles only: auditor | developer | user */
    private String capability;
}
