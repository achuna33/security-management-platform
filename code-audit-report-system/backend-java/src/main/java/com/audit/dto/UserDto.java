package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class UserDto {
    private Long id;
    private String username;
    private String employeeNo;
    private String email;
    private String role;
    private String capability;
    private String status;
    private boolean forcePasswordChange;
    private String createdAt;
    private String updatedAt;
    private List<PermissionDto> permissions;
    private List<String> allowedBusinessLines;
    private boolean allBusinessLineAccess;
}
