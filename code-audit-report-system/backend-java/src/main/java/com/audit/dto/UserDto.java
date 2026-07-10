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
    private String email;
    private String role;
    private String status;
    private String createdAt;
    private String updatedAt;
    private List<PermissionDto> permissions;
    private List<String> allowedBusinessLines;
    private boolean allBusinessLineAccess;
}