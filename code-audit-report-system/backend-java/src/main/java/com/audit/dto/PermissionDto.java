package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class PermissionDto {
    private Long id;
    private String name;
    private String code;
    private String path;
    private String parentCode;
    private Integer orderNum;
    private String icon;
    private boolean hasPermission; // 用于前端显示用户是否拥有该权限
}
