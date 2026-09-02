package com.audit.controller;

import com.audit.dto.PermissionBundleDto;
import com.audit.dto.PermissionDto;
import com.audit.dto.PermissionExpansionPreviewDto;
import com.audit.model.Permission;
import com.audit.model.User;
import com.audit.service.PermissionExpansionService;
import com.audit.service.PermissionService;
import com.audit.service.UserService;
import com.audit.util.RoleConstants;
import com.audit.util.ActionPermissions;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/permissions")
@PreAuthorize(ActionPermissions.CAN_MANAGE_ROLES)
public class PermissionController {
    private static final Logger logger = LoggerFactory.getLogger(PermissionController.class);
    
    @Autowired
    private PermissionService permissionService;
    
    @Autowired
    private UserService userService;

    @Autowired
    private PermissionExpansionService permissionExpansionService;
    
    @GetMapping("/bundles")
    public ResponseEntity<List<PermissionBundleDto>> listPermissionBundles() {
        return ResponseEntity.ok(permissionExpansionService.listBundles());
    }

    @PostMapping("/expand-preview")
    public ResponseEntity<PermissionExpansionPreviewDto> previewExpansion(
            @RequestBody List<Long> permissionIds) {
        return ResponseEntity.ok(permissionExpansionService.previewExpansion(permissionIds));
    }
    
    // 获取所有权限
    @GetMapping
    public ResponseEntity<List<PermissionDto>> getAllPermissions() {
        List<Permission> permissions = permissionService.getAllPermissions();
        List<PermissionDto> permissionDtos = permissions.stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        return new ResponseEntity<>(permissionDtos, HttpStatus.OK);
    }
    
    // 根据用户ID获取用户拥有的权限
    @GetMapping("/user/{userId}")
    public ResponseEntity<List<PermissionDto>> getPermissionsByUserId(@PathVariable Long userId) {
        User user = userService.getUserById(userId)
                .orElseThrow(() -> new RuntimeException("User not found"));

        List<Permission> allPermissions = permissionService.getAllPermissions();
        List<Permission> userPermissions = permissionService.getPermissionsByUserId(userId);
        Set<Long> userPermissionIds = userPermissions.stream()
                .map(Permission::getId)
                .collect(Collectors.toSet());
        boolean allAccess = RoleConstants.SUPER_ADMIN.equalsIgnoreCase(user.getRole());

        // 转换为DTO并标记用户是否拥有该权限
        List<PermissionDto> permissionDtos = allPermissions.stream()
                .map(permission -> {
                    PermissionDto dto = convertToDto(permission);
                    dto.setHasPermission(allAccess || userPermissionIds.contains(permission.getId()));
                    return dto;
                })
                .collect(Collectors.toList());

        return new ResponseEntity<>(permissionDtos, HttpStatus.OK);
    }
    
    // 分配权限给用户
    @PostMapping("/assign/{userId}")
    public ResponseEntity<?> assignPermissionsToUser(@PathVariable Long userId, @RequestBody List<Long> permissionIds) {
        try {
            User user = userService.getUserById(userId)
                    .orElseThrow(() -> new RuntimeException("User not found"));
            
            permissionService.assignPermissionsToUser(user, permissionIds);
            return new ResponseEntity<>("Permissions assigned successfully", HttpStatus.OK);
        } catch (RuntimeException e) {
            logger.error("Failed to assign permissions to user with ID: {}. Error: {}", userId, e.getMessage());
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }
    
    // 转换为DTO
    private PermissionDto convertToDto(Permission permission) {
        PermissionDto dto = new PermissionDto();
        dto.setId(permission.getId());
        dto.setName(permission.getName());
        dto.setCode(permission.getCode());
        dto.setPath(permission.getPath());
        dto.setParentCode(permission.getParentCode());
        dto.setOrderNum(permission.getOrderNum());
        dto.setIcon(permission.getIcon());
        return dto;
    }
}
