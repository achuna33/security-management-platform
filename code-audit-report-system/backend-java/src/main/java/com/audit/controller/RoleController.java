package com.audit.controller;

import com.audit.dto.PermissionDto;
import com.audit.dto.RoleCreateRequest;
import com.audit.dto.RoleDto;
import com.audit.dto.RoleUpdateRequest;
import com.audit.service.RoleService;
import com.audit.util.ActionPermissions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import com.audit.exception.ApiErrorCode;
import com.audit.exception.ApiErrorResponse;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/roles")
@PreAuthorize(ActionPermissions.CAN_MANAGE_ROLES)
public class RoleController {

    private static final Logger logger = LoggerFactory.getLogger(RoleController.class);

    private final RoleService roleService;

    public RoleController(RoleService roleService) {
        this.roleService = roleService;
    }

    @GetMapping
    public ResponseEntity<List<RoleDto>> listRoles() {
        return ResponseEntity.ok(roleService.listRoles());
    }

    @PostMapping
    public ResponseEntity<?> createRole(@RequestBody RoleCreateRequest request) {
        try {
            return ResponseEntity.status(HttpStatus.CREATED).body(roleService.createRole(request));
        } catch (IllegalArgumentException ex) {
            logger.warn("Create role failed: {}", ex.getMessage());
            return ResponseEntity.badRequest()
                    .body(ApiErrorResponse.of(ApiErrorCode.BAD_REQUEST, ex.getMessage()));
        }
    }

    @PutMapping("/{role}")
    public ResponseEntity<?> updateRole(
            @PathVariable String role,
            @RequestBody RoleUpdateRequest request) {
        try {
            return ResponseEntity.ok(roleService.updateRole(role, request));
        } catch (IllegalArgumentException ex) {
            logger.warn("Update role failed: {}", ex.getMessage());
            return ResponseEntity.badRequest()
                    .body(ApiErrorResponse.of(ApiErrorCode.BAD_REQUEST, ex.getMessage()));
        }
    }

    @DeleteMapping("/{role}")
    public ResponseEntity<?> deleteRole(@PathVariable String role) {
        try {
            roleService.deleteRole(role);
            Map<String, String> body = new HashMap<>();
            body.put("message", "角色已删除");
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException ex) {
            logger.warn("Delete role failed: {}", ex.getMessage());
            return ResponseEntity.badRequest()
                    .body(ApiErrorResponse.of(ApiErrorCode.BAD_REQUEST, ex.getMessage()));
        }
    }

    @GetMapping("/{role}/permissions")
    public ResponseEntity<?> getRolePermissions(@PathVariable String role) {
        try {
            return ResponseEntity.ok(roleService.getPermissionsByRole(role));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest()
                    .body(ApiErrorResponse.of(ApiErrorCode.BAD_REQUEST, ex.getMessage()));
        }
    }

    @PutMapping("/{role}/permissions")
    public ResponseEntity<?> assignRolePermissions(
            @PathVariable String role,
            @RequestBody List<Long> permissionIds) {
        try {
            roleService.assignPermissionsToRole(role, permissionIds);
            Map<String, String> body = new HashMap<>();
            body.put("message", "角色权限已保存");
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException ex) {
            logger.warn("Assign role permissions failed: {}", ex.getMessage());
            return ResponseEntity.badRequest()
                    .body(ApiErrorResponse.of(ApiErrorCode.BAD_REQUEST, ex.getMessage()));
        }
    }

    @PostMapping("/{role}/reset-defaults")
    public ResponseEntity<?> resetRoleDefaults(@PathVariable String role) {
        try {
            List<PermissionDto> permissions = roleService.resetRoleDefaults(role);
            return ResponseEntity.ok(permissions);
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest()
                    .body(ApiErrorResponse.of(ApiErrorCode.BAD_REQUEST, ex.getMessage()));
        }
    }

    @PostMapping("/{role}/apply-to-users")
    public ResponseEntity<?> applyRoleToUsers(@PathVariable String role) {
        try {
            int updated = roleService.applyRolePermissionsToUsers(role);
            Map<String, Object> body = new HashMap<>();
            body.put("updatedUsers", updated);
            body.put("message", "已同步 " + updated + " 个用户的菜单权限");
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest()
                    .body(ApiErrorResponse.of(ApiErrorCode.BAD_REQUEST, ex.getMessage()));
        }
    }

}
