package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.rbac.GrantItemsRequest;
import com.codeaudit.code_audit_backend.dto.rbac.MenuDTO;
import com.codeaudit.code_audit_backend.dto.rbac.PermissionDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RbacAuthorizationDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RoleDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RoleSaveRequest;
import com.codeaudit.code_audit_backend.service.RbacService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/rbac")
@RequiredArgsConstructor
public class RbacController {
    private final RbacService rbacService;

    @GetMapping("/roles")
    public ResponseEntity<List<RoleDTO>> listRoles() {
        return ResponseEntity.ok(rbacService.listRoles());
    }

    @PostMapping("/roles")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:role:assign')")
    public ResponseEntity<RoleDTO> createRole(
            @RequestBody RoleSaveRequest request,
            Authentication authentication
    ) {
        String operator = authentication != null ? authentication.getName() : "system";
        return ResponseEntity.status(HttpStatus.CREATED).body(rbacService.createRole(request, operator));
    }

    @PutMapping("/roles/{roleCode}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:role:assign')")
    public ResponseEntity<RoleDTO> updateRole(
            @PathVariable String roleCode,
            @RequestBody RoleSaveRequest request,
            Authentication authentication
    ) {
        String operator = authentication != null ? authentication.getName() : "system";
        return ResponseEntity.ok(rbacService.updateRole(roleCode, request, operator));
    }

    @DeleteMapping("/roles/{roleCode}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:role:assign')")
    public ResponseEntity<Void> deleteRole(
            @PathVariable String roleCode,
            Authentication authentication
    ) {
        String operator = authentication != null ? authentication.getName() : "system";
        rbacService.deleteRole(roleCode, operator);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/menus")
    public ResponseEntity<List<MenuDTO>> listMenus() {
        return ResponseEntity.ok(rbacService.listMenus());
    }

    @GetMapping("/permissions")
    public ResponseEntity<List<PermissionDTO>> listPermissions() {
        return ResponseEntity.ok(rbacService.listPermissions());
    }

    @GetMapping("/roles/{roleCode}/authorizations")
    public ResponseEntity<RbacAuthorizationDTO> getRoleAuthorizations(@PathVariable String roleCode) {
        return ResponseEntity.ok(rbacService.getRoleAuthorization(roleCode));
    }

    @PutMapping("/roles/{roleCode}/menus")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:role:assign')")
    public ResponseEntity<RbacAuthorizationDTO> updateRoleMenus(
            @PathVariable String roleCode,
            @RequestBody GrantItemsRequest request,
            Authentication authentication
    ) {
        requireItems(request);
        String operator = authentication != null ? authentication.getName() : "system";
        return ResponseEntity.ok(rbacService.updateRoleMenus(roleCode, request.getItems(), operator));
    }

    @PutMapping("/roles/{roleCode}/permissions")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:role:assign')")
    public ResponseEntity<RbacAuthorizationDTO> updateRolePermissions(
            @PathVariable String roleCode,
            @RequestBody GrantItemsRequest request,
            Authentication authentication
    ) {
        requireItems(request);
        String operator = authentication != null ? authentication.getName() : "system";
        return ResponseEntity.ok(rbacService.updateRolePermissions(roleCode, request.getItems(), operator));
    }

    @PostMapping("/roles/{roleCode}/reset-defaults")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:role:assign')")
    public ResponseEntity<RbacAuthorizationDTO> resetRoleDefaults(
            @PathVariable String roleCode,
            Authentication authentication
    ) {
        String operator = authentication != null ? authentication.getName() : "system";
        return ResponseEntity.ok(rbacService.resetRoleDefaults(roleCode, operator));
    }

    @GetMapping("/me")
    public ResponseEntity<RbacAuthorizationDTO> getCurrentUserAuthorization(Authentication authentication) {
        if (authentication == null || authentication.getName() == null) {
            return ResponseEntity.status(401).build();
        }
        return ResponseEntity.ok(rbacService.getAuthorizationByUsername(authentication.getName()));
    }

    private void requireItems(GrantItemsRequest request) {
        if (request == null || request.getItems() == null) {
            throw new IllegalArgumentException("items 不能为空");
        }
    }
}
