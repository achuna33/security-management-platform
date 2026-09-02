package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.rbac.MenuDTO;
import com.codeaudit.code_audit_backend.dto.rbac.PermissionDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RbacAuthorizationDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RoleDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RoleSaveRequest;
import com.codeaudit.code_audit_backend.model.User;

import java.util.List;
import java.util.Set;

public interface RbacService {
    List<RoleDTO> listRoles();
    RoleDTO createRole(RoleSaveRequest request, String operatorUsername);
    RoleDTO updateRole(String roleCode, RoleSaveRequest request, String operatorUsername);
    void deleteRole(String roleCode, String operatorUsername);
    List<MenuDTO> listMenus();
    List<PermissionDTO> listPermissions();
    RbacAuthorizationDTO getRoleAuthorization(String roleCode);
    RbacAuthorizationDTO updateRoleMenus(String roleCode, List<String> menuKeys, String operatorUsername);
    RbacAuthorizationDTO updateRolePermissions(String roleCode, List<String> permissionCodes, String operatorUsername);
    RbacAuthorizationDTO resetRoleDefaults(String roleCode, String operatorUsername);
    RbacAuthorizationDTO getAuthorizationByUsername(String username);
    RbacAuthorizationDTO getAuthorizationByUser(User user);
    Set<String> getGrantedAuthoritiesByUsername(String username);
    Set<String> getGrantedAuthoritiesByUser(User user);
    Set<String> getGrantedAuthoritiesByRoleCode(String roleCode);
}
