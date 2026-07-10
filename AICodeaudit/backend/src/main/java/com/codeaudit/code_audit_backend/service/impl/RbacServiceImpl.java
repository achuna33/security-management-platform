package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.RbacDefaults;
import com.codeaudit.code_audit_backend.dto.rbac.MenuDTO;
import com.codeaudit.code_audit_backend.dto.rbac.PermissionDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RbacAuthorizationDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RoleDTO;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.security.AuthCacheInvalidator;
import com.codeaudit.code_audit_backend.security.RbacRoleCodes;
import com.codeaudit.code_audit_backend.service.RbacService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class RbacServiceImpl implements RbacService {
    private final RoleRepository roleRepository;
    private final MenuRepository menuRepository;
    private final PermissionRepository permissionRepository;
    private final RoleMenuRepository roleMenuRepository;
    private final RolePermissionRepository rolePermissionRepository;
    private final RolePermissionAuditLogRepository auditLogRepository;
    private final UserRepository userRepository;
    private final AuthCacheInvalidator authCacheInvalidator;

    @Override
    public List<RoleDTO> listRoles() {
        return roleRepository.findByEnabledTrueOrderByIdAsc()
                .stream()
                .map(role -> new RoleDTO(role.getRoleCode(), role.getRoleName()))
                .collect(Collectors.toList());
    }

    @Override
    public List<MenuDTO> listMenus() {
        return menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc().stream()
                .map(item -> new MenuDTO(item.getMenuKey(), item.getMenuName(), item.getParentKey(), item.getPath()))
                .collect(Collectors.toList());
    }

    @Override
    public List<PermissionDTO> listPermissions() {
        return permissionRepository.findByEnabledTrueOrderByIdAsc().stream()
                .map(item -> new PermissionDTO(item.getPermissionCode(), item.getPermissionName()))
                .collect(Collectors.toList());
    }

    @Override
    public RbacAuthorizationDTO getRoleAuthorization(String roleCode) {
        String normalizedRole = normalizeRoleCode(roleCode);
        validateRole(normalizedRole);
        return buildAuthorization(normalizedRole);
    }

    @Override
    @Transactional
    public RbacAuthorizationDTO updateRoleMenus(String roleCode, List<String> menuKeys, String operatorUsername) {
        String normalizedRole = normalizeRoleCode(roleCode);
        validateRole(normalizedRole);
        List<String> before = roleMenuRepository.findByRoleCode(normalizedRole)
                .stream()
                .map(RoleMenuEntity::getMenuKey)
                .sorted()
                .collect(Collectors.toList());

        List<String> normalizedMenuKeys = normalizeItems(menuKeys);
        validateMenus(normalizedMenuKeys);
        roleMenuRepository.deleteByRoleCode(normalizedRole);
        for (String menuKey : normalizedMenuKeys) {
            RoleMenuEntity entity = new RoleMenuEntity();
            entity.setRoleCode(normalizedRole);
            entity.setMenuKey(menuKey);
            roleMenuRepository.save(entity);
        }
        saveAudit(normalizedRole, "MENU_UPDATE", before, normalizedMenuKeys, operatorUsername);
        authCacheInvalidator.invalidateRole(normalizedRole);
        return buildAuthorization(normalizedRole);
    }

    @Override
    @Transactional
    public RbacAuthorizationDTO updateRolePermissions(String roleCode, List<String> permissionCodes, String operatorUsername) {
        String normalizedRole = normalizeRoleCode(roleCode);
        validateRole(normalizedRole);
        List<String> before = rolePermissionRepository.findByRoleCode(normalizedRole)
                .stream()
                .map(RolePermissionEntity::getPermissionCode)
                .sorted()
                .collect(Collectors.toList());

        List<String> normalizedPermissionCodes = normalizeItems(permissionCodes);
        validatePermissions(normalizedPermissionCodes);
        rolePermissionRepository.deleteByRoleCode(normalizedRole);
        for (String permissionCode : normalizedPermissionCodes) {
            RolePermissionEntity entity = new RolePermissionEntity();
            entity.setRoleCode(normalizedRole);
            entity.setPermissionCode(permissionCode);
            rolePermissionRepository.save(entity);
        }
        saveAudit(normalizedRole, "PERMISSION_UPDATE", before, normalizedPermissionCodes, operatorUsername);
        authCacheInvalidator.invalidateRole(normalizedRole);
        return buildAuthorization(normalizedRole);
    }

    @Override
    @Transactional
    public RbacAuthorizationDTO resetRoleDefaults(String roleCode, String operatorUsername) {
        String normalizedRole = normalizeRoleCode(roleCode);
        validateRole(normalizedRole);
        List<String> defaultMenus = defaultMenusByRole(normalizedRole);
        List<String> defaultPermissions = defaultPermissionsByRole(normalizedRole);
        updateRoleMenus(normalizedRole, defaultMenus, operatorUsername);
        return updateRolePermissions(normalizedRole, defaultPermissions, operatorUsername);
    }

    @Override
    public RbacAuthorizationDTO getAuthorizationByUsername(String username) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            throw new RuntimeException("User not found: " + username);
        }
        return getAuthorizationByUser(user);
    }

    @Override
    public RbacAuthorizationDTO getAuthorizationByUser(User user) {
        if (user == null) {
            throw new RuntimeException("User is required");
        }
        String roleCode = toRoleCode(user.getRole());
        return buildAuthorization(roleCode);
    }

    @Override
    public Set<String> getGrantedAuthoritiesByUsername(String username) {
        return toGrantedAuthorities(getAuthorizationByUsername(username));
    }

    @Override
    public Set<String> getGrantedAuthoritiesByUser(User user) {
        return toGrantedAuthorities(getAuthorizationByUser(user));
    }

    @Override
    public Set<String> getGrantedAuthoritiesByRoleCode(String roleCode) {
        return toGrantedAuthorities(getRoleAuthorization(roleCode));
    }

    private Set<String> toGrantedAuthorities(RbacAuthorizationDTO dto) {
        Set<String> authorities = new HashSet<String>();
        authorities.add("ROLE_" + dto.getRoleCode());
        for (String permission : dto.getPermissions()) {
            authorities.add("perm:" + permission);
        }
        return authorities;
    }

    private void validateRole(String roleCode) {
        roleRepository.findByRoleCode(roleCode).orElseThrow(
                () -> new RuntimeException("Role not found: " + roleCode)
        );
    }

    private void validateMenus(List<String> menuKeys) {
        Set<String> allMenus = menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc().stream()
                .map(MenuEntity::getMenuKey)
                .collect(Collectors.toSet());
        for (String menuKey : menuKeys) {
            if (!allMenus.contains(menuKey)) {
                throw new RuntimeException("Invalid menu key: " + menuKey);
            }
        }
    }

    private void validatePermissions(List<String> permissionCodes) {
        Set<String> allPermissions = permissionRepository.findByEnabledTrueOrderByIdAsc().stream()
                .map(PermissionEntity::getPermissionCode)
                .collect(Collectors.toSet());
        for (String permissionCode : permissionCodes) {
            if (!allPermissions.contains(permissionCode)) {
                throw new RuntimeException("Invalid permission code: " + permissionCode);
            }
        }
    }

    private RbacAuthorizationDTO buildAuthorization(String roleCode) {
        List<String> menus;
        List<String> permissions;
        if ("SUPER_ADMIN".equals(roleCode)) {
            menus = menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc()
                    .stream()
                    .map(MenuEntity::getMenuKey)
                    .sorted()
                    .collect(Collectors.toList());
            permissions = permissionRepository.findByEnabledTrueOrderByIdAsc()
                    .stream()
                    .map(PermissionEntity::getPermissionCode)
                    .sorted()
                    .collect(Collectors.toList());
        } else {
            menus = roleMenuRepository.findByRoleCode(roleCode)
                    .stream()
                    .map(RoleMenuEntity::getMenuKey)
                    .sorted()
                    .collect(Collectors.toList());
            permissions = rolePermissionRepository.findByRoleCode(roleCode)
                    .stream()
                    .map(RolePermissionEntity::getPermissionCode)
                    .sorted()
                    .collect(Collectors.toList());
        }
        RbacAuthorizationDTO dto = new RbacAuthorizationDTO();
        dto.setRoleCode(roleCode);
        dto.setMenus(menus);
        dto.setPermissions(permissions);
        return dto;
    }

    private List<String> normalizeItems(List<String> items) {
        if (items == null) {
            return Collections.emptyList();
        }
        return items.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .distinct()
                .sorted()
                .collect(Collectors.toList());
    }

    private void saveAudit(String roleCode, String actionType, List<String> before, List<String> after, String operatorUsername) {
        RolePermissionAuditLogEntity audit = new RolePermissionAuditLogEntity();
        audit.setRoleCode(roleCode);
        audit.setActionType(actionType);
        audit.setBeforeValue(String.join(",", before));
        audit.setAfterValue(String.join(",", after));
        audit.setOperatorUsername(operatorUsername == null || operatorUsername.isEmpty() ? "system" : operatorUsername);
        auditLogRepository.save(audit);
    }

    private String normalizeRoleCode(String roleCode) {
        if (roleCode == null || roleCode.trim().isEmpty()) {
            throw new RuntimeException("roleCode is required");
        }
        return roleCode.trim().toUpperCase(Locale.ROOT);
    }

    private String toRoleCode(User.UserRole role) {
        return RbacRoleCodes.fromUserRoleName(role != null ? role.name() : null);
    }

    private List<String> defaultMenusByRole(String roleCode) {
        if ("SUPER_ADMIN".equals(roleCode)) {
            return menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc().stream()
                    .map(MenuEntity::getMenuKey)
                    .collect(Collectors.toList());
        }
        if ("ADMIN".equals(roleCode)) {
            return RbacDefaults.ADMIN_MENUS;
        }
        return RbacDefaults.USER_MENUS;
    }

    private List<String> defaultPermissionsByRole(String roleCode) {
        if ("SUPER_ADMIN".equals(roleCode)) {
            return permissionRepository.findByEnabledTrueOrderByIdAsc().stream()
                    .map(PermissionEntity::getPermissionCode)
                    .collect(Collectors.toList());
        }
        if ("ADMIN".equals(roleCode)) {
            return RbacDefaults.ADMIN_PERMISSIONS;
        }
        return RbacDefaults.USER_PERMISSIONS;
    }
}
