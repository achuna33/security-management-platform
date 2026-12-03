package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.RbacDefaults;
import com.codeaudit.code_audit_backend.dto.rbac.MenuDTO;
import com.codeaudit.code_audit_backend.dto.rbac.PermissionDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RbacAuthorizationDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RoleDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RoleSaveRequest;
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
import java.util.regex.Pattern;

@Service
@RequiredArgsConstructor
public class RbacServiceImpl implements RbacService {
    private static final Set<String> BUILT_IN_ROLES = new HashSet<String>(
            Arrays.asList("SUPER_ADMIN", "ADMIN", "USER")
    );
    private static final Pattern ROLE_CODE_PATTERN = Pattern.compile("^[A-Z][A-Z0-9_]{0,49}$");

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
                .map(this::toRoleDTO)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional
    public RoleDTO createRole(RoleSaveRequest request, String operatorUsername) {
        if (request == null) {
            throw new IllegalArgumentException("角色信息不能为空");
        }
        String roleCode = normalizeRoleCode(request.getRoleCode());
        validateNewRoleCode(roleCode);
        if (roleRepository.findByRoleCode(roleCode).isPresent()) {
            throw new IllegalStateException("角色编码已存在: " + roleCode);
        }
        String roleName = normalizeRoleName(request.getRoleName());

        RoleEntity role = new RoleEntity();
        role.setRoleCode(roleCode);
        role.setRoleName(roleName);
        role.setEnabled(true);
        roleRepository.save(role);

        if (request.getCopyFromRoleCode() != null && !request.getCopyFromRoleCode().trim().isEmpty()) {
            RbacAuthorizationDTO source = getRoleAuthorization(request.getCopyFromRoleCode());
            updateRoleMenus(roleCode, source.getMenus(), operatorUsername);
            updateRolePermissions(roleCode, source.getPermissions(), operatorUsername);
        }

        saveAudit(roleCode, "ROLE_CREATE", Collections.<String>emptyList(),
                Collections.singletonList(roleName), operatorUsername);
        authCacheInvalidator.invalidateRole(roleCode);
        return toRoleDTO(role);
    }

    @Override
    @Transactional
    public RoleDTO updateRole(String roleCode, RoleSaveRequest request, String operatorUsername) {
        String normalizedRole = normalizeRoleCode(roleCode);
        RoleEntity role = roleRepository.findByRoleCode(normalizedRole).orElseThrow(
                () -> new IllegalArgumentException("角色不存在: " + normalizedRole)
        );
        if (request == null) {
            throw new IllegalArgumentException("角色信息不能为空");
        }
        String roleName = normalizeRoleName(request.getRoleName());
        String previousName = role.getRoleName();
        role.setRoleName(roleName);
        RoleEntity saved = roleRepository.save(role);
        saveAudit(normalizedRole, "ROLE_UPDATE",
                Collections.singletonList(previousName),
                Collections.singletonList(roleName),
                operatorUsername);
        return toRoleDTO(saved);
    }

    @Override
    @Transactional
    public void deleteRole(String roleCode, String operatorUsername) {
        String normalizedRole = normalizeRoleCode(roleCode);
        RoleEntity role = roleRepository.findByRoleCode(normalizedRole).orElseThrow(
                () -> new IllegalArgumentException("角色不存在: " + normalizedRole)
        );
        if (isBuiltInRole(normalizedRole)) {
            throw new IllegalStateException("内置角色不能删除");
        }
        long userCount = userRepository.countByRoleCodeIgnoreCase(normalizedRole);
        if (userCount > 0) {
            throw new IllegalStateException("该角色仍被 " + userCount + " 个用户使用，请先调整用户角色");
        }

        roleMenuRepository.deleteByRoleCode(normalizedRole);
        rolePermissionRepository.deleteByRoleCode(normalizedRole);
        saveAudit(normalizedRole, "ROLE_DELETE",
                Collections.singletonList(role.getRoleName()),
                Collections.<String>emptyList(),
                operatorUsername);
        roleRepository.delete(role);
        authCacheInvalidator.invalidateRole(normalizedRole);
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
        ensureRoleCanBeConfigured(normalizedRole);
        List<String> before = roleMenuRepository.findByRoleCode(normalizedRole)
                .stream()
                .map(RoleMenuEntity::getMenuKey)
                .sorted()
                .collect(Collectors.toList());

        List<String> normalizedMenuKeys = withoutRetiredMenus(normalizeItems(menuKeys));
        validateMenus(normalizedMenuKeys);
        normalizedMenuKeys = includeParentMenus(normalizedMenuKeys);
        roleMenuRepository.deleteByRoleCode(normalizedRole);
        roleMenuRepository.flush();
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
        ensureRoleCanBeConfigured(normalizedRole);
        List<String> before = rolePermissionRepository.findByRoleCode(normalizedRole)
                .stream()
                .map(RolePermissionEntity::getPermissionCode)
                .sorted()
                .collect(Collectors.toList());

        List<String> normalizedPermissionCodes = normalizeItems(permissionCodes);
        validatePermissions(normalizedPermissionCodes);
        rolePermissionRepository.deleteByRoleCode(normalizedRole);
        rolePermissionRepository.flush();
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
        ensureRoleCanBeConfigured(normalizedRole);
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
        String roleCode = toRoleCode(user);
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
                () -> new IllegalArgumentException("角色不存在: " + roleCode)
        );
    }

    private void validateNewRoleCode(String roleCode) {
        if (!ROLE_CODE_PATTERN.matcher(roleCode).matches()) {
            throw new IllegalArgumentException("角色编码只能包含大写字母、数字和下划线，且必须以字母开头");
        }
    }

    /**
     * 退役菜单键（{@link RbacDefaults#RETIRED_MENU_KEYS}）不对外下发、也不参与校验：
     * 菜单行已置为禁用，若照常校验，持有退役前旧授权的角色一保存就会报「菜单不存在或已禁用」。
     * 旧授权行不删，角色下次保存菜单时按本次提交的键重写，自然清除。
     */
    private List<String> withoutRetiredMenus(List<String> menuKeys) {
        return menuKeys.stream()
                .filter(menuKey -> !RbacDefaults.RETIRED_MENU_KEYS.contains(menuKey))
                .collect(Collectors.toList());
    }

    private void validateMenus(List<String> menuKeys) {
        Set<String> allMenus = menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc().stream()
                .map(MenuEntity::getMenuKey)
                .collect(Collectors.toSet());
        for (String menuKey : menuKeys) {
            if (!allMenus.contains(menuKey)) {
                throw new IllegalArgumentException("菜单不存在或已禁用: " + menuKey);
            }
        }
    }

    private void validatePermissions(List<String> permissionCodes) {
        Set<String> allPermissions = permissionRepository.findByEnabledTrueOrderByIdAsc().stream()
                .map(PermissionEntity::getPermissionCode)
                .collect(Collectors.toSet());
        for (String permissionCode : permissionCodes) {
            if (!allPermissions.contains(permissionCode)) {
                throw new IllegalArgumentException("操作权限不存在或已禁用: " + permissionCode);
            }
        }
    }

    private void ensureRoleCanBeConfigured(String roleCode) {
        if ("SUPER_ADMIN".equals(roleCode)) {
            throw new IllegalStateException("超级管理员始终拥有全部菜单和操作权限，不能单独修改");
        }
    }

    private List<String> includeParentMenus(List<String> menuKeys) {
        Map<String, MenuEntity> menusByKey = menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc()
                .stream()
                .collect(Collectors.toMap(MenuEntity::getMenuKey, item -> item));
        Set<String> result = new LinkedHashSet<String>(menuKeys);
        for (String menuKey : menuKeys) {
            String parentKey = menusByKey.get(menuKey).getParentKey();
            Set<String> visited = new HashSet<String>();
            while (parentKey != null && visited.add(parentKey)) {
                if (!menusByKey.containsKey(parentKey)) {
                    throw new IllegalArgumentException("菜单父级不存在或已禁用: " + parentKey);
                }
                result.add(parentKey);
                parentKey = menusByKey.get(parentKey).getParentKey();
            }
        }
        return result.stream().sorted().collect(Collectors.toList());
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
            menus = withoutRetiredMenus(roleMenuRepository.findByRoleCode(roleCode)
                    .stream()
                    .map(RoleMenuEntity::getMenuKey)
                    .sorted()
                    .collect(Collectors.toList()));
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
            throw new IllegalArgumentException("角色编码不能为空");
        }
        return roleCode.trim().toUpperCase(Locale.ROOT);
    }

    private String normalizeRoleName(String roleName) {
        if (roleName == null || roleName.trim().isEmpty()) {
            throw new IllegalArgumentException("角色名称不能为空");
        }
        String normalized = roleName.trim();
        if (normalized.length() > 100) {
            throw new IllegalArgumentException("角色名称不能超过100个字符");
        }
        return normalized;
    }

    private String toRoleCode(User user) {
        String legacyRole = user.getRole() != null ? user.getRole().name() : null;
        return RbacRoleCodes.resolveRoleCode(user.getRoleCode(), legacyRole);
    }

    private RoleDTO toRoleDTO(RoleEntity role) {
        return new RoleDTO(
                role.getRoleCode(),
                role.getRoleName(),
                isBuiltInRole(role.getRoleCode()),
                userRepository.countByRoleCodeIgnoreCase(role.getRoleCode())
        );
    }

    private boolean isBuiltInRole(String roleCode) {
        return BUILT_IN_ROLES.contains(roleCode);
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
        if ("USER".equals(roleCode)) {
            return RbacDefaults.USER_MENUS;
        }
        return Collections.emptyList();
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
        if ("USER".equals(roleCode)) {
            return RbacDefaults.USER_PERMISSIONS;
        }
        return Collections.emptyList();
    }
}
