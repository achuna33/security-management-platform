package com.audit.service;

import com.audit.dto.PermissionDto;
import com.audit.dto.RoleDto;
import com.audit.model.Permission;
import com.audit.model.RolePermission;
import com.audit.model.User;
import com.audit.repository.PermissionRepository;
import com.audit.repository.RolePermissionRepository;
import com.audit.repository.UserRepository;
import com.audit.util.RoleConstants;
import com.audit.util.RoleDefaults;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class RoleService {

    private static final Logger logger = LoggerFactory.getLogger(RoleService.class);

    private final RolePermissionRepository rolePermissionRepository;
    private final PermissionRepository permissionRepository;
    private final UserRepository userRepository;
    private final PermissionService permissionService;

    public RoleService(
            RolePermissionRepository rolePermissionRepository,
            PermissionRepository permissionRepository,
            UserRepository userRepository,
            PermissionService permissionService) {
        this.rolePermissionRepository = rolePermissionRepository;
        this.permissionRepository = permissionRepository;
        this.userRepository = userRepository;
        this.permissionService = permissionService;
    }

    public List<RoleDto> listRoles() {
        List<RoleDto> roles = new ArrayList<>();
        for (String roleCode : RoleDefaults.listRoleCodes()) {
            roles.add(toRoleDto(roleCode));
        }
        return roles;
    }

    public List<PermissionDto> getPermissionsByRole(String role) {
        String normalized = RoleDefaults.normalizeRole(role);
        List<Permission> allPermissions = permissionRepository.findAll();
        Set<Long> assignedIds = rolePermissionRepository.findByRole(normalized).stream()
                .map(rp -> rp.getPermission().getId())
                .collect(Collectors.toSet());
        boolean allAccess = RoleConstants.SUPER_ADMIN.equals(normalized);

        return allPermissions.stream()
                .map(permission -> {
                    PermissionDto dto = toPermissionDto(permission);
                    dto.setHasPermission(allAccess || assignedIds.contains(permission.getId()));
                    return dto;
                })
                .collect(Collectors.toList());
    }

    @Transactional
    public void assignPermissionsToRole(String role, List<Long> permissionIds) {
        String normalized = RoleDefaults.normalizeRole(role);
        if (RoleConstants.SUPER_ADMIN.equals(normalized)) {
            throw new IllegalArgumentException("超级管理员拥有全部权限，无需单独配置");
        }

        rolePermissionRepository.deleteByRole(normalized);
        if (permissionIds == null || permissionIds.isEmpty()) {
            return;
        }

        for (Long permissionId : new HashSet<>(permissionIds)) {
            Permission permission = permissionRepository.findById(permissionId)
                    .orElseThrow(() -> new IllegalArgumentException("权限不存在: " + permissionId));
            RolePermission rolePermission = new RolePermission();
            rolePermission.setRole(normalized);
            rolePermission.setPermission(permission);
            rolePermission.setCreatedAt(new Date());
            rolePermissionRepository.save(rolePermission);
        }
        logger.info("Updated role permissions: role={}, count={}", normalized, permissionIds.size());
    }

    @Transactional
    public List<PermissionDto> resetRoleDefaults(String role) {
        String normalized = RoleDefaults.normalizeRole(role);
        assignPermissionsToRoleByCodes(normalized, RoleDefaults.defaultPermissionCodes(normalized));
        return getPermissionsByRole(normalized);
    }

    @Transactional
    public int applyRolePermissionsToUsers(String role) {
        String normalized = RoleDefaults.normalizeRole(role);
        if (RoleConstants.SUPER_ADMIN.equals(normalized)) {
            return 0;
        }

        List<Long> permissionIds = rolePermissionRepository.findByRole(normalized).stream()
                .map(rp -> rp.getPermission().getId())
                .collect(Collectors.toList());
        if (permissionIds.isEmpty()) {
            permissionIds = resolvePermissionIds(RoleDefaults.defaultPermissionCodes(normalized));
        }

        int updated = 0;
        for (User user : userRepository.findAll()) {
            if (normalized.equalsIgnoreCase(user.getRole())) {
                permissionService.assignPermissionsToUser(user, permissionIds);
                updated++;
            }
        }
        logger.info("Applied role permissions to users: role={}, users={}", normalized, updated);
        return updated;
    }

    @Transactional
    public void applyRoleDefaultsToUser(User user) {
        if (user == null || user.getId() == null || user.getRole() == null) {
            return;
        }
        if (RoleConstants.SUPER_ADMIN.equalsIgnoreCase(user.getRole())) {
            return;
        }
        String normalized = RoleDefaults.normalizeRole(user.getRole());
        List<Long> permissionIds = rolePermissionRepository.findByRole(normalized).stream()
                .map(rp -> rp.getPermission().getId())
                .collect(Collectors.toList());
        if (permissionIds.isEmpty()) {
            permissionIds = resolvePermissionIds(RoleDefaults.defaultPermissionCodes(normalized));
        }
        permissionService.assignPermissionsToUser(user, permissionIds);
    }

    @Transactional
    public void seedDefaultsIfMissing() {
        ensureRolesPermissionExists();
        for (String roleCode : RoleDefaults.listRoleCodes()) {
            if (RoleConstants.SUPER_ADMIN.equals(roleCode)) {
                continue;
            }
            if (!rolePermissionRepository.existsByRole(roleCode)) {
                assignPermissionsToRoleByCodes(roleCode, RoleDefaults.defaultPermissionCodes(roleCode));
                logger.info("Seeded default permissions for role {}", roleCode);
            }
        }
    }

    private void assignPermissionsToRoleByCodes(String role, Set<String> codes) {
        List<Long> permissionIds = resolvePermissionIds(codes);
        assignPermissionsToRole(role, permissionIds);
    }

    private List<Long> resolvePermissionIds(Set<String> codes) {
        if (codes == null || codes.isEmpty()) {
            return new ArrayList<>();
        }
        return permissionRepository.findAll().stream()
                .filter(p -> codes.contains(p.getCode()))
                .map(Permission::getId)
                .collect(Collectors.toList());
    }

    private void ensureRolesPermissionExists() {
        if (permissionRepository.findAll().stream().anyMatch(p -> "roles".equals(p.getCode()))) {
            return;
        }
        Permission rolesPermission = new Permission(
                null, "角色管理", "roles", "/roles", null, 12, "AdminPanelSettings");
        permissionRepository.save(rolesPermission);
    }

    private RoleDto toRoleDto(String roleCode) {
        RoleDto dto = new RoleDto();
        dto.setRoleCode(roleCode);
        dto.setRoleName(RoleDefaults.ROLE_NAMES.getOrDefault(roleCode, roleCode));
        dto.setDescription(RoleDefaults.ROLE_DESCRIPTIONS.getOrDefault(roleCode, ""));
        dto.setUserCount(userRepository.findAll().stream()
                .filter(u -> roleCode.equalsIgnoreCase(u.getRole()))
                .count());
        dto.setPermissionCount(RoleConstants.SUPER_ADMIN.equals(roleCode)
                ? permissionRepository.count()
                : rolePermissionRepository.countByRole(roleCode));
        dto.setEditable(!RoleConstants.SUPER_ADMIN.equals(roleCode));
        return dto;
    }

    private PermissionDto toPermissionDto(Permission permission) {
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
