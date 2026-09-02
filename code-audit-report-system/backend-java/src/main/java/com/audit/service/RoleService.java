package com.audit.service;

import com.audit.dto.PermissionDto;
import com.audit.dto.RoleCreateRequest;
import com.audit.dto.RoleDto;
import com.audit.dto.RoleUpdateRequest;
import com.audit.model.Permission;
import com.audit.model.Role;
import com.audit.model.RolePermission;
import com.audit.model.User;
import com.audit.model.UserPermission;
import com.audit.repository.PermissionRepository;
import com.audit.repository.RolePermissionRepository;
import com.audit.repository.RoleRepository;
import com.audit.repository.UserPermissionRepository;
import com.audit.repository.UserRepository;
import com.audit.util.RoleCapability;
import com.audit.util.RoleConstants;
import com.audit.util.RoleDefaults;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Service
public class RoleService {

    private static final Logger logger = LoggerFactory.getLogger(RoleService.class);
    private static final Pattern ROLE_CODE_PATTERN = Pattern.compile("^[a-z][a-z0-9_]{1,49}$");

    private final RolePermissionRepository rolePermissionRepository;
    private final PermissionRepository permissionRepository;
    private final UserRepository userRepository;
    private final UserPermissionRepository userPermissionRepository;
    private final PermissionService permissionService;
    private final RoleRepository roleRepository;
    private final RoleCapabilityCache roleCapabilityCache;
    private final PermissionExpansionService permissionExpansionService;

    public RoleService(
            RolePermissionRepository rolePermissionRepository,
            PermissionRepository permissionRepository,
            UserRepository userRepository,
            UserPermissionRepository userPermissionRepository,
            PermissionService permissionService,
            RoleRepository roleRepository,
            RoleCapabilityCache roleCapabilityCache,
            PermissionExpansionService permissionExpansionService) {
        this.rolePermissionRepository = rolePermissionRepository;
        this.permissionRepository = permissionRepository;
        this.userRepository = userRepository;
        this.userPermissionRepository = userPermissionRepository;
        this.permissionService = permissionService;
        this.roleRepository = roleRepository;
        this.roleCapabilityCache = roleCapabilityCache;
        this.permissionExpansionService = permissionExpansionService;
    }

    public List<RoleDto> listRoles() {
        return roleRepository.findAllByOrderByBuiltinDescNameAsc().stream()
                .map(this::toRoleDto)
                .collect(Collectors.toList());
    }

    public Role requireRole(String roleCode) {
        return roleRepository.findByCodeIgnoreCase(normalizeCode(roleCode))
                .orElseThrow(() -> new IllegalArgumentException("角色不存在: " + roleCode));
    }

    public boolean roleExists(String roleCode) {
        if (!StringUtils.hasText(roleCode)) {
            return false;
        }
        return roleRepository.existsByCodeIgnoreCase(roleCode.trim());
    }

    /**
     * Normalize and validate that the role exists in the catalog.
     */
    public String normalizeExistingRole(String role) {
        if (!StringUtils.hasText(role)) {
            throw new IllegalArgumentException("角色不能为空");
        }
        String normalized = role.trim().toLowerCase();
        Role found = roleRepository.findByCodeIgnoreCase(normalized)
                .orElseThrow(() -> new IllegalArgumentException("未知角色: " + role));
        return found.getCode();
    }

    @Transactional
    public RoleDto createRole(RoleCreateRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("请求不能为空");
        }
        String code = normalizeCode(request.getRoleCode());
        if (!ROLE_CODE_PATTERN.matcher(code).matches()) {
            throw new IllegalArgumentException("角色编码须为小写字母开头，仅含小写字母、数字、下划线，长度 2-50");
        }
        if (roleRepository.existsByCodeIgnoreCase(code)) {
            throw new IllegalArgumentException("角色编码已存在: " + code);
        }
        if (!StringUtils.hasText(request.getRoleName())) {
            throw new IllegalArgumentException("角色名称不能为空");
        }
        String capability = normalizeCapability(request.getCapability());
        if (!RoleCapability.isValidForCustomRole(capability)) {
            throw new IllegalArgumentException("自定义角色能力基线仅支持 auditor / developer / user");
        }

        Role role = new Role();
        role.setCode(code);
        role.setName(request.getRoleName().trim());
        role.setDescription(trimToNull(request.getDescription()));
        role.setCapability(capability);
        role.setBuiltin(false);
        roleRepository.save(role);

        if (StringUtils.hasText(request.getCopyFromRole())) {
            String source = normalizeExistingRole(request.getCopyFromRole());
            if (!RoleConstants.SUPER_ADMIN.equals(source)) {
                List<Long> sourceIds = rolePermissionRepository.findByRole(source).stream()
                        .map(rp -> rp.getPermission().getId())
                        .collect(Collectors.toList());
                if (!sourceIds.isEmpty()) {
                    assignPermissionsToRole(code, sourceIds);
                }
            }
        } else {
            String template = RoleCapability.templateRoleCode(capability);
            if (!RoleConstants.SUPER_ADMIN.equals(template)) {
                assignPermissionsToRoleByCodes(code, RoleDefaults.defaultPermissionCodes(template));
            }
        }

        roleCapabilityCache.refresh();
        logger.info("Created custom role code={}, capability={}", code, capability);
        return toRoleDto(requireRole(code));
    }

    @Transactional
    public RoleDto updateRole(String roleCode, RoleUpdateRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("请求不能为空");
        }
        Role role = requireRole(roleCode);
        if (StringUtils.hasText(request.getRoleName())) {
            role.setName(request.getRoleName().trim());
        }
        if (request.getDescription() != null) {
            role.setDescription(trimToNull(request.getDescription()));
        }
        if (StringUtils.hasText(request.getCapability())) {
            String capability = normalizeCapability(request.getCapability());
            if (role.isBuiltin()) {
                if (RoleConstants.SUPER_ADMIN.equalsIgnoreCase(role.getCode())) {
                    if (!RoleCapability.ADMIN.equals(capability)) {
                        throw new IllegalArgumentException("超级管理员能力基线不可修改");
                    }
                } else if (!RoleCapability.forBuiltinRole(role.getCode()).equals(capability)) {
                    // Allow only matching builtin capability for builtins (effectively no change)
                    throw new IllegalArgumentException("内置角色能力基线不可修改");
                }
            } else {
                if (!RoleCapability.isValidForCustomRole(capability)) {
                    throw new IllegalArgumentException("自定义角色能力基线仅支持 auditor / developer / user");
                }
                role.setCapability(capability);
            }
        }
        roleRepository.save(role);
        roleCapabilityCache.refresh();
        return toRoleDto(role);
    }

    @Transactional
    public void deleteRole(String roleCode) {
        Role role = requireRole(roleCode);
        if (role.isBuiltin()) {
            throw new IllegalArgumentException("内置角色不可删除");
        }
        long users = userRepository.countByRoleIgnoreCase(role.getCode());
        if (users > 0) {
            throw new IllegalArgumentException("该角色下仍有 " + users + " 个用户，请先迁移用户后再删除");
        }
        rolePermissionRepository.deleteByRole(role.getCode());
        roleRepository.delete(role);
        roleCapabilityCache.refresh();
        logger.info("Deleted custom role {}", role.getCode());
    }

    public List<PermissionDto> getPermissionsByRole(String role) {
        String normalized = normalizeExistingRole(role);
        List<Permission> allPermissions = permissionRepository.findAll();
        Set<Long> assignedIds = rolePermissionRepository.findByRole(normalized).stream()
                .map(rp -> rp.getPermission().getId())
                .collect(Collectors.toSet());
        boolean allAccess = RoleConstants.SUPER_ADMIN.equals(normalized);

        return allPermissions.stream()
                .sorted((left, right) -> {
                    int parentCompare = nullSafe(left.getParentCode()).compareTo(nullSafe(right.getParentCode()));
                    if (parentCompare != 0) {
                        return parentCompare;
                    }
                    int orderCompare = Integer.compare(
                            left.getOrderNum() == null ? Integer.MAX_VALUE : left.getOrderNum(),
                            right.getOrderNum() == null ? Integer.MAX_VALUE : right.getOrderNum());
                    return orderCompare != 0 ? orderCompare : Long.compare(left.getId(), right.getId());
                })
                .map(permission -> {
                    PermissionDto dto = toPermissionDto(permission);
                    dto.setHasPermission(allAccess || assignedIds.contains(permission.getId()));
                    return dto;
                })
                .collect(Collectors.toList());
    }

    @Transactional
    public void assignPermissionsToRole(String role, List<Long> permissionIds) {
        String normalized = normalizeExistingRole(role);
        if (RoleConstants.SUPER_ADMIN.equals(normalized)) {
            throw new IllegalArgumentException("超级管理员拥有全部权限，无需单独配置");
        }

        Set<Long> uniqueIds = permissionIds == null
                ? Collections.emptySet()
                : permissionIds.stream()
                        .filter(java.util.Objects::nonNull)
                        .collect(Collectors.toCollection(HashSet::new));
        List<Long> expandedIds = permissionExpansionService.expandPermissionIds(uniqueIds);
        List<Permission> permissions = expandedIds.isEmpty()
                ? Collections.emptyList()
                : permissionRepository.findAllById(expandedIds);
        if (permissions.size() != expandedIds.size()) {
            Set<Long> foundIds = permissions.stream().map(Permission::getId).collect(Collectors.toSet());
            Set<Long> missingIds = new HashSet<>(expandedIds);
            missingIds.removeAll(foundIds);
            throw new IllegalArgumentException("权限不存在: " + missingIds);
        }

        rolePermissionRepository.deleteByRole(normalized);
        rolePermissionRepository.flush();
        if (permissions.isEmpty()) {
            return;
        }

        Date createdAt = new Date();
        List<RolePermission> mappings = permissions.stream().map(permission -> {
            RolePermission rolePermission = new RolePermission();
            rolePermission.setRole(normalized);
            rolePermission.setPermission(permission);
            rolePermission.setCreatedAt(createdAt);
            return rolePermission;
        }).collect(Collectors.toList());
        rolePermissionRepository.saveAll(mappings);
        logger.info("Updated role permissions: role={}, count={}", normalized, mappings.size());
    }

    @Transactional
    public List<PermissionDto> resetRoleDefaults(String role) {
        String normalized = normalizeExistingRole(role);
        Role entity = requireRole(normalized);
        String templateCode = entity.isBuiltin()
                ? normalized
                : RoleCapability.templateRoleCode(entity.getCapability());
        if (RoleConstants.SUPER_ADMIN.equals(templateCode)) {
            throw new IllegalArgumentException("超级管理员无需重置默认权限");
        }
        assignPermissionsToRoleByCodes(normalized, RoleDefaults.defaultPermissionCodes(templateCode));
        return getPermissionsByRole(normalized);
    }

    @Transactional
    public int applyRolePermissionsToUsers(String role) {
        String normalized = normalizeExistingRole(role);
        if (RoleConstants.SUPER_ADMIN.equals(normalized)) {
            return 0;
        }

        Role entity = requireRole(normalized);
        List<Long> permissionIds = rolePermissionRepository.findByRole(normalized).stream()
                .map(rp -> rp.getPermission().getId())
                .collect(Collectors.toList());
        if (permissionIds.isEmpty()) {
            String template = entity.isBuiltin()
                    ? normalized
                    : RoleCapability.templateRoleCode(entity.getCapability());
            permissionIds = resolvePermissionIds(RoleDefaults.defaultPermissionCodes(template));
        }

        int updated = 0;
        for (User user : userRepository.findByRoleIgnoreCase(normalized)) {
            permissionService.assignPermissionsToUser(user, permissionIds);
            updated++;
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
        String normalized = normalizeExistingRole(user.getRole());
        Role entity = requireRole(normalized);
        List<Long> permissionIds = rolePermissionRepository.findByRole(normalized).stream()
                .map(rp -> rp.getPermission().getId())
                .collect(Collectors.toList());
        if (permissionIds.isEmpty()) {
            String template = entity.isBuiltin()
                    ? normalized
                    : RoleCapability.templateRoleCode(entity.getCapability());
            permissionIds = resolvePermissionIds(RoleDefaults.defaultPermissionCodes(template));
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
            } else {
                grantMissingDefaultPermissions(roleCode);
            }
        }
    }

    private void grantMissingDefaultPermissions(String roleCode) {
        Set<String> defaults = RoleDefaults.defaultPermissionCodes(roleCode);
        Set<String> candidates = new HashSet<>();
        Collections.addAll(candidates,
                "vulnerabilities-my",
                "vulnerability-approvals",
                "systems-list", "host-assets-list", "business-lines",
                "requirements", "security-designs", "security-audit-tasks",
                "projects", "systems", "tasks",
                "vulnerabilities-import", "vulnerabilities-export", "reports-export",
                "vulnerabilities-create", "vulnerabilities-edit", "vulnerabilities-assign",
                "vulnerabilities-transition", "vulnerabilities-submit-fix",
                "vulnerabilities-ignore", "vulnerabilities-approve",
                "vulnerabilities-close", "vulnerabilities-close-non-vulnerability",
                "vulnerabilities-view-all", "vulnerabilities-view-code-audit",
                "vulnerabilities-view-penetration-test", "vulnerabilities-view-monitoring",
                "vulnerabilities-view-scan", "vulnerabilities-view-sca", "vulnerabilities-view-other",
                "projects-create", "projects-edit",
                "systems-create", "systems-edit", "systems-import-create",
                "host-assets-import-create", "host-assets-import-overwrite",
                "vuln-tags-manage",
                "vuln-tags");
        candidates.retainAll(defaults);
        if (candidates.isEmpty()) {
            return;
        }
        Set<String> existing = rolePermissionRepository.findByRole(roleCode).stream()
                .map(rp -> rp.getPermission().getCode())
                .filter(java.util.Objects::nonNull)
                .collect(Collectors.toSet());
        Set<String> missing = new HashSet<>(candidates);
        missing.removeAll(existing);
        if (missing.isEmpty()) {
            return;
        }
        Date createdAt = new Date();
        List<Permission> toGrant = permissionRepository.findByCodeIn(missing);
        for (Permission permission : toGrant) {
            RolePermission mapping = new RolePermission();
            mapping.setRole(roleCode);
            mapping.setPermission(permission);
            mapping.setCreatedAt(createdAt);
            rolePermissionRepository.save(mapping);
        }
        if (toGrant.isEmpty()) {
            return;
        }
        for (User user : userRepository.findByRoleIgnoreCase(roleCode)) {
            Set<Long> have = userPermissionRepository.findByUserId(user.getId()).stream()
                    .map(up -> up.getPermission() != null ? up.getPermission().getId() : null)
                    .filter(java.util.Objects::nonNull)
                    .collect(Collectors.toSet());
            for (Permission permission : toGrant) {
                if (have.contains(permission.getId())) {
                    continue;
                }
                UserPermission userPermission = new UserPermission();
                userPermission.setUser(user);
                userPermission.setPermission(permission);
                userPermission.setCreatedAt(createdAt);
                userPermissionRepository.save(userPermission);
            }
        }
        logger.info("Granted missing baseline permissions for role {}: {}", roleCode, missing);
    }

    private void assignPermissionsToRoleByCodes(String role, Set<String> codes) {
        List<Long> permissionIds = resolvePermissionIds(codes);
        assignPermissionsToRole(role, permissionIds);
    }

    private List<Long> resolvePermissionIds(Set<String> codes) {
        if (codes == null || codes.isEmpty()) {
            return new ArrayList<>();
        }
        return permissionRepository.findByCodeIn(codes).stream()
                .map(Permission::getId)
                .collect(Collectors.toList());
    }

    private void ensureRolesPermissionExists() {
        if (permissionRepository.findFirstByCodeOrderByIdAsc("roles").isPresent()) {
            return;
        }
        Permission rolesPermission = new Permission(
                null, "角色管理", "roles", "/roles", null, 12, "AdminPanelSettings");
        permissionRepository.save(rolesPermission);
    }

    private RoleDto toRoleDto(Role role) {
        RoleDto dto = new RoleDto();
        dto.setRoleCode(role.getCode());
        dto.setRoleName(role.getName());
        dto.setDescription(role.getDescription());
        dto.setCapability(role.getCapability());
        dto.setBuiltin(role.isBuiltin());
        long userCount = userRepository.countByRoleIgnoreCase(role.getCode());
        dto.setUserCount(userCount);
        dto.setDeletable(!role.isBuiltin() && userCount == 0);
        dto.setPermissionCount(RoleConstants.SUPER_ADMIN.equals(role.getCode())
                ? permissionRepository.count()
                : rolePermissionRepository.countByRole(role.getCode()));
        dto.setEditable(!RoleConstants.SUPER_ADMIN.equals(role.getCode()));
        return dto;
    }

    private static String normalizeCode(String code) {
        if (!StringUtils.hasText(code)) {
            throw new IllegalArgumentException("角色编码不能为空");
        }
        return code.trim().toLowerCase();
    }

    private static String normalizeCapability(String capability) {
        if (!StringUtils.hasText(capability)) {
            throw new IllegalArgumentException("能力基线不能为空");
        }
        String normalized = capability.trim().toLowerCase();
        if (!RoleCapability.isValid(normalized)) {
            throw new IllegalArgumentException("未知能力基线: " + capability);
        }
        return normalized;
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private String nullSafe(String value) {
        return value == null ? "" : value;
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
