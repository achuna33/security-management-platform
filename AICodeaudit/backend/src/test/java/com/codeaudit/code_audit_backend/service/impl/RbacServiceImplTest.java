package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.RbacDefaults;
import com.codeaudit.code_audit_backend.model.MenuEntity;
import com.codeaudit.code_audit_backend.model.PermissionEntity;
import com.codeaudit.code_audit_backend.model.RoleEntity;
import com.codeaudit.code_audit_backend.model.RoleMenuEntity;
import com.codeaudit.code_audit_backend.model.RolePermissionEntity;
import com.codeaudit.code_audit_backend.dto.rbac.RbacAuthorizationDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RoleDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RoleSaveRequest;
import com.codeaudit.code_audit_backend.repository.MenuRepository;
import com.codeaudit.code_audit_backend.repository.PermissionRepository;
import com.codeaudit.code_audit_backend.repository.RoleMenuRepository;
import com.codeaudit.code_audit_backend.repository.RolePermissionAuditLogRepository;
import com.codeaudit.code_audit_backend.repository.RolePermissionRepository;
import com.codeaudit.code_audit_backend.repository.RoleRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.security.AuthCacheInvalidator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RbacServiceImplTest {

    @Mock
    private RoleRepository roleRepository;
    @Mock
    private MenuRepository menuRepository;
    @Mock
    private PermissionRepository permissionRepository;
    @Mock
    private RoleMenuRepository roleMenuRepository;
    @Mock
    private RolePermissionRepository rolePermissionRepository;
    @Mock
    private RolePermissionAuditLogRepository auditLogRepository;
    @Mock
    private UserRepository userRepository;
    @Mock
    private AuthCacheInvalidator authCacheInvalidator;

    @InjectMocks
    private RbacServiceImpl service;

    @Test
    void updateRoleMenus_shouldIncludeParentMenuAndRemoveDuplicates() {
        when(roleRepository.findByRoleCode("ADMIN")).thenReturn(Optional.of(role("ADMIN")));
        when(menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc()).thenReturn(Arrays.asList(
                menu("system_management", null),
                menu("business_line_management", "system_management")
        ));
        when(roleMenuRepository.findByRoleCode("ADMIN")).thenReturn(Collections.<RoleMenuEntity>emptyList());
        when(rolePermissionRepository.findByRoleCode("ADMIN")).thenReturn(Collections.emptyList());

        service.updateRoleMenus(
                "admin",
                Arrays.asList("business_line_management", "business_line_management"),
                "operator"
        );

        ArgumentCaptor<RoleMenuEntity> captor = ArgumentCaptor.forClass(RoleMenuEntity.class);
        verify(roleMenuRepository).deleteByRoleCode("ADMIN");
        verify(roleMenuRepository).flush();
        verify(roleMenuRepository, org.mockito.Mockito.times(2)).save(captor.capture());
        List<String> savedKeys = captor.getAllValues().stream()
                .map(RoleMenuEntity::getMenuKey)
                .sorted()
                .collect(Collectors.toList());
        assertEquals(Arrays.asList("business_line_management", "system_management"), savedKeys);
        verify(authCacheInvalidator).invalidateRole("ADMIN");
    }

    @Test
    void updateRoleMenus_shouldRejectUnknownMenuAsBadRequestCandidate() {
        when(roleRepository.findByRoleCode("ADMIN")).thenReturn(Optional.of(role("ADMIN")));
        when(roleMenuRepository.findByRoleCode("ADMIN")).thenReturn(Collections.<RoleMenuEntity>emptyList());
        when(menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc()).thenReturn(Collections.singletonList(
                menu("dashboard", null)
        ));

        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class,
                () -> service.updateRoleMenus("ADMIN", Collections.singletonList("missing"), "operator")
        );

        assertEquals("菜单不存在或已禁用: missing", error.getMessage());
        verify(roleMenuRepository, never()).deleteByRoleCode("ADMIN");
    }

    @Test
    void updateRoleMenus_shouldKeepSuperAdminImmutable() {
        when(roleRepository.findByRoleCode("SUPER_ADMIN")).thenReturn(Optional.of(role("SUPER_ADMIN")));

        IllegalStateException error = assertThrows(
                IllegalStateException.class,
                () -> service.updateRoleMenus("SUPER_ADMIN", Collections.singletonList("dashboard"), "operator")
        );

        assertEquals("超级管理员始终拥有全部菜单和操作权限，不能单独修改", error.getMessage());
        verify(roleMenuRepository, never()).deleteByRoleCode("SUPER_ADMIN");
    }

    @Test
    void createRole_shouldCopyAuthorizationsFromExistingRole() {
        RoleSaveRequest request = new RoleSaveRequest();
        request.setRoleCode("reviewer");
        request.setRoleName("安全审计员");
        request.setCopyFromRoleCode("ADMIN");

        when(roleRepository.findByRoleCode("REVIEWER"))
                .thenReturn(Optional.empty(), Optional.of(role("REVIEWER")), Optional.of(role("REVIEWER")));
        when(roleRepository.findByRoleCode("ADMIN")).thenReturn(Optional.of(role("ADMIN")));
        when(roleMenuRepository.findByRoleCode("ADMIN"))
                .thenReturn(Collections.singletonList(roleMenu("ADMIN", "dashboard")));
        when(rolePermissionRepository.findByRoleCode("ADMIN"))
                .thenReturn(Collections.singletonList(rolePermission("ADMIN", "project:create")));
        when(roleMenuRepository.findByRoleCode("REVIEWER")).thenReturn(Collections.<RoleMenuEntity>emptyList());
        when(rolePermissionRepository.findByRoleCode("REVIEWER")).thenReturn(Collections.<RolePermissionEntity>emptyList());
        when(menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc())
                .thenReturn(Collections.singletonList(menu("dashboard", null)));
        when(permissionRepository.findByEnabledTrueOrderByIdAsc())
                .thenReturn(Collections.singletonList(permission("project:create")));
        when(userRepository.countByRoleCodeIgnoreCase("REVIEWER")).thenReturn(0L);

        RoleDTO created = service.createRole(request, "operator");

        assertEquals("REVIEWER", created.getRoleCode());
        assertEquals("安全审计员", created.getRoleName());
        verify(roleMenuRepository).deleteByRoleCode("REVIEWER");
        verify(rolePermissionRepository).deleteByRoleCode("REVIEWER");
        verify(authCacheInvalidator, org.mockito.Mockito.times(3)).invalidateRole("REVIEWER");
    }

    @Test
    void deleteRole_shouldRejectRoleStillUsedByUsers() {
        when(roleRepository.findByRoleCode("REVIEWER")).thenReturn(Optional.of(role("REVIEWER")));
        when(userRepository.countByRoleCodeIgnoreCase("REVIEWER")).thenReturn(2L);

        IllegalStateException error = assertThrows(
                IllegalStateException.class,
                () -> service.deleteRole("REVIEWER", "operator")
        );

        assertEquals("该角色仍被 2 个用户使用，请先调整用户角色", error.getMessage());
        verify(roleRepository, never()).delete(org.mockito.Mockito.any(RoleEntity.class));
    }

    @Test
    void getRoleAuthorization_shouldHideRetiredMenuGrantedBeforeRetirement() {
        // 「代码仓库」下线前，内置角色默认持有其菜单授权；退役后该键不得再下发给前端
        String retired = RbacDefaults.RETIRED_MENU_KEYS.get(0);
        when(roleRepository.findByRoleCode("ADMIN")).thenReturn(Optional.of(role("ADMIN")));
        when(roleMenuRepository.findByRoleCode("ADMIN")).thenReturn(Arrays.asList(
                roleMenu("ADMIN", "dashboard"),
                roleMenu("ADMIN", retired)
        ));
        when(rolePermissionRepository.findByRoleCode("ADMIN")).thenReturn(Collections.emptyList());

        RbacAuthorizationDTO auth = service.getRoleAuthorization("ADMIN");

        assertEquals(Collections.singletonList("dashboard"), auth.getMenus());
    }

    @Test
    void updateRoleMenus_shouldDropRetiredMenuKeyInsteadOfRejecting() {
        // 授权页可能回传退役前残留的勾选；退役键应被丢弃，而不是让整次保存以「菜单不存在或已禁用」失败
        String retired = RbacDefaults.RETIRED_MENU_KEYS.get(0);
        when(roleRepository.findByRoleCode("ADMIN")).thenReturn(Optional.of(role("ADMIN")));
        when(menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc()).thenReturn(Collections.singletonList(
                menu("dashboard", null)
        ));
        when(roleMenuRepository.findByRoleCode("ADMIN"))
                .thenReturn(Collections.<RoleMenuEntity>emptyList());
        when(rolePermissionRepository.findByRoleCode("ADMIN")).thenReturn(Collections.emptyList());

        service.updateRoleMenus("ADMIN", Arrays.asList("dashboard", retired), "operator");

        ArgumentCaptor<RoleMenuEntity> captor = ArgumentCaptor.forClass(RoleMenuEntity.class);
        verify(roleMenuRepository).save(captor.capture());
        assertEquals(Collections.singletonList("dashboard"),
                captor.getAllValues().stream().map(RoleMenuEntity::getMenuKey).collect(Collectors.toList()));
    }

    @Test
    void createRole_shouldNotCopyRetiredMenuKeyFromTemplateRole() {
        // 新建角色默认以当前选中角色为模板；模板角色若残留退役前的旧授权，复制不得失败
        String retired = RbacDefaults.RETIRED_MENU_KEYS.get(0);
        RoleSaveRequest request = new RoleSaveRequest();
        request.setRoleCode("auditor");
        request.setRoleName("审计员");
        request.setCopyFromRoleCode("USER");

        when(roleRepository.findByRoleCode("AUDITOR"))
                .thenReturn(Optional.empty(), Optional.of(role("AUDITOR")), Optional.of(role("AUDITOR")));
        when(roleRepository.findByRoleCode("USER")).thenReturn(Optional.of(role("USER")));
        when(roleMenuRepository.findByRoleCode("USER")).thenReturn(Arrays.asList(
                roleMenu("USER", "dashboard"),
                roleMenu("USER", retired)
        ));
        when(rolePermissionRepository.findByRoleCode("USER")).thenReturn(Collections.emptyList());
        when(roleMenuRepository.findByRoleCode("AUDITOR")).thenReturn(Collections.<RoleMenuEntity>emptyList());
        when(rolePermissionRepository.findByRoleCode("AUDITOR")).thenReturn(Collections.<RolePermissionEntity>emptyList());
        when(menuRepository.findByEnabledTrueOrderBySortOrderAscIdAsc())
                .thenReturn(Collections.singletonList(menu("dashboard", null)));

        RoleDTO created = service.createRole(request, "operator");

        assertEquals("AUDITOR", created.getRoleCode());
        ArgumentCaptor<RoleMenuEntity> captor = ArgumentCaptor.forClass(RoleMenuEntity.class);
        verify(roleMenuRepository).save(captor.capture());
        assertEquals(Collections.singletonList("dashboard"),
                captor.getAllValues().stream().map(RoleMenuEntity::getMenuKey).collect(Collectors.toList()));
    }

    private RoleEntity role(String code) {
        RoleEntity role = new RoleEntity();
        role.setRoleCode(code);
        role.setRoleName(code);
        role.setEnabled(true);
        return role;
    }

    private RoleMenuEntity roleMenu(String roleCode, String menuKey) {
        RoleMenuEntity entity = new RoleMenuEntity();
        entity.setRoleCode(roleCode);
        entity.setMenuKey(menuKey);
        return entity;
    }

    private RolePermissionEntity rolePermission(String roleCode, String permissionCode) {
        RolePermissionEntity entity = new RolePermissionEntity();
        entity.setRoleCode(roleCode);
        entity.setPermissionCode(permissionCode);
        return entity;
    }

    private MenuEntity menu(String key, String parentKey) {
        MenuEntity menu = new MenuEntity();
        menu.setMenuKey(key);
        menu.setMenuName(key);
        menu.setParentKey(parentKey);
        menu.setPath("/" + key);
        menu.setEnabled(true);
        return menu;
    }

    private PermissionEntity permission(String code) {
        PermissionEntity permission = new PermissionEntity();
        permission.setPermissionCode(code);
        permission.setPermissionName(code);
        permission.setEnabled(true);
        return permission;
    }
}
