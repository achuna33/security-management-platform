package com.audit.service;

import com.audit.dto.RoleCreateRequest;
import com.audit.dto.RoleUpdateRequest;
import com.audit.model.Permission;
import com.audit.model.Role;
import com.audit.model.RolePermission;
import com.audit.model.User;
import com.audit.repository.PermissionRepository;
import com.audit.repository.RolePermissionRepository;
import com.audit.repository.RoleRepository;
import com.audit.repository.UserPermissionRepository;
import com.audit.repository.UserRepository;
import com.audit.util.RoleCapability;
import com.audit.util.RoleConstants;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RoleServiceTest {

    @Mock
    private RolePermissionRepository rolePermissionRepository;
    @Mock
    private PermissionRepository permissionRepository;
    @Mock
    private UserRepository userRepository;
    @Mock
    private UserPermissionRepository userPermissionRepository;
    @Mock
    private PermissionService permissionService;
    @Mock
    private RoleRepository roleRepository;
    @Mock
    private RoleCapabilityCache roleCapabilityCache;
    @Mock
    private PermissionExpansionService permissionExpansionService;

    @InjectMocks
    private RoleService roleService;

    private Permission dashboardPermission;
    private Role auditorRole;

    @BeforeEach
    void setUp() {
        dashboardPermission = new Permission(1L, "仪表盘", "dashboard", "/dashboard", null, 1, "Dashboard");
        auditorRole = builtin(RoleConstants.CODE_AUDITOR, "代码审计", RoleCapability.AUDITOR);
        lenient().when(permissionExpansionService.expandPermissionIds(any()))
                .thenAnswer(invocation -> new ArrayList<>(invocation.getArgument(0)));
        lenient().when(permissionRepository.findAllById(any()))
                .thenAnswer(invocation -> {
                    Collection<Long> ids = invocation.getArgument(0);
                    if (ids != null && ids.contains(1L)) {
                        return Collections.singletonList(dashboardPermission);
                    }
                    return Collections.emptyList();
                });
    }

    @Test
    void assignPermissionsToRoleReplacesExistingMappings() {
        when(roleRepository.findByCodeIgnoreCase(RoleConstants.CODE_AUDITOR))
                .thenReturn(Optional.of(auditorRole));

        roleService.assignPermissionsToRole(RoleConstants.CODE_AUDITOR, Collections.singletonList(1L));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<java.util.List<RolePermission>> captor = ArgumentCaptor.forClass(java.util.List.class);
        InOrder inOrder = inOrder(rolePermissionRepository);
        inOrder.verify(rolePermissionRepository).deleteByRole(RoleConstants.CODE_AUDITOR);
        inOrder.verify(rolePermissionRepository).flush();
        inOrder.verify(rolePermissionRepository).saveAll(captor.capture());
        assertEquals(1, captor.getValue().size());
        assertEquals(RoleConstants.CODE_AUDITOR, captor.getValue().get(0).getRole());
        assertEquals(1L, captor.getValue().get(0).getPermission().getId());
    }

    @Test
    void invalidPermissionDoesNotClearExistingMappings() {
        when(roleRepository.findByCodeIgnoreCase(RoleConstants.CODE_AUDITOR))
                .thenReturn(Optional.of(auditorRole));

        assertThrows(IllegalArgumentException.class, () ->
                roleService.assignPermissionsToRole(
                        RoleConstants.CODE_AUDITOR,
                        Collections.singletonList(99L)));

        verify(rolePermissionRepository, never()).deleteByRole(RoleConstants.CODE_AUDITOR);
    }

    @Test
    void superAdminRoleCannotBeEdited() {
        when(roleRepository.findByCodeIgnoreCase(RoleConstants.SUPER_ADMIN))
                .thenReturn(Optional.of(builtin(RoleConstants.SUPER_ADMIN, "超级管理员", RoleCapability.ADMIN)));

        assertThrows(IllegalArgumentException.class, () ->
                roleService.assignPermissionsToRole(RoleConstants.SUPER_ADMIN, Collections.singletonList(1L)));
    }

    @Test
    void applyRolePermissionsToUsersUpdatesMatchingUsers() {
        User auditor = new User();
        auditor.setId(10L);
        auditor.setRole(RoleConstants.CODE_AUDITOR);

        RolePermission mapping = new RolePermission();
        mapping.setRole(RoleConstants.CODE_AUDITOR);
        mapping.setPermission(dashboardPermission);

        when(roleRepository.findByCodeIgnoreCase(RoleConstants.CODE_AUDITOR))
                .thenReturn(Optional.of(auditorRole));
        when(rolePermissionRepository.findByRole(RoleConstants.CODE_AUDITOR))
                .thenReturn(Collections.singletonList(mapping));
        when(userRepository.findByRoleIgnoreCase(RoleConstants.CODE_AUDITOR))
                .thenReturn(Collections.singletonList(auditor));

        int updated = roleService.applyRolePermissionsToUsers(RoleConstants.CODE_AUDITOR);

        assertEquals(1, updated);
        verify(permissionService).assignPermissionsToUser(eq(auditor), eq(Collections.singletonList(1L)));
    }

    @Test
    void resetRoleDefaultsUsesBuiltInTemplate() {
        when(roleRepository.findByCodeIgnoreCase(RoleConstants.DEVELOPER))
                .thenReturn(Optional.of(builtin(RoleConstants.DEVELOPER, "开发", RoleCapability.DEVELOPER)));
        when(permissionRepository.findByCodeIn(any()))
                .thenReturn(Collections.singletonList(dashboardPermission));
        when(permissionRepository.findAll()).thenReturn(Collections.singletonList(dashboardPermission));

        roleService.resetRoleDefaults(RoleConstants.DEVELOPER);

        verify(rolePermissionRepository).deleteByRole(RoleConstants.DEVELOPER);
        verify(rolePermissionRepository).saveAll(any());
    }

    @Test
    void createCustomRolePersistsAndCopiesTemplatePermissions() {
        when(roleRepository.existsByCodeIgnoreCase("sec_ops")).thenReturn(false);
        when(roleRepository.save(any(Role.class))).thenAnswer(inv -> inv.getArgument(0));
        when(roleRepository.findByCodeIgnoreCase("sec_ops"))
                .thenReturn(Optional.of(custom("sec_ops", "安全运营", RoleCapability.AUDITOR)));
        when(permissionRepository.findByCodeIn(any()))
                .thenReturn(Collections.singletonList(dashboardPermission));
        when(userRepository.countByRoleIgnoreCase("sec_ops")).thenReturn(0L);
        when(rolePermissionRepository.countByRole("sec_ops")).thenReturn(1L);

        RoleCreateRequest request = new RoleCreateRequest();
        request.setRoleCode("sec_ops");
        request.setRoleName("安全运营");
        request.setCapability(RoleCapability.AUDITOR);

        assertEquals("sec_ops", roleService.createRole(request).getRoleCode());
        verify(roleCapabilityCache).refresh();
        verify(rolePermissionRepository).deleteByRole("sec_ops");
        verify(rolePermissionRepository).saveAll(any());
    }

    @Test
    void deleteRoleFailsWhenUsersAssigned() {
        Role custom = custom("sec_ops", "安全运营", RoleCapability.AUDITOR);
        when(roleRepository.findByCodeIgnoreCase("sec_ops")).thenReturn(Optional.of(custom));
        when(userRepository.countByRoleIgnoreCase("sec_ops")).thenReturn(2L);

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> roleService.deleteRole("sec_ops"));
        assertTrue(ex.getMessage().contains("用户"));
        verify(roleRepository, never()).delete(any(Role.class));
    }

    @Test
    void deleteBuiltinRoleRejected() {
        when(roleRepository.findByCodeIgnoreCase(RoleConstants.CODE_AUDITOR))
                .thenReturn(Optional.of(auditorRole));

        assertThrows(IllegalArgumentException.class,
                () -> roleService.deleteRole(RoleConstants.CODE_AUDITOR));
        verify(roleRepository, never()).delete(any(Role.class));
    }

    @Test
    void updateCustomRoleCapabilityAllowed() {
        Role custom = custom("sec_ops", "安全运营", RoleCapability.AUDITOR);
        when(roleRepository.findByCodeIgnoreCase("sec_ops")).thenReturn(Optional.of(custom));
        when(roleRepository.save(any(Role.class))).thenAnswer(inv -> inv.getArgument(0));
        when(userRepository.countByRoleIgnoreCase("sec_ops")).thenReturn(0L);
        when(rolePermissionRepository.countByRole("sec_ops")).thenReturn(0L);

        RoleUpdateRequest request = new RoleUpdateRequest();
        request.setRoleName("运营");
        request.setCapability(RoleCapability.DEVELOPER);

        assertEquals(RoleCapability.DEVELOPER, roleService.updateRole("sec_ops", request).getCapability());
        assertFalse(custom.isBuiltin());
        verify(roleCapabilityCache).refresh();
    }

    private static Role builtin(String code, String name, String capability) {
        Role role = new Role();
        role.setCode(code);
        role.setName(name);
        role.setCapability(capability);
        role.setBuiltin(true);
        return role;
    }

    private static Role custom(String code, String name, String capability) {
        Role role = new Role();
        role.setCode(code);
        role.setName(name);
        role.setCapability(capability);
        role.setBuiltin(false);
        return role;
    }
}
