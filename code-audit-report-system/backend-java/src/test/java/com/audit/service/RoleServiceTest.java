package com.audit.service;

import com.audit.model.Permission;
import com.audit.model.RolePermission;
import com.audit.model.User;
import com.audit.repository.PermissionRepository;
import com.audit.repository.RolePermissionRepository;
import com.audit.repository.UserRepository;
import com.audit.util.RoleConstants;
import org.junit.jupiter.api.BeforeEach;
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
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
    private PermissionService permissionService;

    @InjectMocks
    private RoleService roleService;

    private Permission dashboardPermission;

    @BeforeEach
    void setUp() {
        dashboardPermission = new Permission(1L, "仪表盘", "dashboard", "/dashboard", null, 1, "Dashboard");
    }

    @Test
    void assignPermissionsToRoleReplacesExistingMappings() {
        when(permissionRepository.findById(1L)).thenReturn(Optional.of(dashboardPermission));

        roleService.assignPermissionsToRole(RoleConstants.CODE_AUDITOR, Collections.singletonList(1L));

        verify(rolePermissionRepository).deleteByRole(RoleConstants.CODE_AUDITOR);
        ArgumentCaptor<RolePermission> captor = ArgumentCaptor.forClass(RolePermission.class);
        verify(rolePermissionRepository).save(captor.capture());
        assertEquals(RoleConstants.CODE_AUDITOR, captor.getValue().getRole());
        assertEquals(1L, captor.getValue().getPermission().getId());
    }

    @Test
    void superAdminRoleCannotBeEdited() {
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

        when(rolePermissionRepository.findByRole(RoleConstants.CODE_AUDITOR))
                .thenReturn(Collections.singletonList(mapping));
        when(userRepository.findAll()).thenReturn(Collections.singletonList(auditor));

        int updated = roleService.applyRolePermissionsToUsers(RoleConstants.CODE_AUDITOR);

        assertEquals(1, updated);
        verify(permissionService).assignPermissionsToUser(eq(auditor), eq(Collections.singletonList(1L)));
    }

    @Test
    void resetRoleDefaultsUsesBuiltInTemplate() {
        when(permissionRepository.findAll()).thenReturn(Collections.singletonList(dashboardPermission));
        when(permissionRepository.findById(1L)).thenReturn(Optional.of(dashboardPermission));

        roleService.resetRoleDefaults(RoleConstants.DEVELOPER);

        verify(rolePermissionRepository).deleteByRole(RoleConstants.DEVELOPER);
        verify(rolePermissionRepository).save(any(RolePermission.class));
    }
}
