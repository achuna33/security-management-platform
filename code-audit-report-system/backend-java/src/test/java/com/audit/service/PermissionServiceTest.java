package com.audit.service;

import com.audit.model.Permission;
import com.audit.model.User;
import com.audit.model.UserPermission;
import com.audit.repository.PermissionRepository;
import com.audit.repository.UserPermissionRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.inOrder;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyIterable;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PermissionServiceTest {

    @Mock
    private PermissionRepository permissionRepository;
    @Mock
    private UserPermissionRepository userPermissionRepository;
    @Mock
    private PermissionExpansionService permissionExpansionService;

    @InjectMocks
    private PermissionService permissionService;

    @Test
    void invalidPermissionDoesNotClearExistingUserMappings() {
        User user = new User();
        user.setId(7L);
        when(permissionExpansionService.expandPermissionIds(anyCollection()))
                .thenReturn(Collections.singletonList(99L));
        when(permissionRepository.findAllById(anyIterable()))
                .thenReturn(Collections.emptyList());

        assertThrows(IllegalArgumentException.class, () ->
                permissionService.assignPermissionsToUser(user, Collections.singletonList(99L)));

        verify(userPermissionRepository, never()).deleteByUserId(7L);
    }

    @Test
    void duplicatePermissionIdsAreSavedOnce() {
        User user = new User();
        user.setId(7L);
        Permission permission = permission(1L, "仪表盘", "dashboard", "/dashboard", null);
        when(permissionExpansionService.expandPermissionIds(anyCollection()))
                .thenReturn(Collections.singletonList(1L));
        when(permissionRepository.findAllById(anyIterable()))
                .thenReturn(Collections.singletonList(permission));

        permissionService.assignPermissionsToUser(user, Arrays.asList(1L, 1L, null));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<UserPermission>> captor = ArgumentCaptor.forClass(List.class);
        InOrder inOrder = inOrder(userPermissionRepository);
        inOrder.verify(userPermissionRepository).deleteByUserId(7L);
        inOrder.verify(userPermissionRepository).flush();
        inOrder.verify(userPermissionRepository).saveAll(captor.capture());
        assertEquals(1, captor.getValue().size());
        assertEquals(1L, captor.getValue().get(0).getPermission().getId());
    }

    @Test
    void catalogMigrationKeepsLegacyApprovalRecordByPath() {
        Permission legacyVulnerability = permission(
                1L, "漏洞管理", "vulnerabilities", "/vulnerabilities", null);
        Permission legacyApproval = permission(
                2L, "漏洞审批", "vulnerabilities", "/vulnerability-approvals", null);
        when(permissionRepository.findAll())
                .thenReturn(Arrays.asList(legacyVulnerability, legacyApproval));

        permissionService.initPermissions();

        assertEquals("vulnerabilities", legacyVulnerability.getCode());
        assertEquals("/vulnerabilities", legacyVulnerability.getPath());
        assertEquals("vulnerability-approvals", legacyApproval.getCode());
        assertEquals("/vulnerability-approvals", legacyApproval.getPath());
        verify(permissionRepository).saveAll(org.mockito.ArgumentMatchers.anyList());
    }

    @Test
    void catalogIncludesMyVulnerabilitiesPermission() {
        when(permissionRepository.findAll()).thenReturn(Collections.emptyList());

        permissionService.initPermissions();

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<Permission>> captor = ArgumentCaptor.forClass(List.class);
        verify(permissionRepository).saveAll(captor.capture());
        assertTrue(captor.getValue().stream().anyMatch(permission ->
                "vulnerabilities-my".equals(permission.getCode())
                        && "/vulnerabilities/my".equals(permission.getPath())));
    }

    @Test
    void catalogIncludesHighRiskActionPermissions() {
        when(permissionRepository.findAll()).thenReturn(Collections.emptyList());

        permissionService.initPermissions();

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<Permission>> captor = ArgumentCaptor.forClass(List.class);
        verify(permissionRepository).saveAll(captor.capture());
        List<String> codes = captor.getValue().stream()
                .map(Permission::getCode)
                .collect(java.util.stream.Collectors.toList());
        assertTrue(codes.contains("vulnerabilities-delete"));
        assertTrue(codes.contains("vulnerabilities-close"));
        assertTrue(codes.contains("systems-import-create"));
        assertTrue(codes.contains("systems-import-overwrite"));
        assertTrue(codes.contains("host-assets-import-create"));
        assertTrue(codes.contains("host-assets-import-overwrite"));
        assertTrue(codes.contains("projects-delete"));
        assertTrue(codes.contains("roles-manage"));
    }

    @Test
    void catalogUsesTabbedPlatformSettingsRoutes() {
        when(permissionRepository.findAll()).thenReturn(Collections.emptyList());

        permissionService.initPermissions();

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<Permission>> captor = ArgumentCaptor.forClass(List.class);
        verify(permissionRepository).saveAll(captor.capture());
        List<Permission> catalog = captor.getValue();

        assertTrue(catalog.stream().anyMatch(permission ->
                "security-designs".equals(permission.getCode())
                        && "system".equals(permission.getParentCode())
                        && "/system/security-rules/design".equals(permission.getPath())));
        assertTrue(catalog.stream().anyMatch(permission ->
                "vuln-tags".equals(permission.getCode())
                        && "/system/business-rules/vuln-tags".equals(permission.getPath())));
        assertTrue(catalog.stream().anyMatch(permission ->
                "mail-config".equals(permission.getCode())
                        && "/system/integrations/notification".equals(permission.getPath())));
    }

    @Test
    void actionCatalogMatchesByCodeInsteadOfBlankPathOrder() {
        Permission existingExport = permission(
                10L, "漏洞导出", "vulnerabilities-export", "", "vulnerabilities");
        Permission existingImport = permission(
                11L, "漏洞导入", "vulnerabilities-import", "", "vulnerabilities");
        when(permissionRepository.findAll()).thenReturn(Arrays.asList(existingExport, existingImport));

        permissionService.initPermissions();

        assertEquals("vulnerabilities-export", existingExport.getCode());
        assertEquals("vulnerabilities-import", existingImport.getCode());
    }

    private Permission permission(Long id, String name, String code, String path, String parentCode) {
        return new Permission(id, name, code, path, parentCode, 1, "Icon");
    }
}
