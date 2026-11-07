package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.RoleRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.security.AuthCacheInvalidator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Arrays;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 2026-11-06 权限排查回归（B1 纵深防御）：末位超管保护——删除/禁用/降级最后一个
 * 启用状态超管会把平台管理面整体锁死（controller 层级守卫之上的 service 层兜底）。
 */
class UserServiceImplLastSuperAdminGuardTest {

    private UserRepository userRepository;
    private UserServiceImpl service;

    private static User user(long id, String roleEnum, User.UserStatus status) {
        User u = new User();
        u.setId(id);
        u.setUsername("u" + id);
        u.setEmail("u" + id + "@local");
        u.setPassword("hash");
        u.setRole(User.UserRole.valueOf(roleEnum));
        u.setStatus(status);
        return u;
    }

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        service = new UserServiceImpl(userRepository, mock(RoleRepository.class),
                mock(PasswordEncoder.class), mock(AuthCacheInvalidator.class));
    }

    private void onlySuperAdmin(User superAdmin) {
        when(userRepository.findAll()).thenReturn(Arrays.asList(superAdmin));
        when(userRepository.findById(superAdmin.getId())).thenReturn(Optional.of(superAdmin));
    }

    @Test
    void 删除末位启用超管必须拒绝() {
        User last = user(1L, "super_admin", User.UserStatus.active);
        onlySuperAdmin(last);
        assertThrows(RuntimeException.class, () -> service.deleteUser(1L),
                "删除最后一个启用超管 = 管理面锁死");
    }

    @Test
    void 禁用末位启用超管必须拒绝() {
        User last = user(1L, "super_admin", User.UserStatus.active);
        onlySuperAdmin(last);
        assertThrows(RuntimeException.class, () -> service.deactivateUser(1L));
    }

    @Test
    void 还有其他启用超管时操作放行() {
        User a = user(1L, "super_admin", User.UserStatus.active);
        User b = user(2L, "super_admin", User.UserStatus.active);
        when(userRepository.findAll()).thenReturn(Arrays.asList(a, b));
        when(userRepository.findById(1L)).thenReturn(Optional.of(a));
        when(userRepository.save(any(User.class))).thenReturn(a);
        assertDoesNotThrow(() -> service.deactivateUser(1L), "仍有另一启用超管：允许禁用");
    }

    @Test
    void 末位超管的纯密码更新不受影响() {
        // 防误伤：请求不带角色字段、不带状态 → 仅改用户名/邮箱/密码，不得被降级守卫拦截
        User last = user(1L, "super_admin", User.UserStatus.active);
        onlySuperAdmin(last);
        when(userRepository.findByUsername(any())).thenReturn(null);
        when(userRepository.findByEmail(any())).thenReturn(null);
        when(userRepository.save(any(User.class))).thenReturn(last);

        User request = new User();
        request.setUsername("u1");
        request.setEmail("new@example.com");
        request.setPassword("NewPass123");
        assertDoesNotThrow(() -> service.updateUser(1L, request),
                "无角色/状态变更的更新不得被末位超管守卫误拦");
    }

    @Test
    void 末位超管的显式降级必须拒绝() {
        User last = user(1L, "super_admin", User.UserStatus.active);
        onlySuperAdmin(last);
        when(userRepository.findByUsername(any())).thenReturn(null);
        when(userRepository.findByEmail(any())).thenReturn(null);

        User request = new User();
        request.setUsername("u1");
        request.setEmail("new@example.com");
        request.setRoleCode("ADMIN");
        assertThrows(IllegalArgumentException.class, () -> service.updateUser(1L, request),
                "显式降级最后一个启用超管必须拒绝");
    }
}
