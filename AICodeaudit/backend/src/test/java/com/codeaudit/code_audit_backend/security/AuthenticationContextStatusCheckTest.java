package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.service.RbacService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 2026-11-06 权限排查回归（B2）：禁用/锁定账号的存量 JWT 必须即刻失效。
 *
 * <p>旧实现 resolveForJwt 只取 id/username/roleCode，从不检查 status——deactivate 后
 * 已发 token 仍全权限可用至自然过期（默认 24h），「封禁失陷账号」这一核心控制失效。</p>
 */
class AuthenticationContextStatusCheckTest {

    private UserRepository userRepository;
    private RbacService rbacService;
    private AuthenticationContextService service;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        rbacService = mock(RbacService.class);
        AuthCacheProperties properties = new AuthCacheProperties();
        service = new AuthenticationContextService(userRepository, rbacService, properties);
        service.initCaches();
        when(rbacService.getGrantedAuthoritiesByRoleCode("ADMIN"))
                .thenReturn(java.util.Collections.singleton("ROLE_ADMIN"));
    }

    private static User userWithStatus(User.UserStatus status) {
        User u = new User();
        u.setId(1L);
        u.setUsername("eve");
        u.setEmail("eve@local");
        u.setStatus(status);
        u.setRole(User.UserRole.admin);
        return u;
    }

    @Test
    void 禁用账号的JWT必须解析为空() {
        when(userRepository.findByUsername("eve")).thenReturn(userWithStatus(User.UserStatus.inactive));
        assertFalse(service.resolveForJwt("eve").isPresent(),
                "inactive 账号的存量 token 不得继续建立认证");
    }

    @Test
    void 锁定账号的JWT必须解析为空() {
        when(userRepository.findByUsername("eve")).thenReturn(userWithStatus(User.UserStatus.locked));
        assertFalse(service.resolveForJwt("eve").isPresent(),
                "locked 账号的存量 token 不得继续建立认证");
    }

    @Test
    void 启用账号正常放行_null状态按历史数据容忍() {
        when(userRepository.findByUsername("eve")).thenReturn(userWithStatus(User.UserStatus.active));
        Optional<AuthenticationContext> present = service.resolveForJwt("eve");
        assertTrue(present.isPresent(), "active 账号正常认证");

        User legacy = userWithStatus(User.UserStatus.active);
        legacy.setStatus(null);
        when(userRepository.findByUsername("legacy")).thenReturn(legacy);
        assertTrue(service.resolveForJwt("legacy").isPresent(),
                "null 状态按 active 容忍（parseUserStatus 同口径，兼容历史数据）");
    }

    @Test
    void 缓存失效后重查DB同样执行状态检查() {
        // 第一拍：active → 认证成功并入缓存
        when(userRepository.findByUsername("eve")).thenReturn(userWithStatus(User.UserStatus.active));
        assertTrue(service.resolveForJwt("eve").isPresent());

        // 管理员禁用并失效缓存（UserServiceImpl.deactivateUser 会调 invalidateUser）
        service.invalidateUser("eve");
        when(userRepository.findByUsername("eve")).thenReturn(userWithStatus(User.UserStatus.inactive));

        assertFalse(service.resolveForJwt("eve").isPresent(),
                "缓存失效后重查到的 inactive 状态必须拒绝（旧实现照常放行）");
    }
}
