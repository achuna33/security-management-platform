package com.codeaudit.code_audit_backend.finding;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 台账写权限判定本身：显式放行 ROLE_SUPER_ADMIN、认对应 perm、开关关闭恒放行。 */
class FindingAuthorizationTest {

    private final FindingRegistryProperties properties = new FindingRegistryProperties();
    private final FindingAuthorization authorization = new FindingAuthorization(properties);

    @AfterEach
    void clearSecurity() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void requiresTheMatchingPermissionOrTheSuperAdminRole() {
        authenticate("perm:vulnerability:update_status");
        assertTrue(authorization.canUpdate());
        assertFalse(authorization.canDelete(), "改状态的权限不能删快照行");

        authenticate("ROLE_SUPER_ADMIN");
        assertTrue(authorization.canUpdate());
        assertTrue(authorization.canDelete());

        // 管理员角色本身不等于权限码：库里给管理员的 perm 才算
        authenticate("ROLE_ADMIN");
        assertFalse(authorization.canUpdate());

        authenticate("ROLE_USER", "perm:vulnerability:delete");
        assertFalse(authorization.canUpdate());
        assertTrue(authorization.canDelete());
    }

    @Test
    void deniesWhenThereIsNoAuthenticatedUser() {
        assertFalse(authorization.canUpdate());

        TestingAuthenticationToken unauthenticated = new TestingAuthenticationToken("anon", "n", "ROLE_USER");
        SecurityContextHolder.getContext().setAuthentication(unauthenticated);
        assertFalse(authorization.canUpdate());
    }

    @Test
    void switchOffMakesBothChecksAlwaysPass() {
        properties.setServerAuthorizationEnabled(false);

        // 没有任何认证信息也放行（方法级校验不再拦；URL 级的登录要求由 SecurityConfig 负责）
        assertTrue(authorization.canUpdate());
        authenticate("ROLE_USER");
        assertTrue(authorization.canUpdate());
        assertTrue(authorization.canDelete());

        properties.setServerAuthorizationEnabled(true);
        assertFalse(authorization.canUpdate());
    }

    private static void authenticate(String... authorities) {
        TestingAuthenticationToken auth = new TestingAuthenticationToken("tester", "n/a", authorities);
        auth.setAuthenticated(true);
        SecurityContextHolder.getContext().setAuthentication(auth);
    }
}
