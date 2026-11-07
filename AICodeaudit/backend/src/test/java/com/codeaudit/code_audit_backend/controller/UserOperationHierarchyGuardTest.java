package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.service.UserService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 2026-11-06 权限排查回归（B1 垂直提权）：用户管理操作层级守卫。
 *
 * <p>旧守卫 canAssignRequestedRole 只校验「角色字段是否变更」：ADMIN（默认持有
 * perm:user:update/status/delete）对 SUPER_ADMIN 发起<b>不带角色字段</b>的更新
 * （请求体带 password 即覆盖密码）或直接 deactivate/delete 均放行——完整垂直提权。
 * 修复后：非超管只能操作角色层级严格低于自己的账号。</p>
 */
class UserOperationHierarchyGuardTest {

    private UserService userService;
    private UserController controller;

    private static Authentication operator(String... authorities) {
        TestingAuthenticationToken token = new TestingAuthenticationToken("operator", "n/a", authorities);
        token.setAuthenticated(true);
        return token;
    }

    private static User userWithRole(String roleEnumName) {
        User u = new User();
        u.setId(7L);
        u.setUsername("target");
        u.setEmail("t@local");
        u.setPassword("hash");
        u.setStatus(User.UserStatus.active);
        if (roleEnumName != null) {
            u.setRole(User.UserRole.valueOf(roleEnumName));
        }
        return u;
    }

    @BeforeEach
    void setUp() {
        userService = mock(UserService.class);
        controller = new UserController(userService);
    }

    // ---- 层级规则（纯函数口径） ----

    @Test
    void 层级规则_非超管只能操作严格低阶账号() {
        Authentication admin = operator("ROLE_ADMIN", "perm:user:update");
        assertTrue(UserController.canOperateOnTarget(userWithRole("user"), admin), "ADMIN → USER 允许");
        assertFalse(UserController.canOperateOnTarget(userWithRole("admin"), admin), "ADMIN → ADMIN 同级禁止");
        assertFalse(UserController.canOperateOnTarget(userWithRole("super_admin"), admin), "ADMIN → SUPER_ADMIN 禁止（旧口径此处放行→提权）");

        Authentication superAdmin = operator("ROLE_SUPER_ADMIN");
        assertTrue(UserController.canOperateOnTarget(userWithRole("super_admin"), superAdmin), "超管不受层级限制");
        assertTrue(UserController.canOperateOnTarget(userWithRole("admin"), superAdmin));
    }

    // ---- updateUser 端点（Mockito 服务桩） ----

    @Test
    void admin对超管的无角色更新须403_密码不可被覆盖() {
        when(userService.getUserById(7L)).thenReturn(userWithRole("super_admin"));
        User request = new User();
        request.setUsername("target");
        request.setEmail("attacker@local");
        request.setPassword("Attacker123"); // 不带角色字段：旧守卫视作「角色未变更」直接放行
        ResponseEntity<?> resp = controller.updateUser(7L, request,
                operator("ROLE_ADMIN", "perm:user:update"));
        assertEquals(403, resp.getStatusCodeValue(), "ADMIN 改超管（含密码覆盖）必须拒绝");
        verify(userService, never()).updateUser(eq(7L), any(User.class));
    }

    @Test
    void admin对普通用户的更新仍可用() {
        when(userService.getUserById(7L)).thenReturn(userWithRole("user"));
        when(userService.updateUser(eq(7L), any(User.class))).thenReturn(userWithRole("user"));
        User request = new User();
        request.setUsername("target");
        request.setEmail("new@local");
        ResponseEntity<?> resp = controller.updateUser(7L, request,
                operator("ROLE_ADMIN", "perm:user:update"));
        assertEquals(200, resp.getStatusCodeValue(), "ADMIN → USER 正常管理不受影响");
    }

    // ---- deactivate / delete 端点 ----

    @Test
    void admin禁用超管须403() {
        when(userService.getUserById(7L)).thenReturn(userWithRole("super_admin"));
        ResponseEntity<Void> resp = controller.deactivateUser(7L, operator("ROLE_ADMIN", "perm:user:status"));
        assertEquals(403, resp.getStatusCodeValue(), "ADMIN 禁用超管 = 平台接管，必须拒绝");
        verify(userService, never()).deactivateUser(7L);
    }

    @Test
    void admin删除超管须403_删除普通用户不受影响() {
        when(userService.getUserById(7L)).thenReturn(userWithRole("super_admin"));
        assertEquals(403, controller.deleteUser(7L, operator("ROLE_ADMIN", "perm:user:delete"))
                .getStatusCodeValue());
        verify(userService, never()).deleteUser(7L);

        when(userService.getUserById(8L)).thenReturn(userWithRole("user"));
        assertEquals(204, controller.deleteUser(8L, operator("ROLE_ADMIN", "perm:user:delete"))
                .getStatusCodeValue());
    }

    @Test
    void 超管操作不受层级限制() {
        when(userService.getUserById(7L)).thenReturn(userWithRole("super_admin"));
        assertEquals(204, controller.deactivateUser(7L, operator("ROLE_SUPER_ADMIN"))
                .getStatusCodeValue());
        verify(userService).deactivateUser(7L);
    }
}
