package com.codeaudit.code_audit_backend.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import javax.servlet.http.HttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 2026-11-06 权限排查回归（A2）：taint-trace 端点「License 旁路 ≠ 认证旁路」。
 * 旧实现无条件按 LicenseBypassRegistry 跳过 JWT 解析，而 SecurityConfig 对该前缀
 * 无 permitAll（口径：需登录）→ 带 token 也恒 401；且跳过认证等于未登录可探测。
 */
class JwtAuthenticationFilterTaintTraceAuthTest {

    /** 暴露 protected shouldNotFilter 的测试缝。 */
    private static final class TestableFilter extends JwtAuthenticationFilter {
        boolean skip(HttpServletRequest request) {
            return shouldNotFilter(request);
        }
    }

    private static HttpServletRequest request(String method, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        return request;
    }

    @Test
    void taintTrace明细必须走JWT认证() {
        assertFalse(new TestableFilter().skip(request("GET", "/api/taint-trace/vuln/AVL-1")),
                "taint-trace 在 License 旁路清单但需登录——不得跳过 JWT 认证");
        assertFalse(new TestableFilter().skip(request("GET", "/api/taint-trace/vuln/")),
                "前缀本身也不跳过");
    }

    @Test
    void 其余License旁路端点保持跳过语义() {
        assertTrue(new TestableFilter().skip(request("POST", "/api/auth/login")),
                "登录端点照常跳过 JWT（匿名可达）");
        assertTrue(new TestableFilter().skip(request("GET", "/api/license/status")));
        assertTrue(new TestableFilter().skip(request("GET", "/api/system/ui-config")));
    }

    @Test
    void 心跳上报与业务API保持原语义() {
        assertTrue(new TestableFilter().skip(request("POST", "/internal/engine-heartbeat")),
                "心跳走独立 X-Heartbeat-Token 校验，跳过 JWT");
        assertFalse(new TestableFilter().skip(request("GET", "/api/projects")),
                "业务端点照常走 JWT");
    }
}
