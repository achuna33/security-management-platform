package com.codeaudit.code_audit_backend.citoken;

import com.codeaudit.code_audit_backend.security.CachedBodyHttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * CI token 项目作用域收口回归（2026-10 · 审计第二类绕过点）：
 * 1. 项目绑定 token 触发扫描：body 携带的 projectId 与绑定项目不一致必须拒绝
 *    （原实现 body 里的 projectId 解析不到即放行——跨项目触发绕过）；
 * 2. 解析不到 projectId 一律拒绝（fail-closed），全局 token 仍放行；
 * 3. 读/导出端点（audit-tasks / vulnerabilities/export）同样受项目作用域约束。
 */
class CiTokenProjectScopeTest {

    private CiTokenService ciTokenService;
    private CiTokenAuthorizationSupport support;

    @BeforeEach
    void setUp() {
        ciTokenService = mock(CiTokenService.class);
        when(ciTokenService.readScopes(any(CiToken.class))).thenReturn(
                Arrays.asList("scan:trigger", "scan:read"));
        support = new CiTokenAuthorizationSupport(ciTokenService);
    }

    private static CiToken token(Long projectId) {
        CiToken token = new CiToken();
        token.setId(1L);
        token.setProjectId(projectId);
        return token;
    }

    private static CachedBodyHttpServletRequest postWithBody(String uri, String json) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", uri);
        request.setContentType("application/json");
        request.setContent(json.getBytes(StandardCharsets.UTF_8));
        return new CachedBodyHttpServletRequest(request);
    }

    @Test
    void boundTokenCannotTriggerScanForForeignProjectInBody() throws Exception {
        CachedBodyHttpServletRequest request =
                postWithBody("/api/scan-tasks", "{\"projectId\":99,\"engine\":\"INTERNAL\"}");
        assertFalse(support.authorize(request, token(7L)),
                "body 目标项目(99)≠token 绑定项目(7)：跨项目触发必须拒绝");
    }

    @Test
    void boundTokenCanTriggerScanForOwnProjectInBody() throws Exception {
        CachedBodyHttpServletRequest request =
                postWithBody("/api/scan-tasks", "{\"projectId\":7,\"engine\":\"INTERNAL\"}");
        assertTrue(support.authorize(request, token(7L)));
    }

    @Test
    void boundTokenWithoutResolvableProjectIsRejectedFailClosed() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/scan-tasks");
        assertFalse(support.authorize(request, token(7L)),
                "解析不到目标项目必须拒绝（fail-closed，原实现放行即绕过点）");
    }

    @Test
    void globalTokenWithoutProjectBindingIsAllowed() throws Exception {
        CachedBodyHttpServletRequest request =
                postWithBody("/api/scan-tasks", "{\"projectId\":99}");
        assertTrue(support.authorize(request, token(null)), "全局 token（未绑定项目）保留不限项目语义");
    }

    @Test
    void boundTokenReadEndpointsAreProjectScoped() {
        MockHttpServletRequest foreign = new MockHttpServletRequest("GET", "/api/vulnerabilities/export");
        foreign.setParameter("projectId", "99");
        assertFalse(support.authorize(foreign, token(7L)),
                "跨项目漏洞导出必须拒绝（原实现只查 scope 不查项目）");

        MockHttpServletRequest own = new MockHttpServletRequest("GET", "/api/vulnerabilities/export");
        own.setParameter("projectId", "7");
        assertTrue(support.authorize(own, token(7L)));

        MockHttpServletRequest unscoped = new MockHttpServletRequest("GET", "/api/audit-tasks");
        assertFalse(support.authorize(unscoped, token(7L)),
                "绑定 token 的无项目过滤读请求必须拒绝（否则可见全库任务）");
    }
}
