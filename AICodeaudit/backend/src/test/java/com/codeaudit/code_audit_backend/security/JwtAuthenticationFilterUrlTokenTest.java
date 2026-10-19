package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.util.JwtUtil;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * URL 参数 token 收口回归（2026-10）：
 * JWT 全站支持 ?token= 会让令牌进 URL（访问日志/Referer/浏览器历史泄漏）。
 * 收口后仅 /api/ai-audit/ 前缀的 GET（SSE 订阅，EventSource 无法设置请求头）放行，
 * 其余路径的 query token 降级为未提供；Authorization 头优先于 query。
 */
@ExtendWith(MockitoExtension.class)
class JwtAuthenticationFilterUrlTokenTest {

    @Mock
    private JwtUtil jwtUtil;
    @Mock
    private AuthenticationContextService authenticationContextService;

    private JwtAuthenticationFilter filter;

    @BeforeEach
    void setUp() {
        filter = new JwtAuthenticationFilter();
        ReflectionTestUtils.setField(filter, "jwtUtil", jwtUtil);
        ReflectionTestUtils.setField(filter, "authenticationContextService", authenticationContextService);
        SecurityContextHolder.clearContext();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    private void stubValidToken(String token, String username) {
        AuthenticationContext context = new AuthenticationContext(
                5L, username, new java.util.HashSet<String>(java.util.Collections.singletonList("ROLE_USER")));
        lenient().when(jwtUtil.extractUsername(token)).thenReturn(username);
        lenient().when(jwtUtil.validateToken(token, username)).thenReturn(true);
        lenient().when(authenticationContextService.resolveForJwt(username))
                .thenReturn(Optional.of(context));
    }

    @Test
    void sseSubscriptionAcceptsUrlToken() throws Exception {
        stubValidToken("valid-token", "alice");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/ai-audit/hit-defects");
        request.setParameter("token", "valid-token");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertNotNull(SecurityContextHolder.getContext().getAuthentication(),
                "SSE 订阅端点必须接受 query token（EventSource 无法设置请求头）");
        assertEquals("alice", SecurityContextHolder.getContext().getAuthentication().getName());
    }

    @Test
    void nonSsePathRejectsUrlToken() throws Exception {
        stubValidToken("valid-token", "alice");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/credentials");
        request.setParameter("token", "valid-token");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertNull(SecurityContextHolder.getContext().getAuthentication(),
                "非 SSE 路径的 query token 必须被忽略（当作未认证，由 Security 规则处理）");
        verify(jwtUtil, never()).validateToken(anyString(), anyString());
    }

    @Test
    void postRequestsAreNeverSseSubscriptions() throws Exception {
        stubValidToken("valid-token", "alice");
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/ai-audit/chat");
        request.setParameter("token", "valid-token");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertNull(SecurityContextHolder.getContext().getAuthentication(),
                "POST 不是 SSE 订阅，query token 必须被忽略");
    }

    @Test
    void authorizationHeaderTakesPrecedenceOverUrlToken() throws Exception {
        stubValidToken("header-token", "bob");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/ai-audit/chat");
        request.addHeader("Authorization", "Bearer header-token");
        request.setParameter("token", "garbage-not-a-jwt");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
        assertEquals("bob", SecurityContextHolder.getContext().getAuthentication().getName(),
                "有 Authorization 头时不得解析 query token（头优先）");
    }

    @Test
    void isSseSubscriptionRequestClassifiesByPrefixAndMethod() {
        assertTrue(JwtAuthenticationFilter.isSseSubscriptionRequest(
                new MockHttpServletRequest("GET", "/api/ai-audit/hit-defects")));
        assertFalse(JwtAuthenticationFilter.isSseSubscriptionRequest(
                new MockHttpServletRequest("GET", "/api/credentials")));
        assertFalse(JwtAuthenticationFilter.isSseSubscriptionRequest(
                new MockHttpServletRequest("POST", "/api/ai-audit/chat")));
    }
}
