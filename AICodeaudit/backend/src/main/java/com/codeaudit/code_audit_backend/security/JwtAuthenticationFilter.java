package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.engine.EngineHeartbeatPaths;
import com.codeaudit.code_audit_backend.license.LicenseBypassRegistry;
import com.codeaudit.code_audit_backend.util.JwtUtil;
import com.codeaudit.common.error.ErrorCode;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Optional;
import java.util.stream.Collectors;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    @Autowired
    private JwtUtil jwtUtil;
    
    @Autowired
    private AuthenticationContextService authenticationContextService;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = LicenseEnforcementFilter.resolveApiPath(request);
        if (EngineHeartbeatPaths.isIngest(request.getMethod(), path)) {
            return true;
        }
        // 2026-11-06 权限排查修复：taint-trace 在 License 旁路清单（未激活/过期仍可看）
        // 但按 SecurityConfig 口径「需登录」——三层意图此前互相矛盾：本过滤器无条件
        // 跳过 JWT 解析（不建立认证），而 SecurityConfig 无对应 permitAll，落入
        // anyRequest().authenticated() → 带合法 token 也恒 401（fail-closed 死锁）。
        // License 旁路 ≠ 认证旁路：此端点照常走 JWT 认证。
        if ("GET".equalsIgnoreCase(request.getMethod()) && path.startsWith("/api/taint-trace/vuln/")) {
            return false;
        }
        return LicenseBypassRegistry.isAllowedWithoutLicense(request.getMethod(), path);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        if (SecurityContextHolder.getContext().getAuthentication() != null
                && SecurityContextHolder.getContext().getAuthentication().isAuthenticated()) {
            filterChain.doFilter(request, response);
            return;
        }

        // 从请求头中获取Authorization
        String authorizationHeader = request.getHeader("Authorization");

        if (authorizationHeader != null && authorizationHeader.startsWith("Bearer aica_sk_")) {
            filterChain.doFilter(request, response);
            return;
        }

        String username = null;
        String token = null;

        // Authorization 头优先；URL 参数 token 仅对 SSE 订阅端点（EventSource 无法设置
        // 请求头）放行——全站放行会让 JWT 进 URL，经访问日志/Referer/浏览器历史泄漏
        //（2026-10 收口；非白名单路径的 query token 降级为未提供，走正常认证规则）
        boolean sseSubscription = isSseSubscriptionRequest(request);
        String urlToken = request.getParameter("token");
        if (authorizationHeader != null && authorizationHeader.startsWith("Bearer ")) {
            token = authorizationHeader.substring(7);
            try {
                username = jwtUtil.extractUsername(token);
            } catch (Exception e) {
                log.warn("Authorization头中的token解析失败 uri={} err={}", request.getRequestURI(), e.getMessage());
                FilterErrorWriter.write(response, ErrorCode.UNAUTHORIZED);
                return;
            }
        } else if (urlToken != null && !urlToken.isEmpty()) {
            if (!sseSubscription) {
                log.warn("拒绝 URL 参数 token（仅 SSE 订阅端点允许） uri={}", request.getRequestURI());
            } else {
                try {
                    username = jwtUtil.extractUsername(urlToken);
                    token = urlToken;
                } catch (Exception e) {
                    // token格式非法（如空串、非JWT字符串），返回401而非抛出500
                    log.warn("URL参数中的token解析失败 uri={} err={}", request.getRequestURI(), e.getMessage());
                    FilterErrorWriter.write(response, ErrorCode.UNAUTHORIZED);
                    return;
                }
            }
        }

        // 如果用户名不为空且当前没有认证信息
        if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            Optional<AuthenticationContext> authContext = authenticationContextService.resolveForJwt(username);
            if (authContext.isPresent() && jwtUtil.validateToken(token, username)) {
                AuthenticationContext context = authContext.get();
                UsernamePasswordAuthenticationToken authenticationToken = new UsernamePasswordAuthenticationToken(
                        context.getUsername(),
                        null,
                        context.getGrantedAuthorities().stream().map(SimpleGrantedAuthority::new).collect(Collectors.toList())
                );
                authenticationToken.setDetails(new JwtAuthenticationDetails(
                        new WebAuthenticationDetailsSource().buildDetails(request),
                        context.getUserId()
                ));
                // 设置认证信息到安全上下文
                SecurityContextHolder.getContext().setAuthentication(authenticationToken);
            } else {
                // 令牌无效，返回401
                log.warn("token验证失败 username={} uri={}", username, request.getRequestURI());
                FilterErrorWriter.write(response, ErrorCode.UNAUTHORIZED);
                return;
            }
        }

        // 继续执行过滤器链；未认证请求由 Spring Security 的 permitAll / authenticated 规则处理
        filterChain.doFilter(request, response);
    }

    /**
     * SSE 订阅请求：/api/ai-audit/ 前缀的 GET（hit-defects、execution/stream、
     * report/generate-md、chat 等 EventSource 端点都挂在该前缀下）。
     */
    static boolean isSseSubscriptionRequest(HttpServletRequest request) {
        if (!"GET".equalsIgnoreCase(request.getMethod())) {
            return false;
        }
        String path = LicenseEnforcementFilter.resolveApiPath(request);
        return path != null && path.startsWith("/api/ai-audit/");
    }
}
