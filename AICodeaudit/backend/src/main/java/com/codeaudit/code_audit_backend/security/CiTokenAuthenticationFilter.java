package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.citoken.CiToken;
import com.codeaudit.code_audit_backend.citoken.CiTokenAuthentication;
import com.codeaudit.code_audit_backend.citoken.CiTokenAuthorizationSupport;
import com.codeaudit.code_audit_backend.citoken.CiTokenService;
import com.codeaudit.common.error.ErrorCode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import java.util.Optional;

@Component
@RequiredArgsConstructor
@Slf4j
public class CiTokenAuthenticationFilter extends OncePerRequestFilter {

    private final CiTokenService ciTokenService;
    private final CiTokenAuthorizationSupport ciTokenAuthorizationSupport;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String authorization = request.getHeader("Authorization");
        return authorization == null || !authorization.startsWith("Bearer " + CiTokenService.TOKEN_PREFIX);
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        String authorization = request.getHeader("Authorization");
        String rawToken = authorization.substring("Bearer ".length()).trim();
        Optional<CiToken> tokenEntity = ciTokenService.validateRawToken(rawToken);
        if (!tokenEntity.isPresent()) {
            FilterErrorWriter.write(response, ErrorCode.UNAUTHORIZED);
            return;
        }

        CiToken token = tokenEntity.get();
        // 作用域校验需要读取 JSON body 里的 projectId（触发扫描的真实形态），预读缓存并重放
        HttpServletRequest effectiveRequest = request;
        if ("POST".equalsIgnoreCase(request.getMethod())
                && request.getContentType() != null
                && request.getContentType().toLowerCase().contains("json")) {
            try {
                effectiveRequest = new CachedBodyHttpServletRequest(request);
            } catch (IOException e) {
                log.warn("CI token 请求体预读失败，按未解析处理: {}", e.getMessage());
            }
        }
        if (!ciTokenAuthorizationSupport.authorize(effectiveRequest, token)) {
            FilterErrorWriter.write(response, ErrorCode.FORBIDDEN);
            return;
        }

        List<String> scopes = ciTokenService.readScopes(token);
        CiTokenAuthentication authentication = new CiTokenAuthentication(token.getId(), token.getProjectId(), scopes);
        SecurityContextHolder.getContext().setAuthentication(authentication);
        ciTokenService.touchLastUsed(token.getId());
        filterChain.doFilter(effectiveRequest, response);
    }
}
