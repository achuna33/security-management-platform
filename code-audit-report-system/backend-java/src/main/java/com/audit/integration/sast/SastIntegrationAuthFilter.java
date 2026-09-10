package com.audit.integration.sast;

import com.audit.exception.ApiErrorCode;
import com.audit.exception.ApiErrorResponse;
import com.audit.service.SastIntegrationConfigService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.Map;

/**
 * Validates {@code X-Integration-Token} for SAST integration endpoints.
 */
@Component
public class SastIntegrationAuthFilter extends OncePerRequestFilter {

    public static final String INTEGRATION_TOKEN_HEADER = "X-Integration-Token";
    public static final String INTEGRATION_PATH_PREFIX = "/api/integrations/sast/";

    @Autowired
    private SastIntegrationConfigService configService;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String path = request.getRequestURI();
        if (path != null && path.startsWith(INTEGRATION_PATH_PREFIX)) {
            SastIntegrationConfigService.EffectiveConfig config = configService.getEffectiveConfig();
            if (!config.isEnabled()) {
                writeErrorBody(response, ApiErrorCode.SERVICE_UNAVAILABLE, "SAST integration is disabled");
                return;
            }
            String token = request.getHeader(INTEGRATION_TOKEN_HEADER);
            if (!StringUtils.hasText(config.getSyncToken())
                    || !StringUtils.hasText(token)
                    || !tokenMatches(config.getSyncToken(), token)) {
                writeErrorBody(response, ApiErrorCode.UNAUTHORIZED, "Invalid integration token");
                return;
            }
            if (SecurityContextHolder.getContext().getAuthentication() == null) {
                UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                        IntegrationSyncConstants.PRINCIPAL,
                        null,
                        Collections.singletonList(
                                new SimpleGrantedAuthority(IntegrationSyncConstants.AUTHORITY)));
                SecurityContextHolder.getContext().setAuthentication(auth);
            }
        }
        filterChain.doFilter(request, response);
    }

    /**
     * 机器对机器失败体（TODO-017）：与主平台 Filter 失败体约定一致的标准 JSON，
     * 替代原 {@code sendError} 纯文本——调用方 VulnOpsApiClient 按 message/errorCode 解析。
     */
    private void writeErrorBody(HttpServletResponse response, ApiErrorCode code, String message)
            throws IOException {
        response.setStatus(code.getHttpStatus());
        response.setContentType("application/json;charset=UTF-8");
        if (code.isRetryable()) {
            response.setHeader("Retry-After", "30");
        }
        response.getWriter().write(toJson(ApiErrorResponse.of(code, message)));
    }

    private static String toJson(Map<String, Object> body) throws IOException {
        return MAPPER.writeValueAsString(body);
    }

    private static final com.fasterxml.jackson.databind.ObjectMapper MAPPER =
            new com.fasterxml.jackson.databind.ObjectMapper();

    private boolean tokenMatches(String expected, String actual) {
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8));
    }
}
