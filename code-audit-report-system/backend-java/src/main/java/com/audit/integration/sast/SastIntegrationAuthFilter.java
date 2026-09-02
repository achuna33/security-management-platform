package com.audit.integration.sast;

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
                response.sendError(HttpServletResponse.SC_SERVICE_UNAVAILABLE, "SAST integration is disabled");
                return;
            }
            String token = request.getHeader(INTEGRATION_TOKEN_HEADER);
            if (!StringUtils.hasText(config.getSyncToken())
                    || !StringUtils.hasText(token)
                    || !tokenMatches(config.getSyncToken(), token)) {
                response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Invalid integration token");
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

    private boolean tokenMatches(String expected, String actual) {
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8));
    }
}
