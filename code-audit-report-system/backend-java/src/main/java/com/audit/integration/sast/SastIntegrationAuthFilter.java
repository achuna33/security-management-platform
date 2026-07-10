package com.audit.integration.sast;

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
import java.util.Collections;

/**
 * Validates {@code X-Integration-Token} for SAST integration endpoints.
 */
@Component
public class SastIntegrationAuthFilter extends OncePerRequestFilter {

    public static final String INTEGRATION_TOKEN_HEADER = "X-Integration-Token";
    public static final String INTEGRATION_PATH_PREFIX = "/api/integrations/sast/";

    @Autowired
    private SastIntegrationProperties properties;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String path = request.getRequestURI();
        if (path != null && path.startsWith(INTEGRATION_PATH_PREFIX)) {
            if (!properties.isEnabled()) {
                response.sendError(HttpServletResponse.SC_SERVICE_UNAVAILABLE, "SAST integration is disabled");
                return;
            }
            String token = request.getHeader(INTEGRATION_TOKEN_HEADER);
            if (!StringUtils.hasText(properties.getSyncToken())
                    || !StringUtils.hasText(token)
                    || !properties.getSyncToken().equals(token)) {
                response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Invalid integration token");
                return;
            }
            if (SecurityContextHolder.getContext().getAuthentication() == null) {
                UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                        "sast-integration",
                        null,
                        Collections.singletonList(new SimpleGrantedAuthority("ROLE_SUPER_ADMIN")));
                SecurityContextHolder.getContext().setAuthentication(auth);
            }
        }
        filterChain.doFilter(request, response);
    }
}
