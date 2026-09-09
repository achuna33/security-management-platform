package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.dto.LicenseStatusDTO;
import com.codeaudit.code_audit_backend.license.LicenseAccessChecker;
import com.codeaudit.code_audit_backend.license.LicenseBypassRegistry;
import com.codeaudit.code_audit_backend.license.LicenseEnforcementPolicy;
import com.codeaudit.code_audit_backend.license.LicenseService;
import com.codeaudit.common.error.ErrorCode;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class LicenseEnforcementFilter extends OncePerRequestFilter {

    private final LicenseAccessChecker accessChecker;
    private final LicenseEnforcementPolicy enforcementPolicy;
    private final LicenseService licenseService;

    public LicenseEnforcementFilter(LicenseAccessChecker accessChecker,
                                    LicenseEnforcementPolicy enforcementPolicy,
                                    LicenseService licenseService) {
        this.accessChecker = accessChecker;
        this.enforcementPolicy = enforcementPolicy;
        this.licenseService = licenseService;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (!enforcementPolicy.isEnforcementActive()) {
            return true;
        }
        String path = resolveApiPath(request);
        if (!path.startsWith("/api/")) {
            return true;
        }
        return false;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (accessChecker.isApiAccessAllowed()) {
            filterChain.doFilter(request, response);
            return;
        }

        String method = request.getMethod();
        String path = resolveApiPath(request);

        if (LicenseBypassRegistry.isAllowedWithoutLicense(method, path)) {
            filterChain.doFilter(request, response);
            return;
        }

        writeLicenseRequired(response);
    }

    static String resolveApiPath(HttpServletRequest request) {
        String servletPath = request.getServletPath();
        if (StringUtils.hasText(servletPath)) {
            return servletPath;
        }
        String uri = request.getRequestURI();
        String contextPath = request.getContextPath();
        if (StringUtils.hasText(contextPath) && uri.startsWith(contextPath)) {
            return uri.substring(contextPath.length());
        }
        return uri != null ? uri : "";
    }

    private void writeLicenseRequired(HttpServletResponse response) throws IOException {
        LicenseStatusDTO status = licenseService.getStatus();
        Map<String, Object> details = new LinkedHashMap<String, Object>();
        details.put("reason", status.getReason());
        details.put("valid", Boolean.FALSE);
        String message = status.getMessage() != null && !status.getMessage().trim().isEmpty()
                ? status.getMessage()
                : ErrorCode.LICENSE_REQUIRED.getDefaultMessage();
        FilterErrorWriter.write(response, ErrorCode.LICENSE_REQUIRED, message, details);
    }
}
