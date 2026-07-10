package com.codeaudit.code_audit_backend.citoken;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.servlet.http.HttpServletRequest;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
@RequiredArgsConstructor
@Slf4j
public class CiTokenAuthorizationSupport {

    private static final Pattern PROJECT_IN_PATH = Pattern.compile("/api/projects/(\\d+)");

    private final CiTokenService ciTokenService;

    public boolean authorize(HttpServletRequest request, CiToken tokenEntity) {
        List<String> scopes = ciTokenService.readScopes(tokenEntity);
        String method = request.getMethod().toUpperCase(Locale.ROOT);
        String uri = request.getRequestURI();

        if (uri.startsWith("/api/scan-tasks") && "POST".equals(method)) {
            return scopes.contains("scan:trigger") && projectAllowed(request, tokenEntity);
        }
        if (uri.startsWith("/api/audit-tasks/upload") && "POST".equals(method)) {
            return scopes.contains("scan:trigger") && projectAllowed(request, tokenEntity);
        }
        if (uri.startsWith("/api/audit-tasks") && "GET".equals(method)) {
            return scopes.contains("scan:read");
        }
        if (uri.startsWith("/api/vulnerabilities/export") && "GET".equals(method)) {
            return scopes.contains("scan:read");
        }
        if (uri.contains("/gate/evaluate") && "POST".equals(method)) {
            return scopes.contains("gate:evaluate") && projectAllowed(request, tokenEntity);
        }
        if (uri.startsWith("/api/projects/") && uri.endsWith("/gate/policy") && "GET".equals(method)) {
            return scopes.contains("gate:evaluate") && projectAllowed(request, tokenEntity);
        }
        return false;
    }

    public static boolean isCiTokenAuthentication() {
        return SecurityContextHolder.getContext().getAuthentication() instanceof CiTokenAuthentication;
    }

    public static CiTokenAuthentication currentCiToken() {
        if (SecurityContextHolder.getContext().getAuthentication() instanceof CiTokenAuthentication) {
            return (CiTokenAuthentication) SecurityContextHolder.getContext().getAuthentication();
        }
        return null;
    }

    private boolean projectAllowed(HttpServletRequest request, CiToken tokenEntity) {
        if (tokenEntity.getProjectId() == null) {
            return true;
        }
        Long requestedProjectId = resolveProjectId(request);
        return requestedProjectId == null || tokenEntity.getProjectId().equals(requestedProjectId);
    }

    private Long resolveProjectId(HttpServletRequest request) {
        Matcher matcher = PROJECT_IN_PATH.matcher(request.getRequestURI());
        if (matcher.find()) {
            return Long.valueOf(matcher.group(1));
        }
        String projectId = firstNonBlank(
                request.getParameter("projectId"),
                request.getHeader("X-AICodeaudit-Project-Id"));
        if (StringUtils.hasText(projectId)) {
            try {
                return Long.valueOf(projectId.trim());
            } catch (NumberFormatException ex) {
                log.warn("Invalid projectId in CI token request: {}", projectId);
            }
        }
        return null;
    }

    private String firstNonBlank(String... values) {
        if (values == null) {
            return null;
        }
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value;
            }
        }
        return null;
    }
}
