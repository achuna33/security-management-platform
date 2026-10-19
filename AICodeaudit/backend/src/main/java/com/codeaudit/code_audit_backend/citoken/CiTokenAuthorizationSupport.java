package com.codeaudit.code_audit_backend.citoken;

import com.codeaudit.code_audit_backend.security.CachedBodyHttpServletRequest;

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
            return scopes.contains("scan:read") && projectAllowed(request, tokenEntity);
        }
        if (uri.startsWith("/api/vulnerabilities/export") && "GET".equals(method)) {
            return scopes.contains("scan:read") && projectAllowed(request, tokenEntity);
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
            return true; // 全局 token：不限项目（产品语义保留）
        }
        Long requestedProjectId = resolveProjectId(request);
        // fail-closed（2026-10 作用域收口）：项目绑定 token 解析不到目标项目（含
        // projectId 只在 JSON body 里的形态）一律拒绝——原"解析不到即放行"使越项目
        // 触发/读取绕过作用域
        return requestedProjectId != null && tokenEntity.getProjectId().equals(requestedProjectId);
    }

    Long resolveProjectId(HttpServletRequest request) {
        Matcher matcher = PROJECT_IN_PATH.matcher(request.getRequestURI());
        if (matcher.find()) {
            return Long.valueOf(matcher.group(1));
        }
        String projectId = firstNonBlank(
                request.getParameter("projectId"),
                request.getHeader("X-AICodeaudit-Project-Id"),
                projectIdFromBody(request));
        if (StringUtils.hasText(projectId)) {
            try {
                return Long.valueOf(projectId.trim());
            } catch (NumberFormatException ex) {
                log.warn("Invalid projectId in CI token request: {}", projectId);
            }
        }
        return null;
    }


    /** JSON body 的 projectId 字段（CachedBodyHttpServletRequest 预读形态）；解析失败返回 null。 */
    private String projectIdFromBody(HttpServletRequest request) {
        if (!(request instanceof CachedBodyHttpServletRequest)) {
            return null;
        }
        try {
            com.fasterxml.jackson.databind.JsonNode tree = new com.fasterxml.jackson.databind.ObjectMapper()
                    .readTree(((CachedBodyHttpServletRequest) request).getCachedBody());
            if (tree != null && tree.hasNonNull("projectId")) {
                return tree.get("projectId").asText();
            }
        } catch (Exception ignored) {
            // 非 JSON/畸形 body：按解析不到处理（fail-closed 拒绝）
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
