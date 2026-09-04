package com.codeaudit.code_audit_backend.license;

import org.springframework.http.HttpMethod;

/**
 * 未激活 License 时仍允许访问的 API（引导上传 / 登录 / 基础 UI 配置）。
 */
public final class LicenseBypassRegistry {

    private LicenseBypassRegistry() {
    }

    public static boolean isAllowedWithoutLicense(String method, String path) {
        if (method == null || path == null) {
            return false;
        }
        if (HttpMethod.OPTIONS.matches(method)) {
            return true;
        }
        if (HttpMethod.GET.matches(method) && "/api/license/status".equals(path)) {
            return true;
        }
        if (HttpMethod.GET.matches(method) && "/api/system/ui-config".equals(path)) {
            return true;
        }
        if (HttpMethod.GET.matches(method) && path.startsWith("/api/system/ui-icon")) {
            return true;
        }
        if (HttpMethod.POST.matches(method) && "/api/license/upload".equals(path)) {
            return true;
        }
        if (HttpMethod.POST.matches(method) && path.startsWith("/api/integrations/vuln-ops/systems/")) {
            return true;
        }
        if (HttpMethod.GET.matches(method) && path.startsWith("/api/taint-trace/vuln/")) {
            return true;
        }
        return path.startsWith("/api/auth/");
    }
}
