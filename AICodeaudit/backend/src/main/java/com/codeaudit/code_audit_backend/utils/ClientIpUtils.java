package com.codeaudit.code_audit_backend.utils;

import javax.servlet.http.HttpServletRequest;

public final class ClientIpUtils {

    private ClientIpUtils() {
    }

    public static String getClientIp(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        String ip = firstValidHeader(request,
                "X-Forwarded-For",
                "X-Real-IP",
                "CF-Connecting-IP",
                "True-Client-IP",
                "Proxy-Client-IP",
                "WL-Proxy-Client-IP",
                "HTTP_CLIENT_IP",
                "HTTP_X_FORWARDED_FOR");
        if (!isValidIp(ip)) {
            ip = request.getRemoteAddr();
        }
        return normalizeIp(ip);
    }

    /**
     * 解析登录等场景使用的客户端 IP，无法解析时返回 "unknown"。
     */
    public static String resolveClientIp(HttpServletRequest request) {
        String ip = getClientIp(request);
        return isValidIp(ip) ? ip : "unknown";
    }

    private static String firstValidHeader(HttpServletRequest request, String... headerNames) {
        for (int i = 0; i < headerNames.length; i++) {
            String value = request.getHeader(headerNames[i]);
            if (isValidIp(value)) {
                return value;
            }
        }
        return null;
    }

    private static boolean isValidIp(String ip) {
        return ip != null && ip.trim().length() > 0 && !"unknown".equalsIgnoreCase(ip.trim());
    }

    private static String normalizeIp(String ip) {
        if (!isValidIp(ip)) {
            return null;
        }
        ip = ip.trim();
        if (ip.contains(",")) {
            ip = ip.split(",")[0].trim();
        }
        if (ip.startsWith("::ffff:")) {
            ip = ip.substring(7);
        }
        if ("0:0:0:0:0:0:0:1".equals(ip) || "::1".equals(ip)) {
            return "127.0.0.1";
        }
        return ip;
    }

    public static String getUserAgent(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        String ua = request.getHeader("User-Agent");
        if (ua == null) {
            return null;
        }
        if (ua.length() > 512) {
            return ua.substring(0, 512);
        }
        return ua;
    }
}
