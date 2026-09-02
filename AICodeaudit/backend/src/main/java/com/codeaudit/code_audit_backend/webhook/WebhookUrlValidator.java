package com.codeaudit.code_audit_backend.webhook;

import org.springframework.util.StringUtils;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

public final class WebhookUrlValidator {

    private WebhookUrlValidator() {
    }

    public static void validate(String url) {
        if (!StringUtils.hasText(url)) {
            throw new IllegalArgumentException("URL 不能为空");
        }
        URI uri;
        try {
            uri = new URI(url.trim());
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("URL 格式无效");
        }
        String scheme = uri.getScheme();
        if (scheme == null
                || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
            throw new IllegalArgumentException("URL 必须使用 http 或 https");
        }
        String host = uri.getHost();
        if (!StringUtils.hasText(host)) {
            throw new IllegalArgumentException("URL 主机无效");
        }
        String normalizedHost = host.toLowerCase(Locale.ROOT);
        if ("localhost".equals(normalizedHost)
                || normalizedHost.endsWith(".local")
                || normalizedHost.endsWith(".internal")) {
            throw new IllegalArgumentException("不允许使用 localhost 或内网域名");
        }
        if (isBlockedIp(normalizedHost)) {
            throw new IllegalArgumentException("不允许回调至内网地址");
        }
    }

    private static boolean isBlockedIp(String host) {
        try {
            InetAddress address = InetAddress.getByName(host);
            if (address.isAnyLocalAddress()
                    || address.isLoopbackAddress()
                    || address.isLinkLocalAddress()
                    || address.isSiteLocalAddress()) {
                return true;
            }
            byte[] bytes = address.getAddress();
            if (bytes.length == 4) {
                int first = bytes[0] & 0xFF;
                int second = bytes[1] & 0xFF;
                if (first == 10) {
                    return true;
                }
                if (first == 172 && second >= 16 && second <= 31) {
                    return true;
                }
                if (first == 192 && second == 168) {
                    return true;
                }
                if (first == 127) {
                    return true;
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }
}
