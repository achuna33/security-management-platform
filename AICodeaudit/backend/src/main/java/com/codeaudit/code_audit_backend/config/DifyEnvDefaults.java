package com.codeaudit.code_audit_backend.config;

import org.springframework.util.StringUtils;

import java.net.URI;
import java.util.Locale;

/** Dify 环境变量默认值与「仅适合本机开发」的 endpoint 判定。 */
public final class DifyEnvDefaults {

    public static final String LOCAL_DEV_CHAT_MESSAGES_URL = "http://localhost:80/v1/chat-messages";
    public static final String LOCAL_DEV_BASE_URL = "http://localhost:80";

    private DifyEnvDefaults() {
    }

    /**
     * 判断 URL 是否指向本机 loopback（容器/生产内通常不可达）。
     */
    public static boolean isLocalDevEndpoint(String url) {
        if (!StringUtils.hasText(url)) {
            return false;
        }
        try {
            URI uri = new URI(url.trim());
            String host = uri.getHost();
            if (!StringUtils.hasText(host)) {
                return false;
            }
            String h = host.toLowerCase(Locale.ROOT);
            return "localhost".equals(h)
                    || "127.0.0.1".equals(h)
                    || "0.0.0.0".equals(h)
                    || "[::1]".equals(h);
        } catch (Exception e) {
            String lower = url.toLowerCase(Locale.ROOT);
            return lower.contains("://localhost")
                    || lower.contains("://127.0.0.1");
        }
    }
}
