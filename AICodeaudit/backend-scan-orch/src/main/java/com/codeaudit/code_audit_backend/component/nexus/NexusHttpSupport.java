package com.codeaudit.code_audit_backend.component.nexus;

import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * 共享 HTTP 工具：Basic Auth、跟随重定向、超时。
 */
final class NexusHttpSupport {

    private static final int MAX_REDIRECTS = 5;
    private static final int MAX_BODY_BYTES = 8 * 1024 * 1024;

    private NexusHttpSupport() {
    }

    static byte[] getBytes(String url, NexusEndpointConfig config, boolean followRedirects) throws Exception {
        String current = url;
        for (int i = 0; i <= MAX_REDIRECTS; i++) {
            HttpURLConnection connection = open(current, config);
            int code = connection.getResponseCode();
            if (followRedirects && (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)) {
                String location = connection.getHeaderField("Location");
                connection.disconnect();
                if (!StringUtils.hasText(location)) {
                    return null;
                }
                current = location;
                continue;
            }
            if (code >= 200 && code < 300) {
                try (InputStream in = connection.getInputStream()) {
                    return readLimited(in);
                } finally {
                    connection.disconnect();
                }
            }
            connection.disconnect();
            return null;
        }
        return null;
    }

    static int getStatusCode(String url, NexusEndpointConfig config) throws Exception {
        HttpURLConnection connection = open(url, config);
        try {
            return connection.getResponseCode();
        } finally {
            connection.disconnect();
        }
    }

    static String encode(String value) {
        try {
            return URLEncoder.encode(value == null ? "" : value, "UTF-8");
        } catch (Exception ex) {
            return value == null ? "" : value;
        }
    }

    static String joinUrl(String baseUrl, String path) {
        String base = baseUrl == null ? "" : baseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        if (!path.startsWith("/")) {
            path = "/" + path;
        }
        return base + path;
    }

    private static HttpURLConnection open(String url, NexusEndpointConfig config) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(Math.max(3000, config.getTimeoutSeconds() * 1000));
        connection.setReadTimeout(Math.max(3000, config.getTimeoutSeconds() * 1000));
        connection.setRequestMethod("GET");
        connection.setRequestProperty("Accept", "*/*");
        if (StringUtils.hasText(config.getUsername())) {
            String token = config.getUsername() + ":"
                    + (config.getPassword() != null ? config.getPassword() : "");
            String basic = Base64.getEncoder().encodeToString(token.getBytes(StandardCharsets.UTF_8));
            connection.setRequestProperty("Authorization", "Basic " + basic);
        }
        return connection;
    }

    private static byte[] readLimited(InputStream in) throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(chunk)) != -1) {
            total += read;
            if (total > MAX_BODY_BYTES) {
                throw new IllegalStateException("Nexus 响应体过大");
            }
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }
}
