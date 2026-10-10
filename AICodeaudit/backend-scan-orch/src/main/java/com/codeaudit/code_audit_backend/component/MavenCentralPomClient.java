package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * Maven Central 官方仓库 POM 客户端：Nexus 私服未命中/未启用时的回退通道
 * （拉取父 POM/BOM 补全版本解析用）。地址固定 repo1.maven.org，无认证；
 * 超时沿用 Nexus 请求超时设置。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class MavenCentralPomClient {

    static final String CENTRAL_BASE_URL = "https://repo1.maven.org/maven2";
    private static final int MAX_POM_BYTES = 2 * 1024 * 1024;

    private final ScaRuntimeConfig runtimeConfig;

    public byte[] fetchPom(String groupId, String artifactId, String version) {
        if (!StringUtils.hasText(groupId) || !StringUtils.hasText(artifactId)
                || !StringUtils.hasText(version)) {
            return null;
        }
        int timeoutMs = Math.max(3, runtimeConfig.getNexusTimeoutSeconds()) * 1000;
        try {
            HttpURLConnection connection =
                    (HttpURLConnection) new URL(pomUrl(groupId, artifactId, version)).openConnection();
            connection.setConnectTimeout(timeoutMs);
            connection.setReadTimeout(timeoutMs);
            connection.setInstanceFollowRedirects(true);
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                return null;
            }
            try (InputStream in = connection.getInputStream()) {
                ByteArrayOutputStream buffer = new ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int read;
                while ((read = in.read(chunk)) != -1 && buffer.size() < MAX_POM_BYTES) {
                    buffer.write(chunk, 0, Math.min(read, MAX_POM_BYTES - buffer.size()));
                }
                return buffer.toByteArray();
            }
        } catch (Exception ex) {
            log.debug("Maven Central POM fetch failed {}:{}:{}: {}", groupId, artifactId, version, ex.getMessage());
            return null;
        }
    }

    static String pomUrl(String groupId, String artifactId, String version) {
        return CENTRAL_BASE_URL + "/"
                + groupId.replace('.', '/') + "/"
                + artifactId + "/"
                + version + "/"
                + artifactId + "-" + version + ".pom";
    }
}
