package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * 为 OSV 同步 HTTP 请求应用漏洞库代理设置。
 */
@Component
@RequiredArgsConstructor
public class VulnIntelHttpConnectionHelper {

    private final VulnIntelProxyRuntimeConfig proxyConfig;

    public HttpURLConnection open(String urlString, String method, int connectTimeoutMs, int readTimeoutMs)
            throws Exception {
        URL url = new URL(urlString);
        HttpURLConnection connection;
        if (proxyConfig.hasUsableCustomProxy()) {
            Proxy proxy = new Proxy(Proxy.Type.HTTP,
                    new InetSocketAddress(proxyConfig.getProxyHost(), proxyConfig.getProxyPort()));
            connection = (HttpURLConnection) url.openConnection(proxy);
            applyProxyAuthorization(connection);
        } else if (proxyConfig.isIgnoreSystemProxy()) {
            connection = (HttpURLConnection) url.openConnection(Proxy.NO_PROXY);
        } else {
            connection = (HttpURLConnection) url.openConnection();
        }
        connection.setConnectTimeout(connectTimeoutMs);
        connection.setReadTimeout(readTimeoutMs);
        connection.setRequestMethod(method);
        connection.setInstanceFollowRedirects(true);
        return connection;
    }

    private void applyProxyAuthorization(HttpURLConnection connection) {
        if (!StringUtils.hasText(proxyConfig.getProxyUsername())) {
            return;
        }
        String credentials = proxyConfig.getProxyUsername() + ":" + proxyConfig.getProxyPassword();
        String encoded = Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.ISO_8859_1));
        connection.setRequestProperty("Proxy-Authorization", "Basic " + encoded);
    }
}
