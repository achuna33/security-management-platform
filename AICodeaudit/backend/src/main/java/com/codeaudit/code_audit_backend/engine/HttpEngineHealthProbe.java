package com.codeaudit.code_audit_backend.engine;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.net.HttpURLConnection;
import java.net.URL;

@Component
public class HttpEngineHealthProbe implements EngineHealthProbe {

    private static final Logger log = LoggerFactory.getLogger(HttpEngineHealthProbe.class);

    private final EngineRegistryProperties properties;

    public HttpEngineHealthProbe(EngineRegistryProperties properties) {
        this.properties = properties;
    }

    @Override
    public boolean isReachable(String advertisedUrl) {
        if (!StringUtils.hasText(advertisedUrl)) {
            return false;
        }
        String base = advertisedUrl.trim();
        if (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        HttpURLConnection connection = null;
        try {
            URL url = new URL(base + "/healthz");
            connection = (HttpURLConnection) url.openConnection();
            connection.setConnectTimeout(properties.getHealthProbeTimeoutMillis());
            connection.setReadTimeout(properties.getHealthProbeTimeoutMillis());
            connection.setRequestMethod("GET");
            connection.setInstanceFollowRedirects(false);
            int code = connection.getResponseCode();
            return code >= 200 && code < 300;
        } catch (Exception e) {
            log.debug("engine health probe miss url={} err={}", advertisedUrl, e.getMessage());
            return false;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }
}
