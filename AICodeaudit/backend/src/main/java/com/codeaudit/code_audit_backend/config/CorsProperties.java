package com.codeaudit.code_audit_backend.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

@Component
@ConfigurationProperties(prefix = "cors")
public class CorsProperties {

    /**
     * 逗号分隔的允许 Origin（须与浏览器实际 Origin 完全一致，含协议与端口）。
     */
    private String allowedOrigins = "";

    public String getAllowedOrigins() {
        return allowedOrigins;
    }

    public void setAllowedOrigins(String allowedOrigins) {
        this.allowedOrigins = allowedOrigins;
    }

    public boolean isOriginAllowed(String origin) {
        if (!StringUtils.hasText(origin)) {
            return false;
        }
        String normalized = origin.trim();
        for (String allowed : parseAllowedOrigins()) {
            if (normalized.equalsIgnoreCase(allowed)) {
                return true;
            }
        }
        return false;
    }

    List<String> parseAllowedOrigins() {
        if (!StringUtils.hasText(allowedOrigins)) {
            return new ArrayList<String>();
        }
        List<String> out = new ArrayList<String>();
        for (String part : allowedOrigins.split(",")) {
            String t = part.trim();
            if (!t.isEmpty()) {
                out.add(t);
            }
        }
        return out;
    }
}
