package com.codeaudit.code_audit_backend.security;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "security.auth-cache")
public class AuthCacheProperties {

    /** 认证上下文缓存 TTL（秒）；用户/角色变更会主动失效，TTL 仅作兜底 */
    private int ttlSeconds = 60;
}
