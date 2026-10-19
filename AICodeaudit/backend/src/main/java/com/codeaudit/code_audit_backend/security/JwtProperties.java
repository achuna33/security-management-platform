package com.codeaudit.code_audit_backend.security;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

@Component
@ConfigurationProperties(prefix = "security.jwt")
public class JwtProperties {

    private static final String INSECURE_DEV_FALLBACK =
            "local-development-only-jwt-secret-min-32-chars";

    private static final Set<String> DENYLIST = new HashSet<String>(Arrays.asList(
            "your-secret-key",
            "changeme",
            "change_this_password",
            "secret",
            "test",
            "password",
            "123456",
            // 示例/源码中出现的固定密钥：复制 application.properties.example 原样启动必须被拦截
            "your-local-dev-jwt-secret-at-least-32-chars",
            INSECURE_DEV_FALLBACK
    ));

    /** From env JWT_SECRET or security.jwt.secret */
    private String secret = "";

    private long expirationMs = 24L * 60L * 60L * 1000L;

    private int minSecretLength = 32;

    /**
     * When true and secret is empty, use an insecure dev-only fallback (never enable in docker/prod).
     */
    private boolean allowInsecureDevSecret = false;

    @PostConstruct
    public void validateAndNormalize() {
        String normalized = secret != null ? secret.trim() : "";
        boolean userProvided = StringUtils.hasText(normalized);
        if (!userProvided) {
            if (allowInsecureDevSecret) {
                normalized = INSECURE_DEV_FALLBACK;
            } else {
                throw new IllegalStateException(
                        "JWT 签名密钥未配置：请设置环境变量 JWT_SECRET（推荐 install.sh 自动生成），"
                                + "或在 application-local.properties 中配置 security.jwt.secret（至少 "
                                + minSecretLength + " 个字符）");
            }
        }
        if (normalized.length() < minSecretLength) {
            throw new IllegalStateException(
                    "JWT 签名密钥过短：至少需要 " + minSecretLength + " 个字符");
        }
        if (userProvided) {
            // 弱值/文档示例值只拦用户显式配置；allow-insecure-dev-secret=true 是显式的
            // 本地不安全声明，豁免 dev fallback 常量（本地配置可直写该常量；example
            // 文件值无条件拦截——防止复制示例配置直接上生产）
            String lower = normalized.toLowerCase(Locale.ROOT);
            boolean explicitInsecureFallback = allowInsecureDevSecret
                    && INSECURE_DEV_FALLBACK.equals(normalized);
            if (!explicitInsecureFallback && DENYLIST.contains(lower)) {
                throw new IllegalStateException(
                        "JWT 签名密钥不能使用文档示例值、默认值或弱口令，请生成随机密钥（如 openssl rand -base64 48）");
            }
        }
        this.secret = normalized;
    }

    public String getSecret() {
        return secret;
    }

    public void setSecret(String secret) {
        this.secret = secret;
    }

    public long getExpirationMs() {
        return expirationMs;
    }

    public void setExpirationMs(long expirationMs) {
        this.expirationMs = expirationMs;
    }

    public int getMinSecretLength() {
        return minSecretLength;
    }

    public void setMinSecretLength(int minSecretLength) {
        this.minSecretLength = minSecretLength;
    }

    public boolean isAllowInsecureDevSecret() {
        return allowInsecureDevSecret;
    }

    public void setAllowInsecureDevSecret(boolean allowInsecureDevSecret) {
        this.allowInsecureDevSecret = allowInsecureDevSecret;
    }
}
