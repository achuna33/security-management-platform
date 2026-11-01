package com.codeaudit.code_audit_backend.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * 认证策略运行时配置（可由系统设置页更新，无需重启）。
 *
 * 仅影响新签发 JWT 的有效期：已签发 token 的过期时间自包含在 claims 中，不受调整影响。
 */
@Component
public class AuthPolicyRuntimeConfig {

    /** Token 有效期下限（分钟）：防止误配过短导致登录即失效。 */
    public static final int MIN_TOKEN_EXPIRATION_MINUTES = 5;

    /** Token 有效期上限（分钟）：30 天，防止长期票据失控。 */
    public static final int MAX_TOKEN_EXPIRATION_MINUTES = 30 * 24 * 60;

    private static final String EXPIRATION_RANGE_HINT = "Token 有效期必须在 " + MIN_TOKEN_EXPIRATION_MINUTES
            + " 分钟到 " + MAX_TOKEN_EXPIRATION_MINUTES + " 分钟（30 天）之间";

    /** 出厂默认值：来自 security.jwt.expiration-ms（env JWT_EXPIRATION_MS），启动时钳制到允许范围内。 */
    private final long startupDefaultMs;

    private volatile long tokenExpirationMs;

    public AuthPolicyRuntimeConfig(
            @Value("${security.jwt.expiration-ms:86400000}") long startupDefaultMs) {
        this.startupDefaultMs = clampTokenExpirationMs(startupDefaultMs);
        this.tokenExpirationMs = this.startupDefaultMs;
    }

    public long getTokenExpirationMs() {
        return tokenExpirationMs;
    }

    public long getStartupDefaultMs() {
        return startupDefaultMs;
    }

    /** 设置当前有效期：越界值静默钳制（用于 DB 回灌/重置等防御路径，不阻断启动）。 */
    public void setTokenExpirationMs(long expirationMs) {
        this.tokenExpirationMs = clampTokenExpirationMs(expirationMs);
    }

    public void resetToStartupDefault() {
        this.tokenExpirationMs = startupDefaultMs;
    }

    /**
     * 管理端更新入口的严格校验：空值/越界直接抛出 IllegalArgumentException。
     */
    public static int requireValidMinutes(Integer minutes) {
        if (minutes == null) {
            throw new IllegalArgumentException("Token 有效期（分钟）不能为空");
        }
        if (minutes < MIN_TOKEN_EXPIRATION_MINUTES || minutes > MAX_TOKEN_EXPIRATION_MINUTES) {
            throw new IllegalArgumentException(EXPIRATION_RANGE_HINT);
        }
        return minutes;
    }

    /** 毫秒值钳制到 [MIN, MAX] 区间。 */
    public static long clampTokenExpirationMs(long expirationMs) {
        long minMs = MIN_TOKEN_EXPIRATION_MINUTES * 60L * 1000L;
        long maxMs = MAX_TOKEN_EXPIRATION_MINUTES * 60L * 1000L;
        if (expirationMs < minMs) {
            return minMs;
        }
        if (expirationMs > maxMs) {
            return maxMs;
        }
        return expirationMs;
    }
}
