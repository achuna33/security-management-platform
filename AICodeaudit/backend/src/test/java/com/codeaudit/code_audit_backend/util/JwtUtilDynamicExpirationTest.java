package com.codeaudit.code_audit_backend.util;

import com.codeaudit.code_audit_backend.security.AuthPolicyRuntimeConfig;
import com.codeaudit.code_audit_backend.security.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * JwtUtil 有效期动态化：签发 exp 跟随 AuthPolicyRuntimeConfig 运行时值，
 * 调整后新 token 按新时长签发，旧 token 校验不受影响。
 */
class JwtUtilDynamicExpirationTest {

    private static final String SECRET = "unit-test-signing-secret-at-least-32-characters";

    private JwtProperties jwtProperties;
    private AuthPolicyRuntimeConfig runtimeConfig;
    private JwtUtil jwtUtil;

    @BeforeEach
    void setUp() {
        jwtProperties = new JwtProperties();
        jwtProperties.setSecret(SECRET);
        jwtProperties.validateAndNormalize();
        runtimeConfig = new AuthPolicyRuntimeConfig(24L * 60L * 60L * 1000L);
        jwtUtil = new JwtUtil(jwtProperties, runtimeConfig);
    }

    @Test
    void issuedTokenUsesStartupDefaultExpiration() {
        String token = jwtUtil.generateToken("alice", "ADMIN");

        Claims claims = parse(token);
        long lifetimeMs = claims.getExpiration().getTime() - claims.getIssuedAt().getTime();
        assertEquals(24L * 60L * 60L * 1000L, lifetimeMs);
    }

    @Test
    void runtimeAdjustmentAppliesToNewlyIssuedTokens() {
        runtimeConfig.setTokenExpirationMs(60L * 60L * 1000L);

        Claims claims = parse(jwtUtil.generateToken("alice", "ADMIN"));
        assertEquals(60L * 60L * 1000L,
                claims.getExpiration().getTime() - claims.getIssuedAt().getTime());
    }

    @Test
    void previouslyIssuedTokenStillValidatesAfterAdjustment() {
        String tokenBefore = jwtUtil.generateToken("alice", "ADMIN");

        runtimeConfig.setTokenExpirationMs(5L * 60L * 1000L);
        String tokenAfter = jwtUtil.generateToken("alice", "ADMIN");

        // 旧 token 仍可校验通过（exp 自包含），新 token 按新时长
        assertTrue(jwtUtil.validateToken(tokenBefore, "alice"));
        assertTrue(jwtUtil.validateToken(tokenAfter, "alice"));
        assertTrue(parse(tokenAfter).getExpiration().before(parse(tokenBefore).getExpiration()));
    }

    private Claims parse(String token) {
        return Jwts.parser()
                .setSigningKey(jwtProperties.getSecret())
                .parseClaimsJws(token)
                .getBody();
    }
}
