package com.codeaudit.code_audit_backend.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtPropertiesTest {

    @Test
    void acceptsStrongConfiguredSecret() {
        JwtProperties props = new JwtProperties();
        props.setSecret("a-very-long-random-production-secret-value-ok");
        props.validateAndNormalize();
        assertEquals("a-very-long-random-production-secret-value-ok", props.getSecret());
    }

    @Test
    void rejectsDenylistedSecret() {
        JwtProperties props = new JwtProperties();
        props.setSecret("your-secret-key");
        assertThrows(IllegalStateException.class, props::validateAndNormalize);
    }

    @Test
    void rejectsExampleFileFixedSecret() {
        // 复制 config/application.properties.example 原样启动必须被拦截
        JwtProperties props = new JwtProperties();
        props.setSecret("your-local-dev-jwt-secret-at-least-32-chars");
        assertThrows(IllegalStateException.class, props::validateAndNormalize);
    }

    @Test
    void rejectsDevFallbackConstantWhenExplicitlyConfigured() {
        // 源码公开的 fallback 常量：未显式声明本地不安全开关时不得作为签名密钥
        JwtProperties props = new JwtProperties();
        props.setSecret("local-development-only-jwt-secret-min-32-chars");
        assertThrows(IllegalStateException.class, props::validateAndNormalize);
    }

    @Test
    void devFallbackConstantAllowedUnderExplicitInsecureOptIn() {
        // allow-insecure-dev-secret=true 是显式本地声明：直写 fallback 常量的本地配置可用
        //（生产/docker profile 该开关为 false，常量仍被拒）
        JwtProperties props = new JwtProperties();
        props.setAllowInsecureDevSecret(true);
        props.setSecret("local-development-only-jwt-secret-min-32-chars");
        props.validateAndNormalize();
        assertEquals("local-development-only-jwt-secret-min-32-chars", props.getSecret());
    }

    @Test
    void exampleFileValueRejectedEvenUnderInsecureOptIn() {
        // example 文件的示例值无条件拦截——防复制示例配置上生产
        JwtProperties props = new JwtProperties();
        props.setAllowInsecureDevSecret(true);
        props.setSecret("your-local-dev-jwt-secret-at-least-32-chars");
        assertThrows(IllegalStateException.class, props::validateAndNormalize);
    }

    @Test
    void rejectsShortSecret() {
        JwtProperties props = new JwtProperties();
        props.setSecret("short");
        assertThrows(IllegalStateException.class, props::validateAndNormalize);
    }

    @Test
    void rejectsMissingSecretWhenDevFallbackDisabled() {
        JwtProperties props = new JwtProperties();
        props.setAllowInsecureDevSecret(false);
        assertThrows(IllegalStateException.class, props::validateAndNormalize);
    }

    @Test
    void usesDevFallbackWhenAllowed() {
        JwtProperties props = new JwtProperties();
        props.setAllowInsecureDevSecret(true);
        props.validateAndNormalize();
        assertTrue(props.getSecret().length() >= 32);
    }
}
