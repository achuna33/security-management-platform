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
