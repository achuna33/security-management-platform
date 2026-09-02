package com.codeaudit.code_audit_backend.security;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityAgentSecretCipherTest {

    @Test
    void encryptsWithRandomizedAesGcmPayloadAndDecrypts() {
        JwtProperties jwtProperties = new JwtProperties();
        jwtProperties.setSecret("test-jwt-secret-that-is-long-enough-for-tests");
        SecurityAgentSecretCipher cipher = new SecurityAgentSecretCipher(jwtProperties);
        ReflectionTestUtils.setField(cipher, "configuredKey", "dedicated-agent-config-key");
        cipher.initialize();

        String first = cipher.encrypt("sk-sensitive-value");
        String second = cipher.encrypt("sk-sensitive-value");

        assertTrue(first.startsWith("v1:"));
        assertFalse(first.contains("sk-sensitive-value"));
        assertNotEquals(first, second);
        assertEquals("sk-sensitive-value", cipher.decrypt(first));
        assertEquals("sk-sensitive-value", cipher.decrypt(second));
    }
}
