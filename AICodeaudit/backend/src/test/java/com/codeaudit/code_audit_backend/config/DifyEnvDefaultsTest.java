package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DifyEnvDefaultsTest {

    @Test
    void detectsLocalhostEndpoints() {
        assertTrue(DifyEnvDefaults.isLocalDevEndpoint("http://localhost:80/v1/chat-messages"));
        assertTrue(DifyEnvDefaults.isLocalDevEndpoint("http://127.0.0.1:80"));
    }

    @Test
    void allowsInStackNginxHost() {
        assertFalse(DifyEnvDefaults.isLocalDevEndpoint("http://nginx/v1/chat-messages"));
        assertFalse(DifyEnvDefaults.isLocalDevEndpoint("https://dify.example.com/v1/chat-messages"));
    }
}
