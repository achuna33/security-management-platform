package com.codeaudit.code_audit_backend.engine;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EngineRegistryStartupValidatorTest {

    @Test
    void enabledWithEmptyTokenAndFailFastRefusesStartup() {
        EngineRegistryProperties properties = new EngineRegistryProperties();
        properties.setEnabled(true);
        properties.setHeartbeatToken("");
        properties.setFailFastOnEmptyToken(true);
        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> EngineRegistryStartupValidator.validate(properties));
        assertTrue(ex.getMessage().contains("heartbeat-token"));
        assertTrue(ex.getMessage().contains("enabled=true"));
    }

    @Test
    void emptyTokenWithoutFailFastDoesNotThrow() {
        EngineRegistryProperties properties = new EngineRegistryProperties();
        properties.setEnabled(true);
        properties.setHeartbeatToken("");
        properties.setFailFastOnEmptyToken(false);
        assertDoesNotThrow(() -> EngineRegistryStartupValidator.validate(properties));
    }

    @Test
    void enabledWithTokenPasses() {
        EngineRegistryProperties properties = new EngineRegistryProperties();
        properties.setEnabled(true);
        properties.setHeartbeatToken("generated-token");
        properties.setFailFastOnEmptyToken(true);
        assertDoesNotThrow(() -> EngineRegistryStartupValidator.validate(properties));
    }
}
