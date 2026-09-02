package com.audit.integration.sast;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SastIntegrationPropertiesTest {

    @Test
    void propertiesActAsEnvironmentFallbackOnly() {
        SastIntegrationProperties properties = new SastIntegrationProperties();
        properties.setEnabled(true);
        properties.setSyncToken("configured-secret");

        assertTrue(properties.isEnabled());
        assertEquals("configured-secret", properties.getSyncToken());
    }
}
