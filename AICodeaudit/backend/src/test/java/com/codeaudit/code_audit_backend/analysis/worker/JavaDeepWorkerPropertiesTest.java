package com.codeaudit.code_audit_backend.analysis.worker;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaDeepWorkerPropertiesTest {

    @Test
    void normalizesEndpointAndAvailability() {
        JavaDeepWorkerProperties properties = new JavaDeepWorkerProperties();
        properties.setEnabled(true);
        properties.setEndpoint("http://127.0.0.1:18083///");

        assertTrue(properties.remoteAvailable());
        assertEquals("http://127.0.0.1:18083", properties.normalizedEndpoint());
    }

    @Test
    void disablesRemoteWhenEndpointMissing() {
        JavaDeepWorkerProperties properties = new JavaDeepWorkerProperties();
        properties.setEnabled(true);

        assertFalse(properties.remoteAvailable());
    }
}
