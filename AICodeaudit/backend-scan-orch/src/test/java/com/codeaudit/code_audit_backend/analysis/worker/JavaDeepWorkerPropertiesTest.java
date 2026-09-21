package com.codeaudit.code_audit_backend.analysis.worker;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaDeepWorkerPropertiesTest {

    @Test
    void factoryDoesNotExposeInspectAgainstDefaultEndpoint() {
        JavaDeepWorkerProperties properties = new JavaDeepWorkerProperties();
        properties.setEndpoint("http://127.0.0.1:18083");
        properties.setEnabled(false);
        properties.setInspectEnabled(false);
        assertFalse(properties.remoteAvailable());
        assertFalse(properties.inspectAvailable());
    }

    @Test
    void inspectCanOpenWithoutScanWorkerEnabled() {
        JavaDeepWorkerProperties properties = new JavaDeepWorkerProperties();
        properties.setEndpoint("http://java-analysis-worker:18083");
        properties.setEnabled(false);
        properties.setInspectEnabled(true);
        assertFalse(properties.remoteAvailable());
        assertTrue(properties.inspectAvailable());
    }

    @Test
    void scanEnabledImpliesInspectAvailable() {
        JavaDeepWorkerProperties properties = new JavaDeepWorkerProperties();
        properties.setEndpoint("http://java-analysis-worker:18083");
        properties.setEnabled(true);
        properties.setInspectEnabled(false);
        assertTrue(properties.remoteAvailable());
        assertTrue(properties.inspectAvailable());
    }
}
