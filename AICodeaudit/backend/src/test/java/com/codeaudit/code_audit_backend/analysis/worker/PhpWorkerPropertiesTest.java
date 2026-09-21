package com.codeaudit.code_audit_backend.analysis.worker;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PhpWorkerPropertiesTest {

    @Test
    void disabledByDefault() {
        PhpWorkerProperties properties = new PhpWorkerProperties();

        assertFalse(properties.localAvailable());
        assertFalse(properties.isFrameworkCveEnabled());
    }

    @Test
    void availableOnlyWhenEnabledCommandAndScriptArePresent() {
        PhpWorkerProperties properties = new PhpWorkerProperties();
        properties.setEnabled(true);
        properties.setCommand("php");
        properties.setScriptPath("/opt/aicodeaudit/php-analysis-worker/bin/php-analyze");

        assertTrue(properties.localAvailable());

        properties.setScriptPath("");
        assertFalse(properties.localAvailable());
    }
}
