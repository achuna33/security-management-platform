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
    void availableOnlyWhenEnabledCommandAndScriptArePresent() throws Exception {
        PhpWorkerProperties properties = new PhpWorkerProperties();
        properties.setEnabled(true);
        properties.setCommand("php");
        // localAvailable 校验脚本文件必须真实存在（docker 默认路径在容器外不得判可用）——用临时文件
        java.nio.file.Path script = java.nio.file.Files.createTempFile("php-analyze", ".sh");
        properties.setScriptPath(script.toString());

        assertTrue(properties.localAvailable());

        properties.setScriptPath("/nonexistent/php-analyze");
        assertFalse(properties.localAvailable());

        properties.setScriptPath("");
        assertFalse(properties.localAvailable());
    }
}
