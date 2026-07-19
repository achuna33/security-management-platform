package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DifyDslPathsTest {

    @TempDir
    Path tempDir;

    @Test
    void locateSourceDslFileExtractsClasspathResourceWhenSourceTreeIsAbsent() throws Exception {
        String originalUserDir = System.getProperty("user.dir");
        try {
            System.setProperty("user.dir", tempDir.toString());

            Path located = DifyDslPaths.locateSourceDslFile();

            assertNotNull(located);
            assertEquals(tempDir.resolve("config/dify-dsl/AI代码审计应用.yml").normalize(), located);
            assertTrue(Files.isRegularFile(located));
            assertTrue(new String(Files.readAllBytes(located), StandardCharsets.UTF_8).contains("app:"));
        } finally {
            restoreUserDir(originalUserDir);
        }
    }

    @Test
    void locateSourceTemplateFileExtractsClasspathResourceWhenSourceTreeIsAbsent() throws Exception {
        String originalUserDir = System.getProperty("user.dir");
        try {
            System.setProperty("user.dir", tempDir.toString());

            Path located = DifyDslPaths.locateSourceTemplateFile();

            assertNotNull(located);
            assertEquals(tempDir.resolve("config/dify-dsl/AI代码审计应用.template.yml").normalize(), located);
            assertTrue(Files.isRegularFile(located));
            assertTrue(new String(Files.readAllBytes(located), StandardCharsets.UTF_8).contains("app:"));
        } finally {
            restoreUserDir(originalUserDir);
        }
    }

    private void restoreUserDir(String originalUserDir) {
        if (originalUserDir == null) {
            System.clearProperty("user.dir");
        } else {
            System.setProperty("user.dir", originalUserDir);
        }
    }
}
