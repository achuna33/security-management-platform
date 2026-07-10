package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LogDirectoryResolverTest {

    @TempDir
    Path tempDir;

    @Test
    void resolve_absolutePath() {
        Path abs = tempDir.resolve("custom-logs");
        assertEquals(abs.normalize(), LogDirectoryResolver.resolve(abs.toString()));
    }

    @Test
    void resolve_relativeFromBackendCwd() throws Exception {
        Path backend = tempDir.resolve("backend");
        Files.createDirectories(backend);
        Path prev = Paths.get(System.getProperty("user.dir"));
        try {
            System.setProperty("user.dir", backend.toString());
            assertEquals(backend.resolve("logs").normalize(), LogDirectoryResolver.resolve("logs"));
        } finally {
            System.setProperty("user.dir", prev.toString());
        }
    }

    @Test
    void resolve_relativeFromInstallRootUsesBackendLogs() throws Exception {
        Path root = tempDir.resolve("aicodeaudit-native-0.0.1");
        Path backend = root.resolve("backend");
        Files.createDirectories(backend);
        Files.createFile(backend.resolve("code-audit-backend.jar"));
        Path prev = Paths.get(System.getProperty("user.dir"));
        try {
            System.setProperty("user.dir", root.toString());
            Path resolved = LogDirectoryResolver.resolve("logs");
            assertEquals(backend.resolve("logs").normalize(), resolved);
        } finally {
            System.setProperty("user.dir", prev.toString());
        }
    }

    @Test
    void resolve_stripsTrailingSlash() {
        Path backend = tempDir.resolve("backend");
        Path prev = Paths.get(System.getProperty("user.dir"));
        try {
            System.setProperty("user.dir", backend.toString());
            Path a = LogDirectoryResolver.resolve("logs");
            Path b = LogDirectoryResolver.resolve("logs/");
            assertEquals(a, b);
        } finally {
            System.setProperty("user.dir", prev.toString());
        }
    }

    @Test
    void resolveLogBaseDir_prefersBackendWhenJarPresent() throws Exception {
        Path root = tempDir.resolve("pkg");
        Path backend = root.resolve("backend");
        Files.createDirectories(backend);
        Files.createFile(backend.resolve("code-audit-backend.jar"));
        Path prev = Paths.get(System.getProperty("user.dir"));
        try {
            System.setProperty("user.dir", root.toString());
            assertEquals(backend.normalize(), LogDirectoryResolver.resolveLogBaseDir());
            assertTrue(LogDirectoryResolver.resolve("logs").startsWith(backend));
        } finally {
            System.setProperty("user.dir", prev.toString());
        }
    }
}
