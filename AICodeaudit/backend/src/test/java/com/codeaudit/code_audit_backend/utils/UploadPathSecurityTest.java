package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UploadPathSecurityTest {

    @TempDir
    Path uploadRoot;

    @Test
    void resolvesFileUnderRoot() throws Exception {
        Path file = uploadRoot.resolve("abc.jar");
        Files.write(file, new byte[] {1});

        Path resolved = UploadPathSecurity.resolveExistingFileUnderUploadRoot(
                uploadRoot.toString(), "abc.jar");
        assertEquals(file.toRealPath(), resolved);
    }

    @Test
    void rejectsParentTraversal() {
        assertThrows(IllegalArgumentException.class, () ->
                UploadPathSecurity.resolveUnderUploadRoot(uploadRoot.toString(), "../secret.txt"));
    }

    @Test
    void rejectsAbsolutePath() {
        assertThrows(IllegalArgumentException.class, () ->
                UploadPathSecurity.resolveUnderUploadRoot(uploadRoot.toString(), "/etc/passwd"));
    }

    @Test
    void normalizedTraversalStillBlocked() throws Exception {
        Path nested = uploadRoot.resolve("nested");
        Files.createDirectories(nested);
        Path target = uploadRoot.resolve("outside.txt");
        Files.write(target, new byte[] {1});

        assertThrows(IllegalArgumentException.class, () ->
                UploadPathSecurity.resolveUnderUploadRoot(
                        nested.toString(), ".." + "/outside.txt"));
    }

    @Test
    void resolveUnderRootWhenFileMissing() throws Exception {
        Path resolved = UploadPathSecurity.resolveUnderUploadRoot(
                uploadRoot.toString(), "missing.jar");
        assertTrue(resolved.startsWith(uploadRoot.toAbsolutePath().normalize()));
    }
}
