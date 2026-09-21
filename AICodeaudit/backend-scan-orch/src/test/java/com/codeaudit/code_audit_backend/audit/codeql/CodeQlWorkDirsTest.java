package com.codeaudit.code_audit_backend.audit.codeql;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CodeQlWorkDirsTest {

    @Test
    void deleteQuietlyRemovesNestedWorkDir() throws Exception {
        Path workDir = CodeQlWorkDirs.create();
        assertTrue(workDir.getFileName().toString().startsWith(CodeQlWorkDirs.PREFIX));
        Path nested = workDir.resolve("results").resolve("queries");
        Files.createDirectories(nested);
        Files.write(nested.resolve("out.sarif"), "{}".getBytes(StandardCharsets.UTF_8));
        assertTrue(CodeQlWorkDirs.deleteQuietly(workDir));
        assertFalse(Files.exists(workDir));
    }

    @Test
    void deleteQuietlyTreatsMissingDirAsSuccess() {
        Path missing = java.nio.file.Paths.get("target", "codeql-work-missing-" + System.nanoTime());
        assertTrue(CodeQlWorkDirs.deleteQuietly(missing));
        assertTrue(CodeQlWorkDirs.deleteQuietly(null));
    }
}
